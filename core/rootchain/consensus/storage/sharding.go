package storage

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"iter"
	"maps"
	"slices"
	"time"

	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	abhash "github.com/unicitynetwork/bft-go-base/hash"
	"github.com/unicitynetwork/bft-go-base/types"
)

type ShardStates struct {
	States  map[types.PartitionShardID]*ShardInfo
	Changed ShardSet                   // shards whose state has changed
	Control *handoffstate.ControlState // present only in the handoff network profile
	// Leader is the leader-state leaf of an epoch with committed reputation history (#886). The executor derives it; a block of any other policy has none.
	Leader *rctypes.LeaderState
	// Records are the P85 records this block projected (an acknowledgement), in log order; retained when the block commits. Omitted from
	// the encoding when empty, so a chain that projects none keeps its byte-identical blocks.
	Records []rootrecords.Record `cbor:",omitempty"`

	// cache schemes of the block
	schemes        map[types.PartitionID]types.ShardingScheme
	qualityContext *qualityContext
	qualityLive    *quality.State

	// viewEncodeHook, when set (tests), is called for every partition view encoded by
	// the operations on this value. It is not propagated to the states derived from it.
	viewEncodeHook func(types.PartitionID)
}

/*
nextBlock returns shard states for the next block based on the configs of the round - if the
shard was part of the current block it's state is cloned, otherwise new empty state is added.

A shard whose applied configuration (ShardConfHash) is not the one in effect at the round switches directly to it
(advanceShardConfiguration), once, driven by the root's execution and not by the shard's progress; it is marked Changed so the
transition is certified through the normal pipeline. The returned set names the shards that switched.
*/
func (ss ShardStates) nextBlock(shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord, hashAlg crypto.Hash) (nextBlock ShardStates, err error) {
	nextBlock, _, err = ss.nextBlockSwitching(shardConfs, hashAlg, nil)
	return nextBlock, err
}

// nextBlockSwitching is nextBlock that also reports the shards which switched configuration. history, when set, authenticates the
// applied configuration a switch leaves (see advanceShardConfigurationHistory).
func (ss ShardStates) nextBlockSwitching(shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord, hashAlg crypto.Hash,
	history ConfigHistory) (nextBlock ShardStates, switched ShardSet, err error) {
	nextBlock.States = make(map[types.PartitionShardID]*ShardInfo, len(shardConfs))
	nextBlock.Changed = ShardSet{}
	switched = ShardSet{}
	if ss.Control != nil {
		control := *ss.Control
		control.PredecessorBodyID = bytes.Clone(control.PredecessorBodyID)
		control.RecordBytes = bytes.Clone(control.RecordBytes)
		control.PreviousDigest = bytes.Clone(control.PreviousDigest)
		control.FrozenParent = bytes.Clone(control.FrozenParent)
		nextBlock.Control = &control
	}
	nextBlock.Leader = ss.Leader.Clone()
	for k, pdr := range shardConfs {
		if len(pdr.Validators) == 0 {
			continue //  shard is deleted
		}
		if prevSI, ok := ss.States[k]; ok {
			next, didSwitch, err := advanceShardConfigurationHistory(prevSI, pdr, hashAlg, (*ShardInfo).resetTrustBase, history)
			if err != nil {
				partition, shard := prevSI.PartitionID, prevSI.ShardID
				if prevSI.LastCR != nil {
					partition, shard = prevSI.LastCR.Partition, prevSI.LastCR.Shard
				}
				return nextBlock, nil, fmt.Errorf("creating ShardInfo %s - %s of the next epoch: %w", partition, shard, err)
			}
			nextBlock.States[k] = next
			if didSwitch {
				switched[k] = struct{}{}
				nextBlock.Changed[k] = struct{}{}
			}
		} else {
			// must be new shard activated in this round
			ids, err := evmOrderIdentities(pdr, history)
			if err != nil {
				return nextBlock, nil, err
			}
			if nextBlock.States[k], err = NewShardInfo(pdr, hashAlg, ids); err != nil {
				return nextBlock, nil, fmt.Errorf("creating ShardInfo for %s: %w", k, err)
			}
			nextBlock.Changed[k] = struct{}{}
		}
	}

	return nextBlock, switched, nil
}

/*
UnicityTree builds the unicity tree based on the shard states.
*/
func (ss ShardStates) UnicityTree(algo crypto.Hash) (*types.UnicityTree, map[types.PartitionID]types.ShardTree, error) {
	ut, trees, _, err := ss.unicityTree(algo)
	return ut, trees, err
}

/*
unicityTree builds the unicity tree and, in addition to UnicityTree, returns the exact
shard tree inputs the shard trees were created from (by partition, in the order given to
CreateShardTree). The inputs reference live shard state and must be copied before retaining.
*/
func (ss ShardStates) unicityTree(algo crypto.Hash) (*types.UnicityTree, map[types.PartitionID]types.ShardTree, map[types.PartitionID][]types.ShardTreeInput, error) {
	schemes, err := ss.shardingSchemes()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("acquiring sharding schemes: %w", err)
	}
	utData := make([]*types.UnicityTreeData, 0, len(schemes))
	if ss.Control != nil {
		if _, exists := schemes[handoffstate.D4ControlPartition]; exists {
			return nil, nil, nil, errors.New("control partition is also configured as a shard")
		}
		utData = append(utData, &types.UnicityTreeData{Partition: handoffstate.D4ControlPartition, ShardTreeRoot: ss.Control.Digest()})
	}
	if ss.Leader != nil {
		if _, exists := schemes[rctypes.LeaderPartition]; exists {
			return nil, nil, nil, errors.New("leader partition is also configured as a shard")
		}
		digest, err := ss.Leader.Digest()
		if err != nil {
			return nil, nil, nil, err
		}
		utData = append(utData, &types.UnicityTreeData{Partition: rctypes.LeaderPartition, ShardTreeRoot: digest})
	}
	if _, exists := schemes[rctypes.EVMOrderPartition]; exists {
		return nil, nil, nil, ErrNetworkProfile
	}
	var starts []evmorder.Start
	for _, si := range ss.States {
		if si.AssignmentStart != 0 {
			if si.AssignmentStart > si.TR.Round {
				return nil, nil, nil, evmorder.ErrOrder
			}
			starts = append(starts, evmorder.Start{Partition: si.PartitionID, Shard: si.ShardID, Epoch: si.TR.Epoch, Round: si.AssignmentStart})
		}
	}
	if digest, err := evmorder.Commitment(starts); err != nil {
		return nil, nil, nil, err
	} else if digest != nil {
		utData = append(utData, &types.UnicityTreeData{Partition: rctypes.EVMOrderPartition, ShardTreeRoot: digest})
	}
	shardTrees := make(map[types.PartitionID]types.ShardTree)
	inputs := make(map[types.PartitionID][]types.ShardTreeInput, len(schemes))
	var si *ShardInfo
	var ok bool
	for partitionID, shards := range schemes {
		sti := make([]types.ShardTreeInput, 0, len(shards))
		for shardID := range shards.All() {
			psID := types.PartitionShardID{PartitionID: partitionID, ShardID: shardID.Key()}
			if si, ok = ss.States[psID]; !ok {
				return nil, nil, nil, fmt.Errorf("missing shard info for %s", psID.String())
			}
			trHash, err := si.TR.Hash()
			if err != nil {
				return nil, nil, nil, fmt.Errorf("calculating TR hash: %w", err)
			}
			sti = append(sti, types.ShardTreeInput{
				Shard:         shardID,
				IR:            si.IR,
				TRHash:        trHash,
				ShardConfHash: si.ShardConfHash,
			})
		}
		shardTree, err := types.CreateShardTree(shards, sti, algo)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("creating shard tree: %w", err)
		}

		shardTrees[partitionID] = shardTree
		inputs[partitionID] = sti
		utData = append(utData, &types.UnicityTreeData{
			Partition:     partitionID,
			ShardTreeRoot: shardTree.RootHash(),
		})
	}

	ut, err := types.NewUnicityTree(algo, utData)
	if err != nil {
		return nil, nil, nil, err
	}
	return ut, shardTrees, inputs, nil
}

/*
certificationResponsesWithViews builds the unicity tree and certification responses based on the shard states.
CertificationResponse will be generated only for shards marked as "changed".
The UnicityCertificates in the response are not complete, they miss the UnicitySeal.

The responses also carry the encoded partition view (see partitionViews). Failure to produce a view
is not an error of the certification, the failures are returned (by partition) for reporting and the
responses of that partition are left without the view.
*/
func (ss ShardStates) certificationResponsesWithViews(algo crypto.Hash) ([]*certification.CertificationResponse, []byte, map[types.PartitionID]error, error) {
	ut, shardTrees, inputs, err := ss.unicityTree(algo)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("creating unicity tree: %w", err)
	}
	views, viewErrs := ss.partitionViews(inputs)

	crs := make([]*certification.CertificationResponse, 0, len(ss.Changed))
	for psID, si := range ss.changedShards() {
		stCert, err := shardTrees[psID.PartitionID].Certificate(si.ShardID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("creating shard tree certificate: %w", err)
		}

		utCert, err := ut.Certificate(si.PartitionID)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("creating unicity tree certificate: %w", err)
		}

		trHash, err := si.TR.Hash()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("calculating TR hash: %w", err)
		}

		crs = append(crs, &certification.CertificationResponse{
			Partition: si.PartitionID,
			Shard:     si.ShardID,
			Technical: si.TR,
			UC: types.UnicityCertificate{
				Version:                1,
				InputRecord:            si.IR,
				TRHash:                 trHash,
				ShardConfHash:          si.ShardConfHash,
				UnicityTreeCertificate: utCert,
				ShardTreeCertificate:   stCert,
			},
			Status:        certification.CertStatusOK,
			PartitionView: views[psID.PartitionID],
		})
	}

	return crs, ut.RootHash(), viewErrs, nil
}

// Retention of partition views: while the process runs, every shard's LastCR keeps its own, original
// response including the encoded partition view of the round it was certified in, so a handshake or a
// stale request is answered with exactly the original bytes (never regenerated from newer state). The view
// is kept in memory only: it is not persisted and not part of the recovery data, so after a root restart or
// recovery the replies carry a null view until it is restored when the shard is next certified (normally
// within a few rounds). A view is shared by the responses of one round, so a partition retains at most one
// distinct view per shard that has a LastCR, ie <= S views of <= MaxPartitionViewSize bytes: O(S*W) per
// partition, O(S^2) bytes with W = Theta(S). With the production cap (S <= MaxPartitionViewLeaves = 8,
// W <= 16 KiB) that is at most 128 KiB per partition.

/*
partitionViews encodes the partition view (the complete vector of the shard tree leaves) of
each partition which has changed shards, ie which produces certification responses. The views
are built from the very inputs the shard trees were created from. The result is deep copied,
encoded once per partition and immutable, so it is safe to share between the responses and
retain in memory. Partitions for which the view can't be produced (ie topology or record
shape outside of the consolidation limits) are reported in the error map and are missing
from the result.
*/
func (ss ShardStates) partitionViews(inputs map[types.PartitionID][]types.ShardTreeInput) (map[types.PartitionID][]byte, map[types.PartitionID]error) {
	var views map[types.PartitionID][]byte
	var errs map[types.PartitionID]error
	for psID := range ss.Changed {
		if _, done := views[psID.PartitionID]; done {
			continue
		}
		if _, failed := errs[psID.PartitionID]; failed {
			continue
		}
		data, err := encodePartitionView(psID.PartitionID, inputs[psID.PartitionID], ss.viewEncodeHook)
		if err != nil {
			if errs == nil {
				errs = map[types.PartitionID]error{}
			}
			errs[psID.PartitionID] = err
			continue
		}
		if views == nil {
			views = map[types.PartitionID][]byte{}
		}
		views[psID.PartitionID] = data
	}
	return views, errs
}

// encodePartitionView encodes the view of the partition, onEncode (optional, nil in production) is
// called once per call (observability for the scaling tests: the view must be encoded once per
// changed partition per round, whatever the number of responses).
func encodePartitionView(partition types.PartitionID, inputs []types.ShardTreeInput, onEncode func(types.PartitionID)) ([]byte, error) {
	if onEncode != nil {
		onEncode(partition)
	}
	if len(inputs) == 0 {
		return nil, errors.New("no shard tree inputs")
	}
	scheme := make(types.ShardingScheme, 0, len(inputs))
	for _, in := range inputs {
		scheme = append(scheme, in.Shard)
	}
	if len(inputs) == 1 {
		scheme = types.ShardingScheme{} // single shard partition has empty scheme
	}
	order, err := types.CanonicalShardOrder(scheme)
	if err != nil {
		return nil, fmt.Errorf("canonical shard order: %w", err)
	}
	byShard := make(map[string]types.ShardTreeInput, len(inputs))
	for _, in := range inputs {
		byShard[in.Shard.Key()] = in
	}
	view := &types.PartitionViewV1{Version: types.PartitionViewVersionV1, PartitionID: partition}
	for _, id := range order {
		in, ok := byShard[id.Key()]
		if !ok {
			return nil, fmt.Errorf("no input for shard %q", id)
		}
		view.Leaves = append(view.Leaves, types.PartitionViewLeafV1{
			ShardID:       in.Shard,
			InputRecord:   in.IR,
			TRHash:        in.TRHash,
			ShardConfHash: in.ShardConfHash,
		})
	}
	// Clone detaches the view from the mutable shard state, MarshalCBOR validates the limits.
	data, err := view.Clone().MarshalCBOR()
	if err != nil {
		return nil, fmt.Errorf("encoding partition view: %w", err)
	}
	return data, nil
}

func (ss *ShardStates) shardingSchemes() (map[types.PartitionID]types.ShardingScheme, error) {
	if ss.schemes != nil {
		return ss.schemes, nil
	}

	schemes := map[types.PartitionID]types.ShardingScheme{}
	for k, v := range ss.States {
		if v.ShardID.Length() == 0 {
			if _, ok := schemes[k.PartitionID]; ok {
				return nil, fmt.Errorf("invalid sharding scheme for partition %s - empty shardID in a multi shard scheme", k.PartitionID)
			}
			schemes[k.PartitionID] = types.ShardingScheme{}
			continue
		}
		schemes[k.PartitionID] = append(schemes[k.PartitionID], v.ShardID)
	}

	for partitionID, shards := range schemes {
		if err := shards.IsValid(); err != nil {
			return nil, fmt.Errorf("invalid sharding scheme for partition %s: %w", partitionID, err)
		}
	}

	ss.schemes = schemes
	return schemes, nil
}

/*
changedShards is iterator over shards which had ChangeRequest on the round.
*/
func (ss ShardStates) changedShards() iter.Seq2[types.PartitionShardID, *ShardInfo] {
	return func(yield func(types.PartitionShardID, *ShardInfo) bool) {
		for k := range ss.Changed {
			if !yield(k, ss.States[k]) {
				return
			}
		}
	}
}

/*
ssItems is helper type for serializing shardStates - maps with complex key are not
handled correctly by the CBOR lib so we serialize it as a array.
*/
type ssItems struct {
	_       struct{} `cbor:",toarray"`
	Version uint32
	Data    []*ShardInfo
	Changes ShardSet
}

type ssItemsV2 struct {
	_       struct{} `cbor:",toarray"`
	Version uint32
	Data    []*ShardInfo
	Changes ShardSet
	Control *handoffstate.ControlState
}

type ssItemsV3 struct {
	_       struct{} `cbor:",toarray"`
	Version uint32
	Data    []*ShardInfo
	Changes ShardSet
	Control *handoffstate.ControlState
	Leader  *rctypes.LeaderState
}

func (ss ShardStates) MarshalCBOR() ([]byte, error) {
	d := ssItems{
		Version: 1,
		Data:    make([]*ShardInfo, len(ss.States)),
		Changes: ss.Changed,
	}
	idx := 0
	for _, si := range ss.States {
		d.Data[idx] = si
		idx++
	}
	if ss.Leader != nil {
		if ss.Control == nil {
			return nil, ErrNetworkProfile
		}
		version := uint32(3)
		if ss.Leader.Service != nil {
			version = 4
		}
		return types.Cbor.Marshal(ssItemsV3{Version: version, Data: d.Data, Changes: d.Changes, Control: ss.Control, Leader: ss.Leader})
	}
	if ss.Control != nil {
		return types.Cbor.Marshal(ssItemsV2{Version: 2, Data: d.Data, Changes: d.Changes, Control: ss.Control})
	}
	buf, err := types.Cbor.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("serializing shard states: %w", err)
	}
	return buf, nil
}

func (ss *ShardStates) UnmarshalCBOR(data []byte) error {
	var v2, v3 ssItemsV3 // v3 apart: a failed decode can leave it partly filled
	if err := types.Cbor.Unmarshal(data, &v3); err == nil {
		if v3.Control == nil || v3.Leader == nil ||
			(v3.Version != 3 && v3.Version != 4) || (v3.Version == 4) != (v3.Leader.Service != nil) {
			return errors.New("invalid leader-state shard state")
		}
		v2 = v3
	} else {
		var plain ssItemsV2
		if err := types.Cbor.Unmarshal(data, &plain); err == nil {
			if plain.Version != 2 || plain.Control == nil {
				return errors.New("invalid handoff shard state")
			}
			v2 = ssItemsV3{Version: plain.Version, Data: plain.Data, Changes: plain.Changes, Control: plain.Control}
		}
	}
	if v2.Version != 0 {
		ssn := ShardStates{States: make(map[types.PartitionShardID]*ShardInfo, len(v2.Data)), Changed: v2.Changes, Control: v2.Control, Leader: v2.Leader}
		for _, itm := range v2.Data {
			if itm == nil || rctypes.ReservedPartition(itm.PartitionID) {
				return errors.New("invalid handoff shard entry")
			}
			key := types.PartitionShardID{PartitionID: itm.PartitionID, ShardID: itm.ShardID.Key()}
			if _, duplicate := ssn.States[key]; duplicate {
				return errors.New("duplicate handoff shard entry")
			}
			ssn.States[key] = itm
		}
		*ss = ssn
		return nil
	}
	var d ssItems
	if err := types.Cbor.Unmarshal(data, &d); err != nil {
		return fmt.Errorf("decoding shard states: %w", err)
	}
	if d.Version != 1 {
		return fmt.Errorf("unsupported shard data version %d", d.Version)
	}
	ssn := ShardStates{
		States:  make(map[types.PartitionShardID]*ShardInfo, len(d.Data)),
		Changed: d.Changes,
	}
	for _, itm := range d.Data {
		ssn.States[types.PartitionShardID{PartitionID: itm.PartitionID, ShardID: itm.ShardID.Key()}] = itm
	}
	*ss = ssn
	return nil
}

func NewShardInfo(shardConf *types.PartitionDescriptionRecord, hashAlg crypto.Hash, identities ...[]assignment.Identity) (*ShardInfo, error) {
	shardConfHash, err := shardConf.Hash(hashAlg)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate shard conf hash: %w", err)
	}
	si := &ShardInfo{
		PartitionID:     shardConf.PartitionID,
		ShardID:         shardConf.ShardID,
		T2Timeout:       shardConf.T2Timeout,
		ShardConfHash:   shardConfHash,
		RootHash:        nil,
		PrevEpochFees:   types.RawCBOR{0xA0}, // CBOR map(0)
		LastCR:          nil,
		IR:              &types.InputRecord{Version: 1},
		PartitionParams: maps.Clone(shardConf.PartitionParams),
	}

	if si.PrevEpochStat, err = types.Cbor.Marshal(si.Stat); err != nil {
		return nil, fmt.Errorf("init previous epoch stat: %w", err)
	}

	si.resetFeeList(shardConf)

	if err = si.resetTrustBase(shardConf, hashAlg, shardConfHash); err != nil {
		return nil, fmt.Errorf("shard info init: %w", err)
	}

	if si.TR, err = newShardTechnicalRecord(shardConf, si.nodeIDs); err != nil {
		return nil, fmt.Errorf("failed to create technical record for shard %d-%s: %w", si.PartitionID, si.ShardID, err)
	}

	var ids []assignment.Identity
	if len(identities) == 1 {
		ids = identities[0]
	} else if _, embedded := shardConf.PartitionParams[EVMStakingIDsParam]; embedded {
		ids, err = evmOrderIdentities(shardConf, nil)
		if err != nil {
			return nil, err
		}
	}
	if err = si.bindEVMOrder(shardConf, ids, true); err != nil {
		return nil, err
	}
	return si, nil
}

func newShardTechnicalRecord(shardConf *types.PartitionDescriptionRecord, validators []string) (certification.TechnicalRecord, error) {
	if len(validators) == 0 {
		return certification.TechnicalRecord{}, errors.New("validator list empty")
	}

	tr := certification.TechnicalRecord{
		Round: 1,
		Epoch: shardConf.Epoch,
		// precalculated hash of CBOR(certification.StatisticalRecord{})
		StatHash: []uint8{0x24, 0xee, 0x26, 0xf4, 0xaa, 0x45, 0x48, 0x5f, 0x53, 0xaa, 0xb4, 0x77, 0x57, 0xd0, 0xb9, 0x71, 0x99, 0xa3, 0xd9, 0x5f, 0x50, 0xcb, 0x97, 0x9c, 0x38, 0x3b, 0x7e, 0x50, 0x24, 0xf9, 0x21, 0xff},
	}

	if !usesEVMOrder(shardConf) {
		tr.Leader = validators[0]
	}

	fees := map[string]uint64{}
	for _, v := range validators {
		fees[v] = 0
	}
	h := abhash.New(crypto.SHA256.New())
	h.WriteRaw(types.RawCBOR{0xA0}) // empty map
	h.Write(fees)

	var err error
	if tr.FeeHash, err = h.Sum(); err != nil {
		return tr, fmt.Errorf("calculating fee hash: %w", err)
	}

	return tr, nil
}

type ShardInfo struct {
	_             struct{} `cbor:",toarray"`
	PartitionID   types.PartitionID
	ShardID       types.ShardID
	T2Timeout     time.Duration
	ShardConfHash []byte
	RootHash      []byte // last certified root hash

	// statistical record of the previous epoch. As we only need
	// it for hashing we keep it in serialized representation
	PrevEpochStat types.RawCBOR

	// statistical record of the current epoch
	Stat certification.StatisticalRecord

	// per validator total, invariant fees of the previous epoch
	// but as with statistical record of the previous epoch we need it
	// for hashing so we keep it in serialized representation
	PrevEpochFees types.RawCBOR

	Fees map[string]uint64 // per validator summary fees of the current epoch

	// LastCR is the last response sent to the shard. Invariant: an execution parent carries the current committed certificate metadata of its
	// ancestry (BlockTree.Commit and NewBlockTree propagate the committed root's pair into every surviving descendant), independently of its
	// executing TR.
	LastCR *certification.CertificationResponse

	// latest change request data for creating next certificate
	IR *types.InputRecord
	TR certification.TechnicalRecord

	// PartitionParams contains proof configuration from PartitionDescriptionRecord.
	// Used for per-partition ZK proof verification settings.
	// NOTE: This field MUST remain at the end of the exported fields for backward
	// compatibility with CBOR deserialization of older data.
	PartitionParams map[string]string

	// AssignmentStart is the first authorized shard round in the EVM assignment. Zero for other partitions.
	AssignmentStart uint64
	evmOrder        *evmorder.Order

	nodeIDs   []string // sorted list of partition node IDs
	trustBase map[string]abcrypto.Verifier
	// requestCtx is the immutable request quorum context derived from the installed configuration (Q2): unit-weighted in
	// production. Like trustBase it is derived state, never serialised.
	requestCtx *quorumweight.RequestContext
}

// shardInfoV1 is used for CBOR serialization/deserialization with toarray format.
// This is the format without PartitionParams (pre-v2 format).
type shardInfoV1 struct {
	_             struct{} `cbor:",toarray"`
	PartitionID   types.PartitionID
	ShardID       types.ShardID
	T2Timeout     time.Duration
	ShardConfHash []byte
	RootHash      []byte
	PrevEpochStat types.RawCBOR
	Stat          certification.StatisticalRecord
	PrevEpochFees types.RawCBOR
	Fees          map[string]uint64
	LastCR        *certification.CertificationResponse
	IR            *types.InputRecord
	TR            certification.TechnicalRecord
}

// shardInfoV2 is used for CBOR serialization/deserialization with toarray format.
// This is the format with PartitionParams (v2 format).
type shardInfoV2 struct {
	_               struct{} `cbor:",toarray"`
	PartitionID     types.PartitionID
	ShardID         types.ShardID
	T2Timeout       time.Duration
	ShardConfHash   []byte
	RootHash        []byte
	PrevEpochStat   types.RawCBOR
	Stat            certification.StatisticalRecord
	PrevEpochFees   types.RawCBOR
	Fees            map[string]uint64
	LastCR          *certification.CertificationResponse
	IR              *types.InputRecord
	TR              certification.TechnicalRecord
	PartitionParams map[string]string
}

// MarshalCBOR implements cbor.Marshaler for ShardInfo.
// Always uses the v2 format (with PartitionParams).
func (si ShardInfo) MarshalCBOR() ([]byte, error) {
	v2 := shardInfoV2{
		PartitionID:     si.PartitionID,
		ShardID:         si.ShardID,
		T2Timeout:       si.T2Timeout,
		ShardConfHash:   si.ShardConfHash,
		RootHash:        si.RootHash,
		PrevEpochStat:   si.PrevEpochStat,
		Stat:            si.Stat,
		PrevEpochFees:   si.PrevEpochFees,
		Fees:            si.Fees,
		LastCR:          si.LastCR,
		IR:              si.IR,
		TR:              si.TR,
		PartitionParams: si.PartitionParams,
	}
	if si.AssignmentStart != 0 {
		var pair []byte
		if si.LastCR != nil {
			pair = si.LastCR.QualityPair
		}
		if si.AssignmentStart > si.TR.Round || (si.Stat.Summary == nil && pair != nil) {
			return nil, ErrNetworkProfile
		}
		return types.Cbor.Marshal([]any{uint64(4), v2, pair, si.AssignmentStart})
	}
	if si.Stat.Summary != nil {
		var pair []byte
		if si.LastCR != nil {
			pair = si.LastCR.QualityPair
		}
		return types.Cbor.Marshal([]any{uint64(3), v2, pair})
	}
	return types.Cbor.Marshal(v2)
}

// UnmarshalCBOR implements cbor.Unmarshaler for ShardInfo.
// Supports both v1 (without PartitionParams) and v2 (with PartitionParams) formats.
func (si *ShardInfo) UnmarshalCBOR(data []byte) error {
	// Try v2 format first (with PartitionParams)
	var v2 shardInfoV2
	var governed bool
	var pair []byte
	var decodeErr error
	var start uint64
	if len(data) != 0 && data[0] == 0x84 {
		var envelope struct {
			_       struct{} `cbor:",toarray"`
			Version uint64
			State   shardInfoV2
			Pair    []byte
			Start   uint64
		}
		if err := types.Cbor.Unmarshal(data, &envelope); err != nil {
			return err
		}
		if envelope.Version != 4 || envelope.Start == 0 || (envelope.State.Stat.Summary == nil && envelope.Pair != nil) {
			return ErrNetworkProfile
		}
		v2, pair, governed, start = envelope.State, envelope.Pair, envelope.State.Stat.Summary != nil, envelope.Start
	} else if len(data) != 0 && data[0] == 0x83 {
		var envelope struct {
			_       struct{} `cbor:",toarray"`
			Version uint64
			State   shardInfoV2
			Pair    []byte
		}
		if err := types.Cbor.Unmarshal(data, &envelope); err != nil {
			return err
		}
		if envelope.Version != 3 || envelope.State.Stat.Summary == nil {
			return ErrNetworkProfile
		}
		v2, pair, governed = envelope.State, envelope.Pair, true
	} else {
		decodeErr = types.Cbor.Unmarshal(data, &v2)
	}
	if decodeErr == nil {
		if (v2.Stat.Summary != nil) != governed {
			return ErrNetworkProfile
		}
		si.PartitionID = v2.PartitionID
		si.ShardID = v2.ShardID
		si.T2Timeout = v2.T2Timeout
		si.ShardConfHash = v2.ShardConfHash
		si.RootHash = v2.RootHash
		si.PrevEpochStat = v2.PrevEpochStat
		si.Stat = v2.Stat
		si.PrevEpochFees = v2.PrevEpochFees
		si.Fees = v2.Fees
		si.LastCR = v2.LastCR
		if si.LastCR != nil {
			si.LastCR.QualityPair = pair
		} else if pair != nil {
			return ErrNetworkProfile
		}
		si.IR = v2.IR
		si.TR = v2.TR
		si.PartitionParams = v2.PartitionParams
		si.AssignmentStart, si.evmOrder = start, nil
		return nil
	}

	// Fall back to v1 format (without PartitionParams)
	var v1 shardInfoV1
	if err := types.Cbor.Unmarshal(data, &v1); err != nil {
		return fmt.Errorf("decoding ShardInfo: %w", err)
	}

	si.PartitionID = v1.PartitionID
	si.ShardID = v1.ShardID
	si.T2Timeout = v1.T2Timeout
	si.ShardConfHash = v1.ShardConfHash
	si.RootHash = v1.RootHash
	si.PrevEpochStat = v1.PrevEpochStat
	si.Stat = v1.Stat
	si.PrevEpochFees = v1.PrevEpochFees
	si.Fees = v1.Fees
	si.LastCR = v1.LastCR
	si.IR = v1.IR
	si.TR = v1.TR
	si.PartitionParams = nil // v1 format doesn't have this field
	si.AssignmentStart, si.evmOrder = 0, nil
	return nil
}

func (si *ShardInfo) resetFeeList(shardConf *types.PartitionDescriptionRecord) {
	fees := make(map[string]uint64)
	for _, n := range shardConf.Validators {
		fees[n.NodeID] = 0
	}
	si.Fees = fees
}

// resetTrustBase derives the verifiers and the request quorum context from shardConf. The context is bound to committed,
// the configuration hash the caller has authenticated for shardConf (the ShardInfo's own ShardConfHash wherever the site
// verifies it); shardConf must hash to it under hashAlg. Every validator must be unit-weight: a non-unit configuration is
// refused, not normalised, except a weighted EVM assignment, which has no request context here (see below).
func (si *ShardInfo) resetTrustBase(shardConf *types.PartitionDescriptionRecord, hashAlg crypto.Hash, committed []byte) error {
	if weightedEVM(shardConf) {
		// A coupled EVM assignment with weights: only a verified Q3 activation installs one (ordinary configurations are unit by
		// their own validity rule). The members and their verifiers are installed and no unit request context: counting under it is
		// refused (errNoRequestContext), never a fallback to counting members, and the weighted count is the request view's, which
		// derives it from the activation's coupling.
		if h, err := shardConf.Hash(hashAlg); err != nil || len(committed) == 0 || !bytes.Equal(h, committed) {
			return fmt.Errorf("request quorum context: %w: configuration is not the committed one", quorumweight.ErrRequestContext)
		}
		si.requestCtx = nil
	} else {
		reqCtx, err := quorumweight.NewUnitRequestContext(shardConf, hashAlg, committed)
		if err != nil {
			return fmt.Errorf("request quorum context: %w", err)
		}
		si.requestCtx = reqCtx
	}
	si.nodeIDs = make([]string, 0, len(shardConf.Validators))
	si.trustBase = make(map[string]abcrypto.Verifier)
	for _, v := range shardConf.Validators {
		ver, err := v.SigVerifier()
		if err != nil {
			return fmt.Errorf("creating verifier for validator %q: %w", v.NodeID, err)
		}
		si.trustBase[v.NodeID] = ver
		si.nodeIDs = append(si.nodeIDs, v.NodeID)
	}
	slices.Sort(si.nodeIDs)

	return si.IsValid()
}

// weightedEVM reports whether conf is an EVM-type configuration with a non-unit validator weight. An aggregator configuration is
// never weighted: it falls through to the unit rule, which refuses it.
func weightedEVM(conf *types.PartitionDescriptionRecord) bool {
	if conf == nil || conf.PartitionTypeID != epochtrust.EVMPartitionTypeID {
		return false
	}
	return slices.ContainsFunc(conf.Validators, func(v *types.NodeInfo) bool { return v != nil && v.Stake != 1 })
}

// checkAppliedConfiguration is the invariant of every executed shard state: the applied configuration is the one in effect at the
// state's execution round (the caller resolved conf at that round, or at the ordered round for a terminal checkpoint), the technical
// record announces its epoch, the fee map names exactly its members and the TR's fee/stat commitments are those of the accumulators.
// A state that was stored, recovered or imported under another rule (a switch not applied, an announced-but-not-installed epoch, an
// edited or foreign configuration) fails here, before anything is published.
func (si *ShardInfo) checkAppliedConfiguration(conf *types.PartitionDescriptionRecord, hashAlg crypto.Hash) error {
	h, err := conf.Hash(hashAlg)
	if err != nil {
		return fmt.Errorf("hashing the configuration: %w", err)
	}
	if !bytes.Equal(h, si.ShardConfHash) {
		return fmt.Errorf("%w: applied configuration %x, in effect %x", ErrShardConfMismatch, si.ShardConfHash, h)
	}
	if si.TR.Epoch != conf.Epoch {
		return fmt.Errorf("%w: technical record announces epoch %d, the applied configuration is epoch %d", ErrShardEpoch, si.TR.Epoch, conf.Epoch)
	}
	if len(si.Fees) != len(conf.Validators) {
		return fmt.Errorf("%w: the fee map has %d members, the configuration %d", ErrShardConfMismatch, len(si.Fees), len(conf.Validators))
	}
	for _, v := range conf.Validators {
		if _, ok := si.Fees[v.NodeID]; !ok {
			return fmt.Errorf("%w: the fee map does not name validator %s of the applied configuration", ErrShardConfMismatch, v.NodeID)
		}
	}
	if fee, err := si.feeHash(crypto.SHA256); err != nil || !bytes.Equal(fee, si.TR.FeeHash) {
		return fmt.Errorf("%w: fee accumulator differs from the technical record", ErrControlCheckpoint)
	}
	if stat, err := si.statHash(crypto.SHA256); err != nil || !bytes.Equal(stat, si.TR.StatHash) {
		return fmt.Errorf("%w: statistics differ from the technical record", ErrControlCheckpoint)
	}
	return nil
}

// IsMember reports whether nodeID is a member of the INSTALLED configuration, by the installed verifiers. Unlike SignerWeight it does not
// need a unit request context, so it answers for a weighted EVM assignment too (which installs members and verifiers and no context).
func (si *ShardInfo) IsMember(nodeID string) bool {
	_, ok := si.trustBase[nodeID]
	return ok
}

// RequestContext is the immutable request quorum context of the installed configuration (nil until resetTrustBase ran).
func (si *ShardInfo) RequestContext() *quorumweight.RequestContext { return si.requestCtx }

func (si *ShardInfo) IsValid() error {
	if n := len(si.Fees); n != len(si.nodeIDs) {
		return fmt.Errorf("shard has %d nodes but fee list contains %d nodes", len(si.nodeIDs), n)
	}
	if si.LastCR != nil {
		if err := si.LastCR.IsValid(); err != nil {
			return fmt.Errorf("last certification response is invalid: %w", err)
		}
	}
	return nil
}

// ConfigHistory is the authenticated shard configuration history a switch is validated against: the configuration a hash names. A
// missing entry is an error, never "unchanged".
type ConfigHistory interface {
	ShardConfigByHash(partition types.PartitionID, shard types.ShardID, hash []byte, hashAlg crypto.Hash) (*types.PartitionDescriptionRecord, error)
}

var (
	// ErrShardEpoch reports a configuration that does not advance the shard's applied epoch: a backward epoch, or the same epoch under
	// another configuration.
	ErrShardEpoch = errors.New("shard configuration does not advance the applied epoch")
	// ErrShardSwitching refuses a request for a shard whose configuration switches in the block that carries it.
	ErrShardSwitching = errors.New("shard configuration switches in this block: no request is applied to it")
	// ErrShardRoundOverflow refuses a shard attempt round that would wrap.
	ErrShardRoundOverflow = errors.New("shard round overflow")
	// ErrConfigHistory reports an applied configuration the trusted history does not name (missing, ambiguous or unreadable): never "unchanged".
	ErrConfigHistory = errors.New("the applied configuration is not in the trusted history")
)

// advanceShardConfiguration is the one transition operation of a shard's applied configuration. The applied configuration is named by
// the ShardInfo's ShardConfHash and nothing else: IR.Epoch (which stays old through delayed acknowledgement and T2 repeats) and the
// announced TR epoch never decide it. Same hash: a clone, whatever the IR. A newer epoch E: installed directly, even if E > e+1, with
// no intermediate state and no synthetic acknowledgement; the IR and RootHash stay, the hash/timeout/parameters/members/verifiers/request
// context are the target's, the accounting rotates once (previous applied epoch = the parent's current accumulators, current = zero for
// the target's members) and the technical record announces E with the shard round advanced once, the target set's leader and the fee/stat
// commitments of the new accumulators. A backward epoch, or the same epoch under another hash, is an error.
func advanceShardConfiguration(parent *ShardInfo, target *types.PartitionDescriptionRecord, hashAlg crypto.Hash) (*ShardInfo, bool, error) {
	return advanceShardConfigurationHistory(parent, target, hashAlg, (*ShardInfo).resetTrustBase, nil)
}

func advanceShardConfigurationWith(parent *ShardInfo, target *types.PartitionDescriptionRecord, hashAlg crypto.Hash,
	reset func(*ShardInfo, *types.PartitionDescriptionRecord, crypto.Hash, []byte) error, identities ...[]assignment.Identity) (*ShardInfo, bool, error) {
	return advanceShardConfigurationHistory(parent, target, hashAlg, reset, nil, identities...)
}

// advanceShardConfigurationHistory is advanceShardConfiguration with the derivation of the successor's trust base supplied (production:
// resetTrustBase; the request view derives a record from a weighted fixture configuration with resetMembers) and, when history is
// given, the validation of the applied configuration a real switch leaves: the hash must name a stored configuration of this shard whose
// epoch is the ShardInfo's TR epoch.
func advanceShardConfigurationHistory(parent *ShardInfo, target *types.PartitionDescriptionRecord, hashAlg crypto.Hash,
	reset func(*ShardInfo, *types.PartitionDescriptionRecord, crypto.Hash, []byte) error, history ConfigHistory, identities ...[]assignment.Identity) (*ShardInfo, bool, error) {
	if parent == nil || target == nil {
		return nil, false, errors.New("shard configuration advance needs a shard state and a target configuration")
	}
	on := usesEVMOrder(target)
	if on != (parent.AssignmentStart != 0) {
		return nil, false, ErrNetworkProfile
	}
	targetHash, err := target.Hash(hashAlg)
	if err != nil {
		return nil, false, fmt.Errorf("failed to calculate shard conf hash: %w", err)
	}
	if bytes.Equal(parent.ShardConfHash, targetHash) {
		same := *parent
		same.Fees = maps.Clone(parent.Fees)
		if on && same.evmOrder == nil {
			if err := same.restoreEVMOrder(target, history); err != nil {
				return nil, false, err
			}
		}
		return &same, false, nil
	}
	if target.Epoch <= parent.TR.Epoch {
		return nil, false, fmt.Errorf("%w: applied epoch %d, target epoch %d under another configuration", ErrShardEpoch, parent.TR.Epoch, target.Epoch)
	}
	if history != nil {
		applied, err := history.ShardConfigByHash(parent.PartitionID, parent.ShardID, parent.ShardConfHash, hashAlg)
		if err != nil {
			return nil, false, fmt.Errorf("%w: %x: %w", ErrConfigHistory, parent.ShardConfHash, err)
		}
		if applied == nil || applied.Epoch != parent.TR.Epoch {
			return nil, false, fmt.Errorf("%w: the applied configuration %x does not describe epoch %d preceding the target", ErrShardEpoch, parent.ShardConfHash, parent.TR.Epoch)
		}
	}
	if parent.TR.Round == ^uint64(0) {
		return nil, false, ErrShardRoundOverflow
	}
	next := &ShardInfo{
		PartitionID:     target.PartitionID,
		ShardID:         target.ShardID,
		T2Timeout:       target.T2Timeout,
		ShardConfHash:   targetHash,
		RootHash:        parent.RootHash,
		LastCR:          parent.LastCR,
		IR:              parent.IR,
		TR:              parent.TR,
		PartitionParams: maps.Clone(target.PartitionParams),
	}
	if next.PrevEpochFees, err = types.Cbor.Marshal(parent.Fees); err != nil {
		return nil, false, fmt.Errorf("encoding previous epoch fees: %w", err)
	}
	if next.PrevEpochStat, err = types.Cbor.Marshal(parent.Stat); err != nil {
		return nil, false, fmt.Errorf("encoding previous epoch stat: %w", err)
	}
	next.resetFeeList(target)
	if err = reset(next, target, hashAlg, targetHash); err != nil {
		return nil, false, fmt.Errorf("initializing shard trustbase: %w", err)
	}
	next.TR.Epoch = target.Epoch
	next.TR.Round = parent.TR.Round + 1
	if next.TR.FeeHash, err = next.feeHash(crypto.SHA256); err != nil {
		return nil, false, fmt.Errorf("hashing fees: %w", err)
	}
	if next.TR.StatHash, err = next.statHash(crypto.SHA256); err != nil {
		return nil, false, fmt.Errorf("hashing statistics: %w", err)
	}
	if on {
		var ids []assignment.Identity
		if len(identities) == 1 {
			ids = identities[0]
		} else {
			ids, err = evmOrderIdentities(target, history)
			if err != nil {
				return nil, false, err
			}
		}
		if err = next.bindEVMOrder(target, ids, true); err != nil {
			return nil, false, err
		}
	} else if next.TR.Leader, err = next.selectLeader(next.TR.Round); err != nil {
		return nil, false, err
	}
	return next, true, nil
}

/*
nextRound advances the TR of the ShardInfo into the next round, ready to be used for generating CertificationResponse, within the
applied configuration: it applies the admitted request to the accounting and never detects, announces or builds a configuration change
(advanceShardConfiguration is the only operation that does).
*/
func (si *ShardInfo) nextRound(req *certification.BlockCertificationRequest) (err error) {
	if si.TR.Round == ^uint64(0) {
		return ErrShardRoundOverflow
	}
	// timeout IRChangeRequest doesn't have BlockCertificationRequest
	if req != nil {
		si.update(req, si.TR.Leader)
	}
	if si.TR.FeeHash, err = si.feeHash(crypto.SHA256); err != nil {
		return fmt.Errorf("hashing fees: %w", err)
	}
	if si.TR.StatHash, err = si.statHash(crypto.SHA256); err != nil {
		return fmt.Errorf("hashing statistics: %w", err)
	}
	si.TR.Round++
	si.TR.Leader, err = si.selectLeader(si.TR.Round)
	return err
}

/*
StatHash returns hash of the StatisticalRecord, suitable
for use in Technical Record.
*/
func (si *ShardInfo) statHash(algo crypto.Hash) ([]byte, error) {
	h := abhash.New(algo.New())
	h.WriteRaw(si.PrevEpochStat)
	h.Write(si.Stat)
	return h.Sum()
}

func (si *ShardInfo) feeHash(algo crypto.Hash) ([]byte, error) {
	h := abhash.New(algo.New())
	h.WriteRaw(si.PrevEpochFees)
	h.Write(si.Fees)
	return h.Sum()
}

func (si *ShardInfo) update(req *certification.BlockCertificationRequest, leader string) {
	si.RootHash = req.InputRecord.Hash
	si.Fees[leader] += req.InputRecord.SumOfEarnedFees

	if !bytes.Equal(req.InputRecord.Hash, req.InputRecord.PreviousHash) {
		si.Stat.Blocks += 1
	}
	si.Stat.BlockFees += req.InputRecord.SumOfEarnedFees
	si.Stat.BlockSize += req.BlockSize
	si.Stat.StateSize += req.StateSize
	si.Stat.MaxFee = max(si.Stat.MaxFee, req.InputRecord.SumOfEarnedFees)
	si.Stat.MaxBlockSize = max(si.Stat.MaxBlockSize, req.BlockSize)
	si.Stat.MaxStateSize = max(si.Stat.MaxStateSize, req.StateSize)
}

// malformedRequest keeps the text and the identities of err and additionally matches rctypes.ErrInvalidRequest.
type malformedRequest struct{ err error }

func (e malformedRequest) Error() string   { return e.err.Error() }
func (e malformedRequest) Unwrap() []error { return []error{e.err, rctypes.ErrInvalidRequest} }

// FreshInRootEpoch is the activation freshness rule of a shard request (#1036): in root epoch rootEpoch a request is admitted (collected or
// executed) only once the shard's committed certificate is of that root epoch. Every root epoch after the genesis one recertifies every shard
// in its first ordinary block (the epoch anchor's child marks them all changed), so the requests of the new epoch build on that certificate;
// until it is the committed one, a request that matches the shard's context is one of the closed epoch, built without the transition the
// new epoch's first block carries. A root-only activation changes nothing else a request is checked against, so nothing else refuses it.
//
// It depends on the committed certificate and the root epoch only, never on a request view: the view and the legacy paths, at collection
// and at execution, apply the same rule. The genesis root epoch has nothing before it, and a shard without a certificate is refused elsewhere.
func (si *ShardInfo) FreshInRootEpoch(rootEpoch uint64) error {
	if si == nil || si.LastCR == nil {
		return nil
	}
	return FreshCertificate(si.LastCR.UC.GetRootEpoch(), rootEpoch)
}

// FreshCertificate is the rule of FreshInRootEpoch for a shard whose committed certificate is of root epoch built: a request view applies it
// to the parent certificate it resolved (RequestRoundView.PrevRootEpoch).
func FreshCertificate(built, rootEpoch uint64) error {
	if rootEpoch <= rctypes.GenesisRootEpoch || built >= rootEpoch {
		return nil
	}
	return fmt.Errorf("%w: %w: the shard is certified in root epoch %d, root epoch %d is installed and has not recertified it yet",
		ErrStaleRequestContext, ErrRequestBeforeActivation, built, rootEpoch)
}

// ValidRequest checks signature, membership and continuity of a request. A signer that is not a member and a bad signature
// keep their own identities; every other refusal (a nil or malformed request, another shard, stale continuity) also matches
// rctypes.ErrInvalidRequest, preserving the underlying error.
func (si *ShardInfo) ValidRequest(req *certification.BlockCertificationRequest) error {
	err := si.validRequest(req)
	if err == nil || errors.Is(err, ErrNodeNotInTrustBase) || errors.Is(err, quorumweight.ErrInvalidSignature) {
		return err
	}
	return malformedRequest{err}
}

func (si *ShardInfo) validRequest(req *certification.BlockCertificationRequest) error {
	// req.IsValid checks that req is not nil and comes from valid validator.
	// It also calls IR.IsValid which implements (CR.IR.h = CR.IR.h′) = (CR.IR.hB = ⊥)
	// check so we do not repeat it here.
	if req == nil {
		return fmt.Errorf("invalid certification request: %w", certification.ErrBlockCertificationRequestIsNil)
	}
	if err := si.Verify(req.NodeID, func(v abcrypto.Verifier) error { return req.IsValid(signatureVerifier{v}) }); err != nil {
		return fmt.Errorf("invalid certification request: %w", err)
	}

	if req.PartitionID != si.PartitionID || !req.ShardID.Equal(si.ShardID) {
		return fmt.Errorf("request of shard %s-%s but ShardInfo of %s-%s", req.PartitionID, req.ShardID, si.PartitionID, si.ShardID)
	}

	// a shard whose last certification response is unknown (never certified, or recovered from a state message
	// which carried no UC/TR for it) can not be extended: the request is refused, the node must not crash
	if si.LastCR == nil {
		return errors.New("shard has no certification response yet")
	}
	if req.IRRound() != si.LastCR.Technical.Round {
		return fmt.Errorf("expected round %d, got %d", si.LastCR.Technical.Round, req.IRRound())
	}
	if req.InputRecord.Epoch != si.LastCR.Technical.Epoch {
		return fmt.Errorf("expected epoch %d, got %d", si.LastCR.Technical.Epoch, req.InputRecord.Epoch)
	}

	if !bytes.Equal(req.IRPreviousHash(), si.RootHash) {
		return errors.New("request has different root hash for last certified state")
	}

	// CR.IR.t = SI[β,σ].UC_.Cr.t – time reference is equal to the time field of the previous unicity seal
	if req.InputRecord.Timestamp != si.LastCR.UC.UnicitySeal.Timestamp {
		return fmt.Errorf("IR timestamp %d doesn't match UnicitySeal timestamp %d", req.InputRecord.Timestamp, si.LastCR.UC.UnicitySeal.Timestamp)
	}

	return nil
}

// errNoRequestContext is the refusal to count requests of a shard that has no request context installed: never a fallback
// to counting members.
var errNoRequestContext = fmt.Errorf("%w: no request context installed", quorumweight.ErrRequestContext)

// The weights requests are counted with are the installed request context's (unit in production, A). A ShardInfo without
// one has no members, no weight and no threshold, and counts nothing.

// MemberCount is the number of members of the installed context.
func (si *ShardInfo) MemberCount() int {
	if si.requestCtx == nil {
		return 0
	}
	return si.requestCtx.MemberCount()
}

// TotalWeight is W of the installed context.
func (si *ShardInfo) TotalWeight() uint64 {
	if si.requestCtx == nil {
		return 0
	}
	return si.requestCtx.TotalWeight()
}

// Threshold is Q of the installed context.
func (si *ShardInfo) Threshold() uint64 {
	if si.requestCtx == nil {
		return 0
	}
	return si.requestCtx.Threshold()
}

// SignerWeight is the weight of a member of the installed context; a non-member is quorumweight.ErrUnknownSigner.
func (si *ShardInfo) SignerWeight(id string) (uint64, error) {
	if si.requestCtx == nil {
		return 0, errNoRequestContext
	}
	return si.requestCtx.SignerWeight(id)
}

// Identity is the assignment identity the requests are tagged with.
func (si *ShardInfo) Identity() string {
	if si.requestCtx == nil {
		return ""
	}
	return si.requestCtx.Identity()
}

// RoundTag is the shard round and anchor the shard's next requests build on, the same tag a view of the shard carries.
func (si *ShardInfo) RoundTag() string {
	if si.LastCR == nil {
		return ""
	}
	return roundTag(si.LastCR.Technical.Round, si.LastCR.Technical.Epoch, si.RootHash, si.LastCR.UC.UnicitySeal.Timestamp)
}

func (si *ShardInfo) GetQuorum() uint64 {
	// at least 50%
	return (uint64(len(si.trustBase)) / 2) + 1
}

func (si *ShardInfo) GetTotalNodes() uint64 {
	return uint64(len(si.trustBase))
}

// ErrNodeNotInTrustBase is the refusal of a node the shard's installed validator set does not contain: a
// retired or superseded key, or one that never belonged. The message text is unchanged (the lanes match it).
var ErrNodeNotInTrustBase error = notInTrustBase{}

// notInTrustBase also matches quorumweight.ErrUnknownSigner, the sentinel of a signer that is not a member.
type notInTrustBase struct{}

func (notInTrustBase) Error() string        { return "not in the trustbase of the shard" }
func (notInTrustBase) Is(target error) bool { return target == quorumweight.ErrUnknownSigner }

// signatureVerifier marks a failed signature check as quorumweight.ErrInvalidSignature, so a forged request is told from
// a structurally invalid one.
type signatureVerifier struct{ abcrypto.Verifier }

func (v signatureVerifier) VerifyBytes(sig, data []byte) error {
	if err := v.Verifier.VerifyBytes(sig, data); err != nil {
		return invalidSignature{err}
	}
	return nil
}

// invalidSignature keeps the verifier's error text (the lanes match it) and matches quorumweight.ErrInvalidSignature.
type invalidSignature struct{ err error }

func (e invalidSignature) Error() string   { return e.err.Error() }
func (e invalidSignature) Unwrap() []error { return []error{e.err, quorumweight.ErrInvalidSignature} }

func (si *ShardInfo) Verify(nodeID string, f func(v abcrypto.Verifier) error) error {
	if v, ok := si.trustBase[nodeID]; ok {
		return f(v)
	}
	return fmt.Errorf("node %q is %w", nodeID, ErrNodeNotInTrustBase)
}

func (si *ShardInfo) selectLeader(seed uint64) (string, error) {
	if si.AssignmentStart != 0 {
		seat, err := si.evmOrder.AtRound(si.AssignmentStart, seed)
		return seat.NodeID, err
	}
	if len(si.nodeIDs) == 0 {
		return "", evmorder.ErrOrder
	}
	// TODO: if rootHash is nil for new shard, leader is predictable
	extra := si.RootHash
	if len(extra) >= 4 {
		seed += (uint64(extra[0]) | uint64(extra[1])<<8 | uint64(extra[2])<<16 | uint64(extra[3])<<24)
	}
	peerCount := uint64(len(si.nodeIDs))

	return si.nodeIDs[seed%peerCount], nil
}

type (
	ShardSet map[types.PartitionShardID]struct{}

	/*
	   shardSetItem is helper type for serializing ShardSet - map with complex key
	   is not handled properly by the CBOR library so we serialize it as array.
	*/
	shardSetItem struct {
		_         struct{} `cbor:",toarray"`
		Partition types.PartitionID
		Shard     []byte
	}
)

func (ss ShardSet) MarshalCBOR() ([]byte, error) {
	// map with complex key is not handled properly by the CBOR library so we serialize it as array
	d := make([]shardSetItem, len(ss))
	idx := 0
	for k := range ss {
		d[idx].Partition = k.PartitionID
		d[idx].Shard = []byte(k.ShardID)
		idx++
	}
	buf := bytes.Buffer{}
	if err := types.Cbor.Encode(&buf, d); err != nil {
		return nil, fmt.Errorf("encoding shard set data: %w", err)
	}
	return buf.Bytes(), nil
}

func (ss *ShardSet) UnmarshalCBOR(data []byte) error {
	var d []shardSetItem
	if err := types.Cbor.Unmarshal(data, &d); err != nil {
		return fmt.Errorf("decoding shard set data: %w", err)
	}
	ssn := make(ShardSet, len(d))
	for _, itm := range d {
		ssn[types.PartitionShardID{PartitionID: itm.Partition, ShardID: string(itm.Shard)}] = struct{}{}
	}
	*ss = ssn
	return nil
}
