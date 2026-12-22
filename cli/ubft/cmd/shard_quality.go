package cmd

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sync"

	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

const qualityProfileParam = "validator_quality_profile"

// shardQualityHistory resolves the installed assignment from the pinned
// genesis and the runtime's verified handoff history. The cache holds only
// immutable assignment objects, indexed by verified root epoch.
type shardQualityHistory struct {
	profile           quality.Profile
	genesis           *types.PartitionDescriptionRecord
	genesisRoot       uint64
	genesisAssignment *quality.Assignment
	genesisIDs        []assignment.Identity
	runtime           *q3active.Runtime
	mu                sync.Mutex
	assignments       map[uint64]quality.RecordContext
}

func qualityAssignment(ids []assignment.Identity) (*quality.Assignment, error) {
	members := make([]continuity.Member, len(ids))
	for i, id := range ids {
		if len(id.StakingID) != 32 {
			return nil, quality.ErrBounds
		}
		members[i] = continuity.Member{ID: continuity.StakingID(id.StakingID), RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID, EVMKey: id.EVMKey, Weight: id.Weight}
	}
	return quality.NewAssignment(members)
}

func newShardQualityHistory(conf *types.PartitionDescriptionRecord, tb *types.RootTrustBaseV1, identities string, rt *q3active.Runtime) (*shardQualityHistory, error) {
	var profile quality.Profile
	switch conf.PartitionParams[qualityProfileParam] {
	case "":
		return nil, nil
	case "1":
		profile = quality.TestProfile
	case "2":
		profile = quality.MainProfile
	default:
		return nil, quality.ErrBounds
	}
	if rt == nil || identities == "" {
		return nil, fmt.Errorf("%w: governed shard requires verified epoch history and genesis identity records", quality.ErrMissing)
	}
	ids, _, err := readIdentities(identities)
	if err != nil {
		return nil, err
	}
	if err = checkGenesisIdentities(ids, tb, conf); err != nil {
		return nil, err
	}
	a, err := qualityAssignment(ids)
	if err != nil {
		return nil, err
	}
	// PR F's immutable principal snapshot includes the acknowledged quality
	// assignment digest. It binds the genesis identity preimages to the PDR,
	// which the checked execution genesis and root certificates commit to.
	encoded := conf.PartitionParams["validator_quality_genesis_principals"]
	if len(encoded) != 2+64*(4+a.Size()) || encoded[:2] != "0x" {
		return nil, quality.ErrMissing
	}
	pin, err := hex.DecodeString(encoded[2:])
	digest := a.Digest()
	if err != nil || "0x"+hex.EncodeToString(pin) != encoded || !bytes.Equal(pin[:24], make([]byte, 24)) || binary.BigEndian.Uint64(pin[24:32]) != conf.Epoch || !bytes.Equal(pin[32:64], digest[:]) ||
		!bytes.Equal(pin[64:88], make([]byte, 24)) || binary.BigEndian.Uint64(pin[88:96]) != 96 || !bytes.Equal(pin[96:120], make([]byte, 24)) || binary.BigEndian.Uint64(pin[120:128]) != uint64(a.Size()) {
		return nil, quality.ErrMismatch
	}
	return &shardQualityHistory{profile: profile, genesis: conf, genesisRoot: tb.GetEpoch(), genesisAssignment: a, genesisIDs: ids, runtime: rt, assignments: make(map[uint64]quality.RecordContext)}, nil
}

func (h *shardQualityHistory) recordContext(summary quality.Summary) (quality.RecordContext, error) {
	if summary.Profile != h.profile {
		return quality.RecordContext{}, quality.ErrMismatch
	}
	entry, err := h.runtime.History().ForEpoch(summary.RootEpoch)
	if err != nil {
		return quality.RecordContext{}, err
	}
	if err = h.runtime.Admit(summary.RootEpoch); err != nil {
		return quality.RecordContext{}, err
	}
	if summary.ObservationRound != 0 {
		if err := h.runtime.History().Ordinary(summary.RootEpoch, summary.ObservationRound); err != nil {
			return quality.RecordContext{}, quality.ErrStale
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	c, ok := h.assignments[summary.RootEpoch]
	if !ok {
		conf, a, ids := h.genesis, h.genesisAssignment, h.genesisIDs
		if raw := entry.AssignmentPreimage(); len(raw) != 0 {
			candidate, err := assignment.DecodeCommittedCandidate(raw)
			if err != nil {
				return quality.RecordContext{}, err
			}
			var pdr types.PartitionDescriptionRecord
			if err = types.Cbor.Unmarshal(candidate.Assignment, &pdr); err != nil {
				return quality.RecordContext{}, err
			}
			if pdr.NetworkID != conf.NetworkID || pdr.PartitionID != conf.PartitionID || !pdr.ShardID.Equal(conf.ShardID) || pdr.PartitionParams[qualityProfileParam] != conf.PartitionParams[qualityProfileParam] {
				return quality.RecordContext{}, quality.ErrMismatch
			}
			conf, ids = &pdr, candidate.Identities
			a, err = qualityAssignment(ids)
			if err != nil {
				return quality.RecordContext{}, err
			}
		}
		if err := checkGenesisIdentities(ids, entry.Projection(), conf); err != nil {
			return quality.RecordContext{}, err
		}
		c = quality.RecordContext{Profile: h.profile, RootEpoch: summary.RootEpoch, ShardEpoch: conf.Epoch, Assignment: a}
		h.assignments[summary.RootEpoch] = c
	}
	if c.ShardEpoch != summary.ShardEpoch {
		return quality.RecordContext{}, quality.ErrMismatch
	}
	c.ObservationRound = summary.ObservationRound
	return c, nil
}

// verify is invoked only after ordinary UC authentication. A historical
// record uses the assignment of its own issuing epoch, not the live roster.
func (h *shardQualityHistory) verify(_ context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
	if uc == nil || uc.UnicitySeal == nil || uc.UnicityTreeCertificate == nil || uc.UnicitySeal.NetworkID != h.genesis.NetworkID || uc.GetPartitionID() != h.genesis.PartitionID || !uc.GetShardID().Equal(h.genesis.ShardID) {
		return quality.ErrMismatch
	}
	p, err := certification.CheckQualityPair(uc, tr, raw)
	if err != nil {
		return err
	}
	current, previous := p.Current().Summary, p.Previous().Summary
	c, err := h.recordContext(current)
	if err != nil {
		return err
	}
	prev, err := h.recordContext(previous)
	if err != nil {
		return err
	}
	genesis := current.RootEpoch == h.genesisRoot && current.ShardEpoch == h.genesis.Epoch && uc.GetRoundNumber() == 0
	if current.ObservationRound == 0 && current.ShardEpoch > previous.ShardEpoch && p.Current().Counters != [7]uint64{} {
		return quality.ErrMismatch
	}
	return p.ValidateContext(quality.PairContext{Current: c, Previous: prev, SealRound: uc.GetRootRoundNumber(), Genesis: genesis})
}
