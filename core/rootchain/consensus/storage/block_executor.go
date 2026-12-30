package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"sort"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

const evmPartitionTypeID = 8

// EVMPartitionTypeID is the partition type of the designated EVM shard.
const EVMPartitionTypeID = evmPartitionTypeID

type (
	ExecutedBlock struct {
		_          struct{}            `cbor:",toarray"`
		BlockData  *rctypes.BlockData  // proposed block
		HashAlgo   crypto.Hash         // hash algorithm for the block
		RootHash   hex.Bytes           // resulting root hash
		Qc         *rctypes.QuorumCert // block's quorum certificate (from next view)
		CommitQc   *rctypes.QuorumCert // block's commit certificate
		ShardState ShardStates

		// vrFrozen is what the store retains for a Freeze v5 this block admitted (never serialized: the store retains it when the block
		// is added, as it retains a V3 companion's body, receipts and candidate).
		vrFrozen *vrRetention
		// successorOutput is the output the final check derived for a block that orders H (never serialized: the store stages it when the
		// block is added, successor_output.go)
		successorOutput []byte
		witnesses       Witnesses // transient, consumed by the block write
	}

	IRChangeReqVerifier interface {
		// VerifyIRChangeReq verifies the change request for the block of the "round" against parent, the shard's state that block is
		// executed on, with the reference the block derives.
		VerifyIRChangeReq(round uint64, parent *ShardInfo, irChReq *rctypes.IRChangeReq) (*types.InputRecord, error)
	}
)

// ErrShardConfMismatch is the refusal of a checkpoint whose shard configuration hash does not match the local
// orchestration's configuration of that shard.
var ErrShardConfMismatch = errors.New("calculated shard conf hash doesn't match the value in block data")

func NewRootBlock(block *abdrc.CommittedBlock, hash crypto.Hash, orchestration Orchestration, networkProfile ...uint64) (*ExecutedBlock, error) {
	return newRootBlock(block, hash, orchestration, nil, false, networkProfile...)
}

// newRootBlock creates the root block of a committed head. With recovery set the head is a peer's state message and is validated completely before the
// block is returned, ie before anything is persisted or installed (validateRecoveredHead, validateShardSet, validateLastResponse); localGenesis is the
// genesis the node trusts (nil: the one derived by NewGenesisBlock). Without it the head is a handoff checkpoint, authenticated by its own verification
// (VerifyHandoffSnapshot, the epoch genesis), which carries no QC of its own block.
func newRootBlock(block *abdrc.CommittedBlock, hash crypto.Hash, orchestration Orchestration, localGenesis *ExecutedBlock, recovery bool, networkProfile ...uint64) (*ExecutedBlock, error) {
	profile, err := profileVersion(networkProfile)
	if err != nil {
		return nil, err
	}
	if block == nil || block.Block == nil || block.CommitQc == nil || block.CommitQc.LedgerCommitInfo == nil {
		return nil, errors.New("missing committed root certificate")
	}
	if (profile == ProfileHandoff) != (block.Control != nil) {
		return nil, ErrNetworkProfile
	}
	if (profile == ProfileHandoff && block.Block.GetVersion() != rctypes.VersionHandoff) || (profile == ProfileLegacy && block.Block.GetVersion() != rctypes.VersionLegacy) {
		return nil, ErrNetworkProfile
	}
	if block.Control != nil && (block.Control.Network != uint64(orchestration.NetworkID()) || block.Control.Epoch != block.Block.Epoch || len(block.Control.PredecessorBodyID) != 32) {
		return nil, ErrNetworkProfile
	}
	if block.Control != nil {
		if err := validateControl(block.Control); err != nil {
			return nil, err
		}
	}
	configRound := block.GetRound()
	if block.Control != nil && block.Control.Phase == "committed" {
		if block.Control.OrderedRound == 0 || block.Control.OrderedRound > configRound {
			return nil, errors.New("invalid control order round")
		}
		configRound = block.Control.OrderedRound
	}
	shardConfs, err := orchestration.ShardConfigs(configRound)
	if err != nil {
		return nil, fmt.Errorf("loading shard configurations for round %d: %w", block.GetRound(), err)
	}
	shardState := ShardStates{
		States:  make(map[types.PartitionShardID]*ShardInfo, len(shardConfs)),
		Changed: ShardSet{},
		Control: block.Control,
		Leader:  block.Leader,
	}
	if err := validateLeaderState(block); err != nil {
		return nil, err
	}
	for i := range block.ShardInfo {
		d := &block.ShardInfo[i]
		if profile == ProfileHandoff && rctypes.ReservedPartition(d.Partition) {
			return nil, ErrControlCheckpoint
		}
		shardKey := types.PartitionShardID{PartitionID: d.Partition, ShardID: d.Shard.Key()}
		if _, dup := shardState.States[shardKey]; dup {
			return nil, fmt.Errorf("block contains shard %s - %s more than once", d.Partition, d.Shard)
		}
		shardConf, ok := shardConfs[shardKey]
		if !ok {
			return nil, fmt.Errorf("block contains shard %s - %s which is not active in the local orchestration", d.Partition, d.Shard)
		}
		shardConf = trust.CanonicalPDR(shardConf)
		shardConfHash, err := shardConf.Hash(crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("shard %s - %s: calculating PDR hash: %w", d.Partition, d.Shard, err)
		}
		if !bytes.Equal(d.ShardConfHash, shardConfHash) {
			return nil, fmt.Errorf("%w for %s - %s", ErrShardConfMismatch, d.Partition, d.Shard)
		}
		if d.IR == nil {
			return nil, fmt.Errorf("recovered shard %s - %s: input record is missing", d.Partition, d.Shard)
		}
		if d.Reference == nil {
			return nil, fmt.Errorf("recovered shard %s - %s: %w: it is missing", d.Partition, d.Shard, rctypes.ErrShardReference)
		}
		// These operational fields are derived from the input record and
		// configuration even when the checkpoint uses an anchor instead of QCs.
		if err := validateRecoveredFields(d, shardConf); err != nil {
			return nil, fmt.Errorf("recovered shard %s - %s: %w", d.Partition, d.Shard, err)
		}

		si := &ShardInfo{
			PartitionID:     d.Partition,
			ShardID:         d.Shard,
			T2Timeout:       d.T2Timeout,
			ShardConfHash:   d.ShardConfHash,
			RootHash:        d.RootHash,
			PrevEpochStat:   d.PrevEpochStat,
			Stat:            d.Stat,
			PrevEpochFees:   d.PrevEpochFees,
			Fees:            d.Fees,
			IR:              d.IR,
			TR:              d.IRTR,
			AssignmentStart: d.AssignmentStart,
			Reference:       *d.Reference,
			// The head carries no partition parameters: they are the local configuration's, whose hash was checked against the head's above.
			// Without them a verifier with no request history takes the shard for one without a proof and accepts any proof (#941).
			PartitionParams: maps.Clone(shardConf.PartitionParams),
		}
		if recovery {
			if err := validateLastResponse(d, shardConf, orchestration, crypto.SHA256); err != nil {
				return nil, fmt.Errorf("recovered shard %s - %s: %w", d.Partition, d.Shard, err)
			}
		}
		if d.UC != nil {
			if d.TR == nil {
				return nil, fmt.Errorf("recovered shard %s - %s: a certificate without its technical record", d.Partition, d.Shard)
			}
			si.LastCR = &certification.CertificationResponse{
				Partition:   d.Partition,
				Shard:       d.Shard,
				Technical:   *d.TR,
				UC:          *d.UC,
				QualityPair: bytes.Clone(d.LastQualityPair),
			}
		}
		// every profile: a recovered head is judged by the same invariant as an executed one (the new execution rule is the only rule)
		if err := si.checkAppliedConfiguration(shardConf, crypto.SHA256); err != nil {
			return nil, fmt.Errorf("recovered shard %s - %s: %w", d.Partition, d.Shard, err)
		}
		if err := si.resetTrustBase(shardConf, crypto.SHA256, shardConfHash); err != nil {
			return nil, fmt.Errorf("initializing shard trustbase: %w", err)
		}
		if err := si.restoreEVMOrder(shardConf, orchestration); err != nil {
			return nil, fmt.Errorf("restoring EVM leader order: %w", err)
		}
		shardState.States[shardKey] = si
	}
	// the genesis block has no shards (they are activated by the first block, see ShardStates.nextBlock)
	if recovery && block.GetRound() != rctypes.GenesisRootRound {
		if err := validateShardSet(block, shardConfs); err != nil {
			return nil, fmt.Errorf("invalid recovery state: %w", err)
		}
	}
	if err = validateQualityState(shardState, block.Block, shardConfs, orchestration); err != nil {
		return nil, fmt.Errorf("restored quality state: %w", err)
	}

	ut, _, err := shardState.UnicityTree(hash)
	if err != nil {
		return nil, err
	}
	if profile == ProfileHandoff && !bytes.Equal(ut.RootHash(), block.CommitQc.LedgerCommitInfo.Hash) {
		return nil, ErrControlCheckpoint
	}
	if recovery {
		// before anything is written: the head is consistent with the authenticated root and with itself
		if err := validateRecoveredHead(block, ut.RootHash(), hash, localGenesis); err != nil {
			return nil, fmt.Errorf("invalid recovery state: %w", err)
		}
	}
	return &ExecutedBlock{
		BlockData:  block.Block,
		HashAlgo:   hash,
		RootHash:   ut.RootHash(),
		Qc:         block.Qc,
		CommitQc:   block.CommitQc,
		ShardState: shardState,
	}, nil
}

// EarliestChildTime is the earliest time of a block on x: x's own time, and one second more for the first block of a root epoch.
//
// The activation certifies the shards again. After a root-only handoff the new certificate differs from the old one only in the seal, and a
// shard's request names only the seal's time. If the two shared a second, a request signed on the old certificate would still be certified: an
// EVM block without the handoff's acknowledgement, after which the EVM cannot produce another block.
func (x *ExecutedBlock) EarliestChildTime() uint64 {
	if isEpochAnchorRoot(x) && x.BlockData.Timestamp != math.MaxUint64 {
		return x.BlockData.Timestamp + 1
	}
	return x.BlockData.Timestamp
}

func (x *ExecutedBlock) Extend(newBlock *rctypes.BlockData, verifier IRChangeReqVerifier, orchestration Orchestration, hash crypto.Hash, log *slog.Logger, leaders ...LeaderInputs) (*ExecutedBlock, error) {
	var inputs LeaderInputs
	if len(leaders) > 0 {
		inputs = leaders[0]
	}
	return x.extendWithAuthority(newBlock, verifier, orchestration, hash, log, nil, nil, nil, inputs)
}

func (x *ExecutedBlock) extendWithAuthority(newBlock *rctypes.BlockData, verifier IRChangeReqVerifier, orchestration Orchestration, hash crypto.Hash, log *slog.Logger, authority handoffAuthority, candidates candidateSource, services *PosServices, leaders LeaderInputs) (*ExecutedBlock, error) {
	bootstrapChild := isEpochAnchorRoot(x)
	if bootstrapChild && (newBlock.Anchor == nil || !bytes.Equal(newBlock.Anchor.GenesisID, x.BlockData.Anchor.GenesisID) ||
		newBlock.Anchor.Slot != x.GetRound() || newBlock.Epoch != x.BlockData.Epoch) {
		return nil, ErrNetworkProfile
	}
	if x.ShardState.Control != nil && newBlock.Epoch != x.BlockData.Epoch {
		return nil, ErrNetworkProfile
	}
	// Every root installs the epoch with the time of the final handoff record (ErrHandoffSuffixTime), so all of them judge this alike.
	if bootstrapChild && derivedRules(authority) && newBlock.Timestamp < x.EarliestChildTime() {
		return nil, fmt.Errorf("%w: block %d has the time %d, the previous epoch ended at %d", ErrEpochStartTime, newBlock.Round, newBlock.Timestamp, x.BlockData.Timestamp)
	}
	if !bootstrapChild && x.ShardState.Control != nil && x.ShardState.Control.Phase == "committed" {
		if newBlock.Payload == nil || !newBlock.Payload.IsEmpty() || newBlock.Payload.Version != rctypes.VersionHandoff {
			return nil, ErrHandoffSuffix
		}
		// Honest roots can install the next epoch from different blocks of this suffix, or from H itself. With one time for all of them, the time every
		// root takes over is the one H was committed with, and each block's own commit certificate proves it.
		if derivedRules(authority) && newBlock.Timestamp != x.BlockData.Timestamp {
			return nil, fmt.Errorf("%w: block %d has the time %d, its parent %d", ErrHandoffSuffixTime, newBlock.Round, newBlock.Timestamp, x.BlockData.Timestamp)
		}
		unchanged := ShardStates{States: make(map[types.PartitionShardID]*ShardInfo, len(x.ShardState.States)), Changed: ShardSet{}}
		control := *x.ShardState.Control
		control.PredecessorBodyID = bytes.Clone(control.PredecessorBodyID)
		control.RecordBytes = bytes.Clone(control.RecordBytes)
		control.PreviousDigest = bytes.Clone(control.PreviousDigest)
		control.FrozenParent = bytes.Clone(control.FrozenParent)
		unchanged.Control = &control
		// The closing carrier appended its last record: a suffix keeps the root, so the ring is copied, byte for byte, whatever its header round.
		unchanged.Leader = x.ShardState.Leader.Clone()
		for key, previous := range x.ShardState.States {
			copy := *previous
			copy.Fees = maps.Clone(previous.Fees)
			unchanged.States[key] = &copy
		}
		return &ExecutedBlock{BlockData: newBlock, HashAlgo: hash, RootHash: bytes.Clone(x.RootHash), ShardState: unchanged}, nil
	}
	// clone parent state
	shardConfs, err := orchestration.ShardConfigs(newBlock.Round)
	if err != nil {
		return nil, fmt.Errorf("loading shard configurations for round %d: %w", newBlock.Round, err)
	}

	parentState := x.ShardState
	if bootstrapChild {
		record, err := decodeOrderedRecord(parentState.Control.RecordBytes)
		if err != nil || record.Kind != "commit" || len(record.NextBodyID) != 32 || parentState.Control.Epoch+1 != newBlock.Epoch {
			return nil, ErrControlCheckpoint
		}
		// The designated EVM shard installs the committed successor assignment
		// here, once, from the configuration derived from committed history.
		derivedShards, err := derivedChangeShards(candidates, record)
		if err != nil {
			return nil, err
		}
		// The epoch starts at the committed activation round, which is the round after the epoch anchor (the genesis start): every
		// root derives the same value from the committed record, whatever rounds timed out before this first block was proposed.
		if x.GetRound()+1 != record.ActivationRound || newBlock.Round < record.ActivationRound {
			return nil, errors.Join(ErrControlCheckpoint, ErrActivationBoundary)
		}
		states, err := activateEVMAssignment(parentState.States, shardConfs, record, record.ActivationRound, hash, derivedShards, orchestration)
		if err != nil {
			return nil, err
		}
		parentState.States = states
		parentState.Control = &handoffstate.ControlState{Network: parentState.Control.Network,
			Epoch: newBlock.Epoch, PredecessorBodyID: bytes.Clone(record.NextBodyID), Phase: "idle", Pos: parentState.Control.Pos,
			UnackedParent: bytes.Clone(parentState.Control.UnackedParent), VR: parentState.Control.VR}
	}
	nextShardState, switched, err := parentState.nextBlockSwitching(shardConfs, hash, orchestration)
	if err != nil {
		return nil, fmt.Errorf("creating shard info for the block: %w", err)
	}
	// a shard that switched configuration at the epoch boundary of this very block (activateEVMAssignment) switched in it too
	for key, activated := range nextShardState.States {
		if previous := x.ShardState.States[key]; bootstrapChild && previous != nil && !bytes.Equal(previous.ShardConfHash, activated.ShardConfHash) {
			switched[key] = struct{}{}
		}
	}
	record, err := timingRecord(x.ShardState.Control)
	if err != nil {
		return nil, err
	}
	for key, si := range nextShardState.States {
		si.timing = record
		// the certificate this block carries, and nothing this root holds besides it, says what is certified before the block
		si.Reference = rctypes.ShardReference{}
		if parent := x.ShardState.States[key]; parent != nil {
			si.Reference = parent.Reference.Next(newBlock.Qc)
		}
	}
	if bootstrapChild {
		// The first ordinary successor block recertifies every imported shard
		// under the new committee once that block is committed.
		for shard := range nextShardState.States {
			nextShardState.Changed[shard] = struct{}{}
		}
	}
	for key := range switched {
		from, to := x.ShardState.States[key], nextShardState.States[key]
		if from != nil && to != nil {
			log.Info("shard configuration switched", "partition", key.PartitionID.String(), "fromEpoch", from.TR.Epoch, "toEpoch", to.TR.Epoch, "rootRound", newBlock.Round)
		}
	}
	quality, err := startQuality(x, newBlock, &nextShardState, shardConfs, orchestration, bootstrapChild, services != nil && services.boundary, leaders)
	if err != nil {
		return nil, fmt.Errorf("deriving validator quality: %w", err)
	}
	pos, err := loadPos(nextShardState.Control)
	if err != nil {
		return nil, err
	}
	if err := pos.block(newBlock.Epoch, newBlock.Round); err != nil {
		return nil, err
	}
	// one judgment of a Prepare's window for the whole block, by the time of the block it extends
	now, err := prepareMoment(orchestration, nextShardState.Control, newBlock.Round, x.BlockData.Timestamp)
	if err != nil {
		return nil, fmt.Errorf("determining the Prepare window: %w", err)
	}
	vr, err := loadVR(nextShardState.Control)
	if err != nil {
		return nil, err
	}
	if vr.on && (!pos.on || services == nil || services.Registry == nil) {
		return nil, fmt.Errorf("%w: a VR-mode chain needs the projection state and the VR services", ErrVRMode)
	}
	// P of a Retirement or RejectResult: the EVM state certified in the parent, frozen before this block's certifications
	var latestRoot [32]byte
	var latestBlock []byte
	latestEVMOK := false
	if pos.on || vr.on {
		latestRoot, latestBlock, latestEVMOK = certifiedEVM(nextShardState, shardConfs)
	}
	var ordered candidateSource // with the successor of this block's own registry handoff
	// Apply the ordered control record before shard requests. A freeze takes
	// effect in its own block, for leaders and for every voter replaying it.
	if nextShardState.Control != nil {
		if len(newBlock.Payload.HandoffRecords) == 0 {
			if EndorsedHandoffExpired(nextShardState.Control, newBlock.Round) {
				return nil, errors.Join(ErrHandoffRecord, ErrHandoffExpiryRequired)
			}
			if nextShardState.Control.ProtectedBlocks != 0 {
				nextShardState.Control.ProtectedBlocks--
			}
		}
		if len(newBlock.Payload.HandoffRecords) > 2 {
			return nil, fmt.Errorf("%w: a block carries at most a record and its companion, got %d", ErrHandoffRecord, len(newBlock.Payload.HandoffRecords))
		}
		if len(newBlock.Payload.HandoffRecords) > 0 {
			var companion []byte
			if len(newBlock.Payload.HandoffRecords) == 2 {
				companion = newBlock.Payload.HandoffRecords[1]
			}
			recordAuthority := authority
			if vr.on && authority != nil {
				// a VR chain judges the handoff of a registry result itself and admits only an exact recovery besides it
				recordAuthority = &vrFreezeAuthority{handoffAuthority: authority, vr: &vr, svc: services.Registry,
					evm: soleEVM(nextShardState, shardConfs), controls: newBlock.Payload.PosControls,
					query: VRIntentQuery{Control: nextShardState.Control, Backoff: vr.state.Backoff, Epoch: newBlock.Epoch, Round: newBlock.Round,
						LatestEVMRoot: latestRoot, LatestEVMBlock: latestBlock, LatestEVMOK: latestEVMOK,
						Root: vrRootFacts(nextShardState, x.ShardState.Control, shardConfs, orchestration, services.Registry, nextShardState.Control.Network, newBlock.Epoch, authority)}}
			}
			control, err := applyHandoffRecordWithWindow(nextShardState.Control, newBlock.Payload.HandoffRecords[0], uint64(orchestration.NetworkID()), newBlock.Epoch, now, recordAuthority, companion, func() (uint64, error) {
				return x.prepareFreezeWindow(orchestration)
			})
			if err != nil {
				return nil, err
			}
			registry := control.Phase == "committed" && len(companion) != 0
			if registry {
				record, err := decodeOrderedRecord(newBlock.Payload.HandoffRecords[0])
				if err != nil {
					return nil, err
				}
				if ordered, err = x.orderRegistryHandoff(&vr, &pos, services.Registry, record, newBlock, nextShardState, shardConfs, orchestration, authority,
					candidates, hash); err != nil {
					return nil, errors.Join(ErrRegistryHandoff, err)
				}
			}
			if control.Phase == "prepared" {
				// PR: a Prepare of the stored attempt (VR mode; a no-op on a P85 chain)
				if err := vr.prepare(newBlock.Epoch, control.Attempt, newBlock.Timestamp); err != nil {
					return nil, err
				}
			}
			if control.Phase == "prepared" {
				// The root, not the operator, binds the frozen parent: the EVM IR certified in this branch when the Prepare is
				// executed. The EVM is frozen from this block on, so it is the parent the endorsements and the Freeze must name.
				key, found, err := frozenEVMShard(nextShardState, shardConfs)
				if err != nil {
					return nil, err
				}
				if !found || nextShardState.States[key] == nil || nextShardState.States[key].IR == nil || len(nextShardState.States[key].IR.BlockHash) != 32 {
					return nil, errors.Join(ErrHandoffRecord, ErrPrepareNoEVMParent)
				}
				// A root-only handoff that committed leaves no shard-epoch difference to show it pending. Until the EVM has certified a block after
				// its frozen parent, another Prepare would bind that same stalled parent, and the two steps could never be folded into one
				// acknowledgement (#604).
				if len(control.UnackedParent) != 0 && bytes.Equal(control.UnackedParent, nextShardState.States[key].IR.BlockHash) {
					return nil, fmt.Errorf("%w: the previous root-only handoff has no EVM block after its frozen parent yet", ErrAssignmentAckPending)
				}
				control.FrozenParent = bytes.Clone(nextShardState.States[key].IR.BlockHash)
				// the checkpoint profile: the parent the Prepare binds must be one a descriptor can name, checked before anything is frozen
				if checkpointProfile(authority) {
					if err := checkPrepareCheckpoint(nextShardState.States, key); err != nil {
						return nil, errors.Join(ErrHandoffRecord, err)
					}
				}
				if derivedRules(authority) {
					if err := admitPrepare(&pos, companion, key, nextShardState.States, shardConfs, orchestration, authority); err != nil {
						return nil, errors.Join(ErrHandoffRecord, ErrPrepareSuccessor, err)
					}
				}
			}
			if !registry && (control.Phase == "endorsed" || control.Phase == "committed") {
				if derivedRules(authority) {
					if control.Phase == "endorsed" {
						digest := sha256.Sum256(companion)
						control.FreezeCompanionHash = digest[:]
					} else if err := commitCarry(nextShardState.Control, control, true); err != nil {
						return nil, err
					}
				}
				frozen, err := frozenShard(nextShardState, shardConfs, control.FrozenParent)
				if err != nil {
					return nil, err
				}
				// the Freeze (every route: the receipt route and exact-K recovery) checks the shard's state fields again, before H can be ordered, and
				// that the shard the bound parent identifies is the sole EVM shard of the configurations, as at Prepare and H: the stage does not rely on them
				if control.Phase == "endorsed" && checkpointProfile(authority) {
					if err := checkFreezeCheckpoint(nextShardState, shardConfs, frozen); err != nil {
						return nil, errors.Join(ErrHandoffRecord, err)
					}
				}
				if len(companion) != 0 && control.Phase == "endorsed" {
					if err := verifyFreezeAssignment(companion, nextShardState.States[frozen], shardConfs[frozen], orchestration, authority.CurrentRoot(), nextShardState.States, shardConfs, services, v3RulesOf(authority)); err != nil {
						return nil, err
					}
					if fc, err := ParseFreezeCompanion(companion); err == nil { // judged by the freeze admission itself otherwise
						if err := pos.refuseResolved(fc.Preimage); err != nil {
							return nil, err
						}
					}
					// the primary result the Freeze retains enters the authenticated endorsed state: a later Abort closes it from there
					if fc, err := ParseFreezeCompanion(companion); err == nil && pos.on {
						if control.PrimaryResult, err = primaryResultOf(fc.Preimage); err != nil {
							return nil, err
						}
					}
					// so does the digest of the candidate an assignment-bearing Freeze binds: H reads its kind from there (#1381)
					if control.CandidateDigest, err = freezeCandidateDigest(companion); err != nil {
						return nil, err
					}
				}
				if control.Phase == "committed" && nextShardState.Control.Phase == "endorsed" {
					committed, err := decodeOrderedRecord(newBlock.Payload.HandoffRecords[0])
					if err != nil {
						return nil, err
					}
					// the assignment kind is the endorsed state's (CandidateDigest), never this root's retention: a root without the bound
					// candidate refuses H, writing nothing, rather than executing it as root-only (#1381)
					want, assignment, err := expectedCommitSuccessorTR(candidates, nextShardState.Control, committed, nextShardState.States[frozen], hash)
					if err != nil {
						return nil, err
					}
					// both kinds: the record installation will require (a root-only H the frozen shard's unchanged one)
					if !bytes.Equal(want, committed.SuccessorTRHash) {
						return nil, errors.Join(ErrHandoffRecord, ErrAssignmentHistory)
					}
					// H is ordered here: the successor's offset is fixed now and an assignment handoff waits for its EVM acknowledgement
					if err := pos.commit(committed, assignment); err != nil {
						return nil, err
					}
					if vr.on {
						// the activation schedule's root history: this handoff's Accepted schedule changes enter the committed schedule, and
						// every rule with E <= the epoch it installs is latched here, at the commit into that epoch (design section 7.1)
						next, err := vr.state.CommitSchedule(committed.Epoch + 1)
						if err != nil {
							return nil, errors.Join(ErrVRMode, err)
						}
						vr.set(next)
					}
					if !assignment {
						control.UnackedParent = bytes.Clone(control.FrozenParent) // root-only: pending until the EVM certifies after this parent
					}
				}
			}
			if control.Phase == "aborted" {
				// An Abort of an attempt whose Freeze retained a primary closes its result at this block's progress and committed time. The
				// decision is the branch's: only an Abort of an endorsed attempt (its Freeze is an ancestor) can close anything. A Freeze
				// this root executed and retained on another branch, which never got a certificate, must not change what the same Abort
				// does here (#1177 review, astra 1).
				if aborted, derr := decodeOrderedRecord(newBlock.Payload.HandoffRecords[0]); derr == nil && aborted.Kind == "abort" {
					// on a VR chain only an exact recovery can be aborted, which closes no result
					if !vr.on && nextShardState.Control.Phase == "endorsed" {
						// P85: the primary result the endorsed state recorded at the Freeze, never a retained candidate (#1177 review r2)
						if err := pos.closeAborted(nextShardState.Control.PrimaryResult, newBlock.Round, newBlock.Timestamp); err != nil {
							return nil, err
						}
					}
				}
			}
			nextShardState.Control = control
		}
		pos.store(nextShardState.Control)
	} else if len(newBlock.Payload.HandoffRecords) > 0 {
		return nil, ErrNetworkProfile
	}

	for _, irChReq := range newBlock.Payload.Requests {
		if x.ShardState.Control != nil && rctypes.ReservedPartition(irChReq.Partition) {
			return nil, ErrHandoffRecord
		}
		shardKey := types.PartitionShardID{PartitionID: irChReq.Partition, ShardID: irChReq.Shard.Key()}
		if frozen, active, err := frozenShardOf(nextShardState, shardConfs, nextShardState.Control, now); err != nil {
			return nil, err
		} else if active && shardKey == frozen {
			return nil, ErrHandoffFrozen
		}
		si, ok := nextShardState.States[shardKey]
		if !ok {
			log.Info(fmt.Sprintf("no validators in shard config (shard has been removed?) %s", shardKey))
			continue
		}
		// no request (nor T2 repeat) is applied to a shard in the block that switches its configuration: the block certifies the transition
		// itself; the proposer excludes such a shard, and a proposal that carries one is refused whole
		if _, switching := switched[shardKey]; switching {
			return nil, fmt.Errorf("%w: shard %s", ErrShardSwitching, shardKey)
		}
		if quality != nil && quality.key == shardKey && quality.reset {
			return nil, ErrShardSwitching
		}
		// a change the chain does not show committed yet: decided before any record of the shard is read
		if si.Reference.Inherited {
			return nil, fmt.Errorf("verifying change request: %w: shard %s", ErrPendingChange, shardKey)
		}
		if !si.Reference.Known() {
			return nil, fmt.Errorf("verifying change request: shard %s: %w", shardKey, errNoCertifiedRecord)
		}
		// a committed assignment handoff waits for this shard's certified acknowledgement: its IR epoch catches up with the installed one
		awaiting := pos.pendingAck() && si.TR.Epoch != si.IR.Epoch

		// the activation freshness rule, on every branch: nothing of this root epoch is certified on a certificate of an earlier one, neither
		// a shard request nor a timeout, whose wait would otherwise count the rounds of the closed epoch
		if err := si.FreshInRootEpoch(newBlock.Epoch); err != nil {
			return nil, fmt.Errorf("verifying change request: %w", err)
		}

		t2, _ := si.T2()
		if vv := viewDispatch(verifier); vv != nil {
			// View-aware branch: the request is judged under the view resolved from the state this block executes on and the
			// committed history, so the committed anchor lagging behind the activation cannot select another assignment.
			parentID, err := x.BlockData.Hash(hash)
			if err != nil {
				return nil, fmt.Errorf("hashing parent block: %w", err)
			}
			view, err := resolveExecutionView(vv, si, parentID, newBlock.Round, hash)
			if err != nil {
				return nil, fmt.Errorf("resolving request context: %w", err)
			}
			if ignore, why := ineligibleAtExecution(view, irChReq); ignore {
				log.Info(fmt.Sprintf("ignoring a request of shard %s outside its request context: %v", shardKey, why))
				continue
			}
			res, err := vv.VerifyIRChangeReqView(view, irChReq)
			if err != nil {
				return nil, fmt.Errorf("verifying change request: %w", err)
			}
			if !bytes.Equal(res.ViewKey, view.ViewKey()) {
				return nil, fmt.Errorf("%w: verifier judged another view than the one resolved", quorumweight.ErrRequestContext)
			}
			t2 = view.T2Timeout()
			si.IR = res.IR
		} else {
			// Every signer must belong to the configuration ACTIVE for this block, the state executed here; a retired key's request is
			// ignored, identically on every root, like a request for a removed shard. It depends on block content only, so proposal and
			// validation cannot disagree.
			if member, memberErr := requestSignersAreActive(si, irChReq); !member {
				log.Info(fmt.Sprintf("ignoring a request of shard %s signed outside its active configuration: %v", shardKey, memberErr))
				continue
			}
			if si.IR, err = verifier.VerifyIRChangeReq(newBlock.Round, si, irChReq); err != nil {
				return nil, fmt.Errorf("verifying change request: %w", err)
			}
		}

		// Both verifiers check round age. Live execution and replay also
		// require elapsed time on this exact parent, before scoring or advancing.
		if irChReq.CertReason == rctypes.T2Timeout && !si.Reference.T2TimeElapsed(x.BlockData.Timestamp, t2) {
			return nil, fmt.Errorf("%w: shard %s T2 %s has not elapsed from reference %d at parent time %d",
				rctypes.ErrInvalidRequest, shardKey, t2, si.Reference.Time, x.BlockData.Timestamp)
		}

		if awaiting && si.IR.Epoch == si.TR.Epoch {
			evm, found, err := frozenEVMShard(nextShardState, shardConfs)
			if err != nil {
				return nil, err
			}
			if pos.acknowledges(awaiting, si.IR.Epoch, si.TR.Epoch, shardKey, evm, found) {
				// the acknowledgement is certified in this block: project it at this block's progress and committed time
				if vr.on {
					err = pos.ackVR(&vr, candidates, newBlock.Round, newBlock.Timestamp, si.IR.Epoch)
				} else {
					err = pos.ack(candidates, newBlock.Round, newBlock.Timestamp, si.IR.Epoch)
				}
				if err != nil {
					return nil, err
				}
			}
		}

		// timeout IR change request do not have BCR
		var req *certification.BlockCertificationRequest
		if len(irChReq.Requests) > 0 {
			req = irChReq.Requests[0]
		}
		if quality != nil && quality.key == shardKey {
			if err = quality.resolve(si, irChReq.CertReason, newBlock.Round); err != nil {
				return nil, fmt.Errorf("scoring EVM resolution: %w", err)
			}
		}
		if err = si.nextRound(req); err != nil {
			return nil, fmt.Errorf("updating shard info for the next round: %w", err)
		}
		if quality != nil && quality.key == shardKey {
			if err = si.authorizeEVMLeader(quality.state); err != nil {
				return nil, fmt.Errorf("selecting the next EVM leader: %w", err)
			}
			if owner, err := si.selectLeader(si.TR.Round); err == nil && owner != si.TR.Leader {
				log.Info(fmt.Sprintf("EVM round %d: validator %s is passed over, %s leads", si.TR.Round, owner, si.TR.Leader))
			}
		}

		nextShardState.Changed[shardKey] = struct{}{}
	}
	// The EVM's certified block after the frozen parent of a root-only handoff is its acknowledgement: the next handoff may be prepared.
	if c := nextShardState.Control; c != nil && len(c.UnackedParent) != 0 {
		if key, found, err := frozenEVMShard(nextShardState, shardConfs); err == nil && found {
			if si := nextShardState.States[key]; si != nil && si.IR != nil && !bytes.Equal(si.IR.BlockHash, c.UnackedParent) {
				cleared := *c
				cleared.UnackedParent = nil
				nextShardState.Control = &cleared
			}
		}
	}
	// the P85 controls follow the certifications, in payload order
	env := posEnv{Control: nextShardState.Control, now: now, LatestEVMRoot: latestRoot, LatestEVMBlock: latestBlock, LatestEVMOK: latestEVMOK,
		InFlight: handoffInFlight(pos, nextShardState.Control)}
	if vr.on {
		env.vr = &vrEnv{step: &vr, svc: services.Registry, committee: vrCommittee(nextShardState, shardConfs, orchestration),
			query: VRIntentQuery{Control: nextShardState.Control, Epoch: newBlock.Epoch, Round: newBlock.Round, LatestEVMRoot: latestRoot,
				LatestEVMBlock: latestBlock, LatestEVMOK: latestEVMOK,
				Root: vrRootFacts(nextShardState, x.ShardState.Control, shardConfs, orchestration, services.Registry, nextShardState.Control.Network, newBlock.Epoch, authority)},
			root: currentRootOf(authority), quorum: currentQuorumOf(authority)}
	}
	replaced, err := pos.controls(newBlock, services, env)
	if err != nil {
		return nil, err
	}
	if replaced != nil {
		// a control state the next proposal's profile check refuses would halt the chain once committed: refuse the block instead
		if err := validateControl(replaced); err != nil {
			return nil, fmt.Errorf("the P85 controls leave an invalid control state: %w", err)
		}
		nextShardState.Control = withUnackedParent(nextShardState.Control, replaced)
	}
	if nextShardState.Control != nil {
		pos.store(nextShardState.Control) // an acknowledgement or a control changes the state the control digest commits
		// the backoff's Open step, once at the end of the block, after all records and controls (design section 5.5.2)
		if err := vr.endBlock(newBlock.Epoch, now, newBlock.Timestamp, nextShardState.Control, authority); err != nil {
			return nil, err
		}
		if err := vr.store(nextShardState.Control); err != nil {
			return nil, err
		}
	}
	nextShardState.Records = pos.records
	if quality != nil {
		nextShardState.Leader.Service = quality.state.Encode()
	} else {
		if nextShardState.Leader, err = nextLeaderState(x, newBlock, bootstrapChild, leaders); err != nil {
			return nil, err
		}
	}
	for key, si := range nextShardState.States {
		_, si.Reference.Own = nextShardState.Changed[key]
	}
	ut, _, err := nextShardState.UnicityTree(hash)
	if err != nil {
		return nil, fmt.Errorf("creating UnicityTree: %w", err)
	}
	executed := &ExecutedBlock{
		BlockData:  newBlock,
		HashAlgo:   hash,
		RootHash:   ut.RootHash(),
		ShardState: nextShardState,
		vrFrozen:   vr.frozen,
	}
	// Ruling 5 (#1511): the block that orders H is judged once more at its end, over its final state, by installing the successor epoch
	// without writing and executing its first block. Nothing can be aborted after H, so an epoch that cannot start is refused here.
	if derivedRules(authority) && !bootstrapChild && x.ShardState.Control != nil &&
		nextShardState.Control != nil && nextShardState.Control.Phase == "committed" {
		if ordered == nil {
			ordered = candidates
		}
		boundary, err := checkSuccessorBoundary(executed, orchestration, hash, log, authority, ordered, services, leaders)
		if err != nil {
			return nil, errors.Join(ErrHandoffRecord, ErrSuccessorBoundary, err)
		}
		executed.successorOutput = boundary.Output
	}
	return executed, nil
}

// freezeAssignmentRules are the validator weight rules the successor assignment of a Freeze companion is judged under: the unit rules for
// the legacy and V2 companions, the bounded weights for a V3 one (the authority already admitted it under them: a weighted rotation out of
// a unit epoch carries stakes the unit rules refuse).
func freezeAssignmentRules(version uint64) trust.Rules {
	if weightedCompanion(version) {
		return weightvalidation.EVMRules(weightvalidation.ModeWeighted)
	}
	return trust.UnitRules
}

// verifyFreezeAssignment runs the EVM-state-dependent half of freeze
// admission, after the authority has checked the candidate's static bindings.
// The installed assignment is the authenticated configuration of the frozen
// shard at this block, never a value the candidate supplies.
func verifyFreezeAssignment(companion []byte, si *ShardInfo, installed *types.PartitionDescriptionRecord, orchestration Orchestration, currentRoot []trust.RootMember,
	states map[types.PartitionShardID]*ShardInfo, shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord, services *PosServices, v3 V3FreezeRules) error {
	fc, err := ParseFreezeCompanion(companion)
	if err != nil {
		return ErrHandoffRecord
	}
	return verifySuccessorState(fc, si, installed, orchestration, currentRoot, states, shardConfs, v3,
		func(c assignment.Candidate) error { return verifyPrimaryProof(fc, c, si, services) })
}

// verifySuccessorState checks a successor against the state it takes over from: the Prepare (revision 4) and the Freeze of an operator's plan both
// run it over the frozen parent. primaryProof judges the EVM proof of a primary candidate; it is nil at the Prepare, whose proof only exists once
// the Prepare has bound the parent.
func verifySuccessorState(fc FreezeCompanion, si *ShardInfo, installed *types.PartitionDescriptionRecord, orchestration Orchestration, currentRoot []trust.RootMember,
	states map[types.PartitionShardID]*ShardInfo, shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord, v3 V3FreezeRules,
	primaryProof func(assignment.Candidate) error) error {
	if si == nil || installed == nil {
		return ErrHandoffRecord
	}
	// An installed assignment whose acknowledgement is not certified is exactly
	// the state where TR already names the successor epoch but IR does not.
	if currentRoot == nil {
		return ErrHandoffRecord // the old committee is required: coupling is judged against it
	}
	pending := si.TR.Epoch != si.IR.Epoch
	if len(fc.Preimage) == 0 {
		// A companion without a preimage is root-only only when its body says so: the candidate the body commits must be the operator
		// candidate of the body's own members, the commitment Q3 history classifies a root-only epoch by. Otherwise the endorsed state
		// would record no candidate for a body whose committed candidate is an assignment (#1381 review).
		if err := verifyOperatorCommitment(fc, v3); err != nil {
			return errors.Join(ErrHandoffRecord, err)
		}
		// Root-only continuations carry no authenticated registry binding.
		standingRequired := v3 != nil && v3.Derived()
		if standingRequired || trust.CouplingRequired(installed) {
			next, membersErr := rootOnlySuccessorMembers(fc, v3)
			if membersErr != nil {
				return errors.Join(ErrHandoffRecord, membersErr)
			}
			if !assignment.SameCommittee(next, currentRoot) {
				if standingRequired {
					return errors.Join(ErrHandoffRecord, trust.ErrStandingConsent)
				}
				return errors.Join(ErrHandoffRecord, trust.ErrCoupling)
			}
		}
		if pending {
			return ErrAssignmentAckPending
		}
		return nil
	}
	candidate, err := assignment.DecodeCandidate(fc.Preimage)
	if err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	if v3 != nil && v3.Derived() && candidate.Kind != assignment.KindRecovery {
		return errors.Join(ErrHandoffRecord, trust.ErrStandingConsent)
	}
	succ, err := candidate.Successor()
	if err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	if candidate.Supersedes == nil && pending {
		return ErrAssignmentAckPending
	}
	if err := assignment.VerifyInstalledWith(freezeAssignmentRules(fc.Version), candidate, succ, installed, currentRoot); err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	if v3 != nil && v3.Derived() {
		if err := assignment.CheckMemberCeiling(candidate, installed); err != nil {
			return errors.Join(ErrHandoffRecord, err)
		}
	}
	if err := verifyShardChanges(candidate, states, shardConfs); err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	if candidate.Supersedes != nil {
		if err := verifySupersession(candidate.Supersedes, si, orchestration); err != nil {
			return err
		}
	}
	if primaryProof != nil {
		if err := primaryProof(candidate); err != nil {
			return err
		}
	}
	// The kind rules run over the committed history the supersession evidence was just checked against.
	lctx, err := LifecycleFor(orchestration, si.PartitionID, si.ShardID, si.IR.Epoch, installed)
	if err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	if err := assignment.VerifyLifecycle(candidate, lctx); err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	return nil
}

// rootOnlySuccessorMembers is the successor committee a root-only companion (no EVM binding) names, decoded as the body version its Freeze carries:
// a version-3 body (the Q3 flow's) through the V3 rules the authority holds, any other as the legacy nine-field body. The members are in canonical order.
// ErrRootOnlyCommitment refuses a root-only Freeze whose body commits another candidate than the operator candidate of its members.
var ErrRootOnlyCommitment = errors.New("a root-only Freeze body commits another candidate than the operator candidate of its members")

// verifyOperatorCommitment requires that a companion without a preimage names, as the candidate its body commits (the digest the change-record
// hash and FrozenID bind, VerifyFreeze), exactly the operator candidate of the body's members (evmroot.D4OperatorCandidateDigest), for every
// root-only encoding (V1, a V2 without a preimage, V3).
func verifyOperatorCommitment(fc FreezeCompanion, v3 V3FreezeRules) error {
	var digest [32]byte
	if fc.Version == freezeV3Version {
		if v3 == nil {
			return ErrFreezeV3Disabled
		}
		b, err := v3.VerifyBody(fc.Body)
		if err != nil {
			return err
		}
		digest = b.Operator
	} else {
		b, err := decodeD3Body(fc.Body)
		if err != nil {
			return err
		}
		if digest, err = handoffstate.D4OperatorCandidateDigest(b.Members); err != nil {
			return err
		}
	}
	if !bytes.Equal(fc.Candidate, digest[:]) {
		return ErrRootOnlyCommitment
	}
	return nil
}

func rootOnlySuccessorMembers(fc FreezeCompanion, v3 V3FreezeRules) ([]trust.RootMember, error) {
	var next []trust.RootMember
	if fc.Version == freezeV3Version {
		if v3 == nil {
			return nil, ErrFreezeV3Disabled
		}
		body, err := v3.VerifyBody(fc.Body)
		if err != nil {
			return nil, err
		}
		next = append(next, body.Members...)
	} else {
		body, err := decodeD3Body(fc.Body)
		if err != nil {
			return nil, err
		}
		for _, m := range body.Members {
			next = append(next, trust.RootMember{NodeID: m.NodeID, Key: m.ConsensusKey, Weight: m.Weight})
		}
	}
	sort.Slice(next, func(i, j int) bool { return next[i].NodeID < next[j].NodeID })
	return next, nil
}

// withUnackedParent is the control state a P85 control replaced the current one with, carrying the unacknowledged root-only parent of the one it
// replaces: no control is an acknowledgement (only an EVM certification is), so every replacement keeps it, however it was built (#604).
func withUnackedParent(prior, replaced *handoffstate.ControlState) *handoffstate.ControlState {
	if prior == nil || replaced == nil {
		return replaced
	}
	replaced.UnackedParent = bytes.Clone(prior.UnackedParent)
	replaced.ProtectedBlocks = prior.ProtectedBlocks
	return replaced
}

// v3RulesOf is the V3 rule set a handoff authority applies at Freeze, nil where it has none.
func v3RulesOf(a handoffAuthority) V3FreezeRules {
	if v, ok := a.(*vrFreezeAuthority); ok { // a registry chain's authority for one block, over the committee's own
		a = v.handoffAuthority
	}
	if h, ok := a.(interface{ v3Rules() V3FreezeRules }); ok {
		return h.v3Rules()
	}
	return nil
}

// verifyPrimaryProof is the EVM-state half of a primary candidate's admission on a chain that judges it: the companion carries the
// proof, and it shows the Election result published, still the open reservation over the acknowledged assignment, with every member's
// possession and the identity records the candidate names, against the state root the root certified for the frozen shard. The EVM is
// frozen from the Prepare that bound the parent, so that state is the one the candidate takes effect over. A chain that does not judge
// primary candidates refuses a companion that carries a proof nobody would check.
func verifyPrimaryProof(fc FreezeCompanion, c assignment.Candidate, frozen *ShardInfo, services *PosServices) error {
	judged := services.RequiresPrimaryProof() && c.Kind == assignment.KindPrimary
	if !judged {
		if fc.Version == freezeV4Version {
			return errors.Join(ErrHandoffRecord, ErrPrimaryProofUnexpected)
		}
		return nil
	}
	if fc.Version != freezeV4Version {
		return errors.Join(ErrHandoffRecord, ErrPrimaryProofMissing)
	}
	if frozen == nil || frozen.IR == nil || len(frozen.IR.Hash) != 32 {
		return errors.Join(ErrHandoffRecord, ErrPrepareNoEVMParent)
	}
	proof, err := assignment.DecodePrimaryProof(fc.Proof)
	if err != nil {
		return errors.Join(ErrHandoffRecord, err)
	}
	var root [32]byte
	copy(root[:], frozen.IR.Hash)
	if err := services.Primary.VerifyPrimary(PrimaryProofRequest{
		Deployment: services.Deployment, Candidate: c, Proof: proof, CertifiedRoot: root,
	}); err != nil {
		return errors.Join(ErrHandoffRecord, ErrPrimaryProofRefused, err)
	}
	return nil
}

// requestSignersAreActive reports whether every block certification request of the IR change request is signed by a member of the
// shard's executing configuration: the node is in the active trust base AND the signature verifies under the ACTIVE key of that node
// (a rotation may keep a node id and change only its key, so membership by id alone would let the retired key through). A timeout
// request carries none.
func requestSignersAreActive(si *ShardInfo, irChReq *rctypes.IRChangeReq) (bool, error) {
	for _, req := range irChReq.Requests {
		if req == nil {
			return false, errors.New("nil block certification request")
		}
		bs, err := req.Bytes()
		if err != nil {
			return false, err
		}
		if err := si.Verify(req.NodeID, func(v abcrypto.Verifier) error { return v.VerifyBytes(req.Signature, bs) }); err != nil {
			return false, err
		}
	}
	return true, nil
}

// verifyShardChanges is the state-dependent half of the aggregator validator replacements a candidate carries: each replaces
// exactly the installed configuration of an existing non-EVM shard whose last replacement is already acknowledged (its technical
// record names the epoch its input record certified). The static half (kinds, bounds, possession proofs) ran with the binding.
func verifyShardChanges(c assignment.Candidate, states map[types.PartitionShardID]*ShardInfo, shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord) error {
	if c.Supersedes != nil && len(c.Changes) != 0 {
		// Aggregator changes of the superseded H are already activated and never replayed; a supersession carries none.
		return fmt.Errorf("%w: a supersession carries no aggregator changes", assignment.ErrChange)
	}
	for _, ch := range c.Changes {
		if ch.Kind != assignment.ChangeReplaceShardValidators {
			return assignment.ErrUnsupportedChange
		}
		r, succ, err := assignment.DecodeReplaceShardValidators(ch.Payload)
		if err != nil {
			return err
		}
		key := types.PartitionShardID{PartitionID: succ.PartitionID, ShardID: succ.ShardID.Key()}
		si := states[key]
		if si == nil {
			return fmt.Errorf("%w: shard %s does not exist", assignment.ErrChange, key)
		}
		if err := assignment.VerifyChangeInstalled(assignment.DecodedChange{Replace: r, Successor: succ}, shardConfs[key]); err != nil {
			return err
		}
		if si.TR.Epoch != si.IR.Epoch {
			return fmt.Errorf("%w: shard %s has an unacknowledged configuration", ErrAssignmentAckPending, key)
		}
	}
	return nil
}

// verifySupersession admits a replacement of the installed, unacknowledged
// assignment on the same frozen parent. The frozen shard's IR is still the
// acknowledged state P (a certified block after P would have acknowledged and
// ended the pending state), the installed assignment is the latest committed
// step, and the candidate's chain and acknowledged base equal the chain read
// from this node's committed history. No successor-set quorum is involved.
func verifySupersession(s *assignment.Supersession, si *ShardInfo, orchestration Orchestration) error {
	if si.TR.Epoch == si.IR.Epoch {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid, ErrNothingToSupersede)
	}
	chain, err := CommittedChain(orchestration, si.PartitionID, si.ShardID, si.IR.Epoch)
	if err != nil || len(chain.Steps) == 0 {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid, err)
	}
	return verifySupersessionChain(s, si, chain)
}

// VerifySupersessionAt is the executor's state-dependent supersession check (pending state, installed tip, committed chain and base), for a
// proposer that judges a candidate at a parent block before it spends a Prepare on it.
func VerifySupersessionAt(s *assignment.Supersession, si *ShardInfo, orchestration Orchestration) error {
	return verifySupersession(s, si, orchestration)
}

func verifySupersessionChain(s *assignment.Supersession, si *ShardInfo, chain assignment.Chain) error {
	if si.TR.Epoch == si.IR.Epoch {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid, ErrNothingToSupersede)
	}
	if len(chain.Steps) == 0 {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid)
	}
	// The chain is folded into one acknowledgement under handoff.MaxSupersessionSpan: a supersession that would lengthen it past
	// that could be admitted here and then never acknowledged.
	if err := CheckSupersessionChainLength(len(chain.Steps)); err != nil {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid, err)
	}
	last := chain.Steps[len(chain.Steps)-1]
	if last.ShardEpoch != si.TR.Epoch || !bytes.Equal(last.ConfHash, si.ShardConfHash) {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid)
	}
	if err := assignment.VerifyChain(s, chain); err != nil {
		return errors.Join(ErrHandoffRecord, ErrSupersessionInvalid, err)
	}
	return nil
}

// The handoff binds one certified EVM parent. Its unique shard entry remains
// identifiable by that hash while the root refuses changes to it. Other
// partitions retain their normal certification path.
// frozenEVMShard is the designated EVM shard (the only shard of the designated partition type) a prepared handoff freezes
// from its Prepare record onward, before the frozen parent is bound at Freeze. It is selected by type, never by a parent hash.
func frozenEVMShard(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (types.PartitionShardID, bool, error) {
	var selected types.PartitionShardID
	found := false
	for key, conf := range configs {
		if conf == nil || conf.PartitionTypeID != evmPartitionTypeID {
			continue
		}
		if _, live := state.States[key]; !live {
			continue
		}
		if found {
			return selected, false, ErrHandoffRecord
		}
		selected, found = key, true
	}
	// A chain without a designated EVM shard has nothing to freeze before the parent is bound.
	return selected, found, nil
}

// frozenShardOf is the shard whose certification the control state currently refuses: from Prepare the designated EVM shard,
// from Freeze the shard the bound frozen parent identifies (the same shard; the EVM IR cannot move in between). Abort returns the
// control to "aborted", which freezes nothing: one transition lifts the Prepare-time and the Freeze-time freeze alike. A Prepare-time
// freeze also lapses by itself at the end of the Prepare window.
func frozenShardOf(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, control *handoffstate.ControlState, now backoff.Moment) (types.PartitionShardID, bool, error) {
	var zero types.PartitionShardID
	if control == nil {
		return zero, false, nil
	}
	switch control.Phase {
	case "prepared":
		if PrepareLapsed(control, now) {
			return zero, false, nil // no Freeze followed within the Prepare window
		}
		return frozenEVMShard(state, configs)
	case "endorsed", "committed":
		key, err := frozenShard(state, configs, control.FrozenParent)
		return key, err == nil, err
	}
	return zero, false, nil
}

func frozenShard(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, parent []byte) (types.PartitionShardID, error) {
	var selected types.PartitionShardID
	found := false
	if len(parent) != 32 {
		return selected, fmt.Errorf("%w: the frozen parent is not 32 bytes", ErrHandoffRecord)
	}
	for key, shard := range state.States {
		if shard == nil || shard.IR == nil || !bytes.Equal(shard.IR.BlockHash, parent) {
			continue
		}
		// The parent hash identifies one certified EVM shard, not an
		// aggregator that happens to present the same hash.
		conf := configs[key]
		if conf == nil {
			return selected, fmt.Errorf("%w: the shard presenting the frozen parent has no configuration", ErrHandoffRecord)
		}
		if conf.PartitionTypeID != evmPartitionTypeID {
			continue
		}
		if found {
			return selected, fmt.Errorf("%w: more than one EVM shard presents the frozen parent", ErrHandoffRecord)
		}
		selected, found = key, true
	}
	if !found {
		return selected, fmt.Errorf("%w: no EVM shard presents the frozen parent %x", ErrHandoffRecord, parent)
	}
	return selected, nil
}

// GenerateCertificates generates the certificates of the given shards for the block, sealed by commitQc, and sets each as the shard's LastCR.
func (x *ExecutedBlock) GenerateCertificates(commitQc *rctypes.QuorumCert, shards ShardSet, logs ...*slog.Logger) ([]*certification.CertificationResponse, error) {
	crs, err := x.certificates(commitQc, shards, loggerOr(logs, nil))
	if err != nil {
		return nil, err
	}
	for _, cr := range crs {
		x.ShardState.States[types.PartitionShardID{PartitionID: cr.Partition, ShardID: cr.Shard.Key()}].LastCR = cr
	}
	return crs, nil
}

func (x *ExecutedBlock) certificates(commitQc *rctypes.QuorumCert, shards ShardSet, log *slog.Logger) ([]*certification.CertificationResponse, error) {
	crs, rootHash, viewErrs, err := x.ShardState.certificationResponsesWithViews(x.HashAlgo, shards)
	if err != nil {
		return nil, fmt.Errorf("failed to generate root hash: %w", err)
	}
	// sanity check, data must not have changed, hence the root hash must still be the same
	if !bytes.Equal(rootHash, x.RootHash) {
		return nil, fmt.Errorf("root hash does not match previously calculated root hash")
	}
	// sanity check, if root hashes do not match then fall back to recovery
	if !bytes.Equal(rootHash, commitQc.LedgerCommitInfo.Hash) {
		return nil, fmt.Errorf("root hash does not match hash in commit QC")
	}
	if len(crs) == 0 {
		return nil, nil
	}
	// the partition view is optional proof material, never a reason to fail the certification
	for partition, err := range viewErrs {
		log.Warn("certification responses are sent without partition view",
			slog.Uint64("partition", uint64(partition)), slog.Uint64("round", x.GetRound()), logger.Error(err))
	}

	// The UC carries the signatures of the native seal. A legacy QC's signatures are those; a scheme 2 QC has two maps, and only its seal
	// signatures (the same voters' signatures over the unchanged native seal bytes) are the UC's: copying the vote signatures into a
	// seal would produce a certificate that does not verify, and none is produced from a scheme 2 QC that has no seal signatures.
	sealSignatures := commitQc.Signatures
	if commitQc.Scheme == votesig.SchemeDomainBound {
		if len(commitQc.SealSignatures) == 0 {
			return nil, fmt.Errorf("%w: scheme 2 commit QC has no seal signatures", votesig.ErrSignerSets)
		}
		sealSignatures = commitQc.SealSignatures
	}
	// create UnicitySeal for pending certificates
	uSeal := &types.UnicitySeal{
		Version:              1,
		NetworkID:            commitQc.LedgerCommitInfo.NetworkID,
		RootChainRoundNumber: commitQc.LedgerCommitInfo.RootChainRoundNumber,
		Epoch:                commitQc.LedgerCommitInfo.Epoch,
		Hash:                 commitQc.LedgerCommitInfo.Hash,
		Timestamp:            commitQc.LedgerCommitInfo.Timestamp,
		PreviousHash:         commitQc.LedgerCommitInfo.PreviousHash,
		Signatures:           sealSignatures,
	}
	for _, cr := range crs {
		cr.UC.UnicitySeal = uSeal
		shard := x.ShardState.States[types.PartitionShardID{PartitionID: cr.Partition, ShardID: cr.Shard.Key()}]
		if shard.Stat.Summary != nil {
			pair, err := executingQualityPair(shard)
			if err != nil {
				return nil, err
			}
			cr.QualityPair = pair.Bytes()
		}
	}
	return crs, nil
}

func (x *ExecutedBlock) GetRound() uint64 {
	if x != nil {
		return x.BlockData.GetRound()
	}
	return 0
}

func (x *ExecutedBlock) GetParentRound() uint64 {
	if x != nil {
		return x.BlockData.GetParentRound()
	}
	return 0
}

// designatesNoEVM reports that the committed state and configuration designate no live EVM shard: the selection is unambiguous and
// empty. An ambiguous selection is not that proof, and neither is a designated shard whose input record is missing or malformed.
func designatesNoEVM(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) bool {
	_, found, err := frozenEVMShard(state, configs)
	return err == nil && !found
}

// soleEVM is the state of the designated EVM shard, nil when there is none.
func soleEVM(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) *ShardInfo {
	key, found, err := frozenEVMShard(state, configs)
	if err != nil || !found {
		return nil
	}
	return state.States[key]
}

// certifiedEVM is the EVM state a block's certifications have not yet touched: the state root the designated EVM shard's input record
// carries and the hash of the block it certified (nil when that round was quiet: a quiet input record carries no block hash). It is the P
// a Retirement or RejectResult in the next block must name, and the one derivation both the executor and the proposer use.
func certifiedEVM(state ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (root [32]byte, block []byte, ok bool) {
	evm := soleEVM(state, configs)
	if evm == nil || evm.IR == nil || len(evm.IR.Hash) != 32 {
		return root, nil, false
	}
	ir := evm.IR
	copy(root[:], ir.Hash)
	if len(ir.BlockHash) == 32 {
		block = bytes.Clone(ir.BlockHash)
	}
	return root, block, true
}
