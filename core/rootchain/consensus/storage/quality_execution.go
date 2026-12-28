package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ParamQualityProfile is part of the authenticated EVM configuration. A
// generation pins its measurement profile from genesis.
const ParamQualityProfile = "validator_quality_profile"

// QualityRoot supplies the installed root projection and selector inputs from
// authenticated trust-base history, including during successor preview.
type QualityRoot struct {
	Policy  string
	Members []*types.NodeInfo
	Quorum  uint64
}

type qualityLeaderInputs interface {
	QualityRoot(epoch uint64) (QualityRoot, error)
	QualityLeader(root QualityRoot, ring *rctypes.LeaderState, round uint64) (string, error)
}

func qualityConfig(configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (types.PartitionShardID, quality.Profile, error) {
	var key types.PartitionShardID
	var profile quality.Profile
	for k, conf := range configs {
		value, exists := conf.PartitionParams[ParamQualityProfile]
		if !exists {
			continue
		}
		if profile != 0 || conf.PartitionTypeID != epochtrust.EVMPartitionTypeID || len(conf.Validators) == 0 {
			return key, 0, fmt.Errorf("%w: quality requires one governed EVM shard", ErrNetworkProfile)
		}
		switch value {
		case "1":
			profile = quality.TestProfile
		case "2":
			profile = quality.MainProfile
		default:
			return key, 0, fmt.Errorf("%w: unknown quality profile %q", ErrNetworkProfile, value)
		}
		key = k
	}
	return key, profile, nil
}

func QualityGenesisEnabled(orchestration Orchestration) (bool, error) {
	configs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound + 1)
	if err != nil {
		return false, err
	}
	_, p, err := qualityConfig(configs)
	return p != 0, err
}

// ValidateQualityGenesis checks both installed projections before the
// governed generation can begin signing.
func ValidateQualityGenesis(orchestration Orchestration, leaders LeaderInputs) error {
	configs, err := orchestration.ShardConfigs(rctypes.GenesisRootRound + 1)
	if err != nil {
		return err
	}
	key, profile, err := qualityConfig(configs)
	if err != nil || profile == 0 {
		return err
	}
	inputs, ok := leaders.(qualityLeaderInputs)
	if !ok {
		return ErrLeaderInputs
	}
	root, err := inputs.QualityRoot(rctypes.GenesisRootEpoch)
	if err != nil {
		return err
	}
	if root.Policy != q3format.LeaderPolicyReputationV3 {
		return fmt.Errorf("%w: governed genesis requires reputation v3", ErrLeaderInputs)
	}
	conf := configs[key]
	history, ok := orchestration.(identityHistory)
	if !ok {
		return ErrAssignmentHistory
	}
	ids, _, err := history.AcknowledgedIdentities(conf.PartitionID, conf.ShardID, conf.Epoch)
	if err != nil {
		return err
	}
	if err := assignment.ValidateQualityGenesisWeights(conf, ids); err != nil {
		return err
	}
	_, err = newQualityContext(profile, root, orchestration, configs[key])
	return err
}

func qualityCommittee(orch Orchestration, conf *types.PartitionDescriptionRecord) (*quality.Assignment, []continuity.Member, error) {
	history, ok := orch.(identityHistory)
	if !ok {
		return nil, nil, ErrAssignmentHistory
	}
	ids, _, err := history.AcknowledgedIdentities(conf.PartitionID, conf.ShardID, conf.Epoch)
	if err != nil {
		return nil, nil, err
	}
	return qualityMembers(ids, conf)
}

func qualityMembers(ids []assignment.Identity, conf *types.PartitionDescriptionRecord) (*quality.Assignment, []continuity.Member, error) {
	members := make([]continuity.Member, len(ids))
	if len(ids) != len(conf.Validators) {
		return nil, nil, quality.ErrMismatch
	}
	validators := make(map[string]*types.NodeInfo, len(conf.Validators))
	for _, v := range conf.Validators {
		if v == nil {
			return nil, nil, quality.ErrMismatch
		}
		validators[v.NodeID] = v
	}
	for i, id := range ids {
		if len(id.StakingID) != 32 {
			return nil, nil, quality.ErrBounds
		}
		v := validators[id.EVMNodeID]
		if v == nil || v.Stake != id.Weight || !bytes.Equal(v.SigKey, id.EVMKey) {
			return nil, nil, quality.ErrMismatch
		}
		members[i] = continuity.Member{ID: continuity.StakingID(id.StakingID), RootNodeID: id.RootNodeID, RootKey: id.RootKey, EVMNodeID: id.EVMNodeID, EVMKey: id.EVMKey, Weight: id.Weight}
	}
	slices.SortFunc(members, func(a, b continuity.Member) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	a, err := quality.NewAssignment(members)
	return a, members, err
}

// qualityContext is immutable and shared across branches in the same
// verified root and shard assignment. Only each branch's live window is copied.
type qualityContext struct {
	profile    quality.Profile
	assignment *quality.Assignment
	root       QualityRoot
	rootIDs    map[string]uint64
	committee  []string
}

type qualityStep struct {
	*qualityContext
	key   types.PartitionShardID
	state *quality.State
	reset bool
}

func newQualityContext(profile quality.Profile, root QualityRoot, orch Orchestration, conf *types.PartitionDescriptionRecord) (*qualityContext, error) {
	a, members, err := qualityCommittee(orch, conf)
	if err != nil {
		return nil, err
	}
	if len(root.Members) != len(members) {
		return nil, quality.ErrMismatch
	}
	ctx := &qualityContext{profile: profile, assignment: a, root: root, rootIDs: make(map[string]uint64, len(members))}
	projection := make(map[string]*types.NodeInfo, len(root.Members))
	for _, v := range root.Members {
		if v == nil {
			return nil, quality.ErrMismatch
		}
		projection[v.NodeID] = v
		ctx.committee = append(ctx.committee, v.NodeID)
	}
	for _, m := range members {
		v := projection[m.RootNodeID]
		if v == nil || v.Stake != m.Weight || !bytes.Equal(v.SigKey, m.RootKey) {
			return nil, quality.ErrMismatch
		}
		ctx.rootIDs[m.RootNodeID] = binary.BigEndian.Uint64(m.ID[24:])
	}
	slices.Sort(ctx.committee)
	return ctx, nil
}

func startQuality(parent *ExecutedBlock, block *rctypes.BlockData, next *ShardStates, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, orchestration Orchestration, bootstrap, preview bool, leaders LeaderInputs) (*qualityStep, error) {
	key, p, err := qualityConfig(configs)
	if err != nil {
		return nil, err
	}
	oldRing := parent.ShardState.Leader
	if p == 0 {
		if oldRing != nil && oldRing.Service != nil {
			return nil, ErrNetworkProfile
		}
		return nil, nil
	}
	if next.Control == nil || next.States[key] == nil {
		return nil, ErrNetworkProfile
	}
	inputs, ok := leaders.(qualityLeaderInputs)
	if !ok {
		return nil, ErrLeaderInputs
	}
	genesis := parent.GetRound() == rctypes.GenesisRootRound && parent.BlockData.Epoch == rctypes.GenesisRootEpoch
	reset := bootstrap || genesis
	prior := parent.ShardState.States[key]
	if err := checkEVMOrderStep(prior, next.States[key], configs[key], orchestration); err != nil {
		return nil, err
	}
	ctx := parent.ShardState.qualityContext
	if !genesis {
		if prior == nil || prior.Stat.Summary == nil {
			return nil, quality.ErrMissing
		}
		if !bootstrap && prior.TR.Epoch != next.States[key].TR.Epoch {
			return nil, ErrAssignmentHistory
		}
		if ctx != nil {
			if ctx.profile != p {
				return nil, quality.ErrMismatch
			}
		} else {
			summary, err := quality.DecodeSummary(prior.Stat.Summary)
			if err != nil || summary.Profile != p {
				return nil, quality.ErrMismatch
			}
		}
	}
	if reset || ctx == nil || !bytes.Equal(prior.ShardConfHash, next.States[key].ShardConfHash) {
		root, err := inputs.QualityRoot(block.Epoch)
		if err != nil {
			return nil, err
		}
		ctx, err = newQualityContext(p, root, orchestration, configs[key])
		if err != nil {
			return nil, err
		}
	}
	// The epoch of a parameter result has a new shard epoch and the same assignment. Its observations go on.
	carried := false
	if bootstrap && prior.TR.Epoch != next.States[key].TR.Epoch {
		if carried, err = parameterEpoch(orchestration, configs[key]); err != nil {
			return nil, err
		}
	}
	step := &qualityStep{qualityContext: ctx, key: key, reset: reset}
	a, root := ctx.assignment, ctx.root
	var ring *rctypes.LeaderState
	var base uint64
	if reset {
		base = parent.GetRound()
		seed := parent.RootHash
		if bootstrap {
			seed = block.Anchor.GenesisID
			base = block.Anchor.Slot
		}
		// The initial floor has no carried ordinary QC.
		ring, err = rctypes.NewLeaderState(seed, block.Epoch, base+1, uint64(a.Size()), block.Round)
		if err != nil {
			return nil, err
		}
		ring.Records = ring.Records[:1]
		if genesis {
			step.state, err = quality.NewState(p, block.Epoch, a)
		} else {
			step.state, err = succeedingQuality(oldRing, prior, next.States[key], p, block.Epoch, a, carried, orchestration, configs[key])
		}
	} else {
		if oldRing == nil || oldRing.Service == nil {
			return nil, quality.ErrMissing
		}
		ring = oldRing
		base = parent.GetRound()
		if parent.ShardState.qualityLive != nil && ctx == parent.ShardState.qualityContext {
			step.state = parent.ShardState.qualityLive.Clone()
		} else {
			step.state, err = quality.DecodeState(ring.Service, p, block.Epoch, a)
		}
	}
	if err != nil {
		return nil, err
	}
	// A replayed child may already hold the next authorization. Its leader is
	// compared after the resolution, the parent's here.
	authorized := next.States[key]
	if !reset {
		started := *authorized
		started.TR = prior.TR
		authorized = &started
	}
	if err = authorized.checkEVMLeader(step.state); err != nil {
		return nil, err
	}
	if reset {
		shard := next.States[key]
		if carried {
			err = carrySummary(prior, shard, block.Epoch, a)
		} else {
			err = step.snapshot(shard, 0)
		}
		if err != nil {
			return nil, err
		}
		if genesis {
			shard.PrevEpochStat, err = types.Cbor.Marshal(shard.Stat)
			if err != nil {
				return nil, err
			}
		}
		shard.TR.StatHash, err = shard.statHash(parent.HashAlgo)
		if err != nil {
			return nil, err
		}
		if bootstrap {
			record, err := decodeOrderedRecord(parent.ShardState.Control.RecordBytes)
			if err != nil {
				return nil, err
			}
			digest, err := shard.TR.Hash()
			if err != nil || !bytes.Equal(digest, record.SuccessorTRHash) {
				return nil, ErrAssignmentHistory
			}
		}
	}
	leader, err := inputs.QualityLeader(root, ring, block.Round)
	if err != nil {
		return nil, err
	}
	if !preview && block.Author != leader {
		return nil, fmt.Errorf("%w: ordinary child has a different scheduled leader", ErrLeaderInputs)
	}
	event := quality.OrdinaryChild{ParentRound: base, ChildRound: block.Round, ParentEpoch: block.Epoch, ChildEpoch: block.Epoch, ParentOrdinary: !reset, Leader: step.rootIDs[leader]}
	if gap := block.Round - base - 1; gap > 0 && gap <= uint64(4*a.Size()+4) {
		missed, err := inputs.QualityLeader(root, ring, block.Round-1)
		if err != nil {
			return nil, err
		}
		event.MissedLeader = step.rootIDs[missed]
	}
	if !reset {
		if block.Qc == nil {
			return nil, rctypes.ErrLeaderState
		}
		for signer := range block.Qc.Signatures {
			event.ParentVoters = append(event.ParentVoters, step.rootIDs[signer])
		}
	}
	// The next collector is known only on the child's history, the missed
	// leader above only on the parent's.
	if reset {
		ring.Records = append(ring.Records, rctypes.LeaderRecord{Round: block.Round})
	} else {
		// A boundary preview has no author yet. Execution above requires
		// the carrier to have exactly this scheduled author.
		ring, err = appendLeaderQC(ring, block, ctx.committee, leader)
		if err != nil {
			return nil, err
		}
	}
	collector, err := inputs.QualityLeader(root, ring, block.Round+1)
	if err != nil {
		return nil, err
	}
	event.NextCollector = step.rootIDs[collector]
	if err = step.state.ApplyOrdinary(event); err != nil {
		return nil, err
	}
	next.Leader = ring
	next.qualityContext = ctx
	next.qualityLive = step.state
	return step, nil
}

// parameterHistory tells from the committed candidate whether a shard epoch was started by a parameter result.
type parameterHistory interface {
	ParameterEpoch(partition types.PartitionID, shard types.ShardID, epoch uint64) (bool, error)
}

// parameterEpoch is false for an orchestration without such a history. Were that wrong, the technical record of the first block would
// differ from the one that the committed handoff names.
func parameterEpoch(orchestration Orchestration, conf *types.PartitionDescriptionRecord) (bool, error) {
	history, ok := orchestration.(parameterHistory)
	if !ok {
		return false, nil
	}
	return history.ParameterEpoch(conf.PartitionID, conf.ShardID, conf.Epoch)
}

// carrySummary makes the last summary of the closing epoch the first one of its successor, as successorTechnicalRecord does for the handoff.
func carrySummary(prior, shard *ShardInfo, epoch uint64, a *quality.Assignment) error {
	old, err := quality.DecodeSummary(prior.Stat.Summary)
	if err != nil {
		return err
	}
	first, err := old.Carry(epoch, shard.TR.Epoch, a)
	if err != nil {
		return err
	}
	shard.Stat.Summary, err = first.Encode()
	return err
}

// succeedingQuality opens the windows of a new root epoch. What the closing
// state knows about faulty members carries over to those that stay. After a
// parameter result (carried) the windows go on as well.
func succeedingQuality(closing *rctypes.LeaderState, prior, next *ShardInfo, p quality.Profile, epoch uint64, a *quality.Assignment, carried bool, orchestration Orchestration, conf *types.PartitionDescriptionRecord) (*quality.State, error) {
	if closing == nil || closing.Service == nil {
		return nil, quality.ErrMissing
	}
	same := prior.TR.Epoch == next.TR.Epoch
	old := a
	if !same {
		history, ok := orchestration.(derivedHistory)
		if !ok {
			return nil, ErrAssignmentHistory
		}
		oldConf, err := history.ShardConfigByEpoch(conf.PartitionID, conf.ShardID, prior.TR.Epoch)
		if err != nil {
			return nil, err
		}
		if oldConf == nil {
			return nil, ErrAssignmentHistory
		}
		if old, _, err = qualityCommittee(orchestration, oldConf); err != nil {
			return nil, err
		}
	}
	state, err := quality.DecodeState(closing.Service, p, closing.Epoch, old)
	if err != nil {
		return nil, fmt.Errorf("closing quality state: %w", err)
	}
	if carried {
		return state.Continue(epoch, a)
	}
	return state.Reset(p, epoch, a, same)
}

func (s *qualityStep) snapshot(shard *ShardInfo, round uint64) error {
	summary, err := s.state.Summary(shard.TR.Epoch, round).Encode()
	if err != nil {
		return err
	}
	shard.Stat.Summary = summary
	return nil
}

func (s *qualityStep) resolve(shard *ShardInfo, reason rctypes.IRChangeReason, round uint64) error {
	var kind quality.Resolution
	switch reason {
	case rctypes.Quorum:
		kind = quality.Block
	case rctypes.QuorumNotPossible:
		kind = quality.Impossible
	case rctypes.T2Timeout:
		kind = quality.Timeout
	default:
		return errors.New("unknown quality resolution")
	}
	if shard.AssignmentStart == 0 {
		return quality.ErrMismatch
	}
	leader, owner, err := shard.evmLeader(s.state)
	if err != nil {
		return err
	}
	if leader.NodeID != shard.TR.Leader {
		return quality.ErrMismatch
	}
	if err := s.state.ApplyEVMResolution(kind, leader.ID, owner.ID); err != nil {
		return err
	}
	return s.snapshot(shard, round)
}
