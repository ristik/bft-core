package storage

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrSuccessorBoundary is a final handoff record whose successor epoch cannot start from the state of the block that orders it: the
// configurations it derives do not install, or the first block of the successor epoch does not execute on them. The block is invalid; the
// attempt aborts or expires, and the old epoch goes on.
var ErrSuccessorBoundary = errors.New("the successor epoch cannot start from this handoff")

// DerivedPreview is an orchestration that can tell, without writing, which configurations are in effect at a round once a handoff's derived
// configurations are installed. It runs the installer's own checks (partitions.Orchestration does so in a transaction it rolls back).
type DerivedPreview interface {
	PreviewDerivedShardConfigs(confs []*types.PartitionDescriptionRecord, provenance []byte, round uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error)
}

// SuccessorBoundary is what the final handoff record of a block installs, derived from the block's final state before any root votes for it.
type SuccessorBoundary struct {
	// Trust is the successor root trust base and Genesis the epoch genesis that names the old checkpoint (q3format.SuccessorProjection).
	Trust *types.RootTrustBaseV1
	// Configs are the configurations in effect at the activation round, the derived ones installed.
	Configs map[types.PartitionShardID]*types.PartitionDescriptionRecord
	// First is the first block of the successor epoch at the activation round, executed on the anchor and the configurations, empty.
	First *ExecutedBlock
	// Output is the digest the root stages for H's branch and the installation must derive again (successorOutput).
	Output []byte
}

// checkSuccessorBoundary is the final check of ruling 5 (#1511) on a block that orders the final handoff record H in protocol revision 4: it runs
// after every shard request, acknowledgement, control and leader update of the block, over its final state h, and before the block is returned
// to be voted for. It derives everything the installation will derive from the same committed bytes (the successor trust base and epoch
// genesis, the configurations the candidate installs, checked by the orchestration's own installer without a write) and executes the first
// block of the successor epoch on them, empty, with the production executor: the epoch anchor at A*-1 with H's time, then the boundary at A*.
//
// The boundary is the same at every later round a first block can have: nothing installs another configuration before the next handoff, the
// anchor's state does not change in the suffix (ruling 1 keeps its time too), and the first block of the epoch derives its leader ring from
// the anchor whatever its round. Requests, votes and the mandatory closures of the ended epoch (built from the terminal bundle, which exists
// only after H) are the only inputs of a real first block that this empty one does not have; they are judged as in any block, and the
// closure duty is waived for this execution only.
//
// Nothing is written here; the store stages the output by branch (successor_output.go). A missing successor body is ErrAssignmentEvidence: the root fetches it and judges the block again.
func checkSuccessorBoundary(h *ExecutedBlock, orchestration Orchestration, hashAlg crypto.Hash, log *slog.Logger, authority handoffAuthority,
	candidates candidateSource, services *PosServices, leaders LeaderInputs) (*SuccessorBoundary, error) {
	control := h.ShardState.Control
	record, err := decodeOrderedRecord(control.RecordBytes)
	if err != nil || record.Kind != "commit" {
		return nil, ErrHandoffRecord
	}
	raw, err := readHandoffBody(candidates, record.NextBodyID)
	if err != nil || len(raw) == 0 {
		return nil, errors.Join(fmt.Errorf("%w: the successor body is not retained", ErrAssignmentEvidence), err)
	}
	body, err := q3format.DecodeBody(raw)
	if id := body.Identity(); err != nil || !bytes.Equal(id[:], record.NextBodyID) {
		return nil, errors.Join(fmt.Errorf("%w: the retained successor body is not the one H names", ErrAssignmentHistory), err)
	}
	tb, genesis, err := q3format.SuccessorProjection(body, record, h.RootHash, control.Digest())
	if err != nil {
		return nil, err
	}

	// the configurations, exactly as installCommittedAssignmentFrom derives them from the anchor
	configs, err := orchestration.ShardConfigs(control.OrderedRound)
	if err != nil {
		return nil, err
	}
	key, err := frozenShard(h.ShardState, configs, control.FrozenParent)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	// the checkpoint profile: the descriptor of H's state, with H's actual rounds and the configurations for H's round, can be encoded. The predecessor
	// link is not state: the voter derives the whole entry from its verified predecessor before it votes (consensus.checkSuccessorEntry).
	if checkpointProfile(authority) {
		state, err := checkpointStateOf(h, configs)
		if err == nil {
			err = state.Check()
		}
		if err != nil {
			return nil, errors.Join(ErrCheckpointState, err)
		}
	}
	preimage, err := retainedCommittedPreimage(candidates, record.NextBodyID)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	var confs []*types.PartitionDescriptionRecord
	var provenance []byte
	if len(preimage) == 0 {
		// root-only, as the installation judges it; an H that changes the shard's record names a candidate this root must fetch first
		if err := rootOnlySuccessor(h.ShardState.States[key], record); err != nil {
			return nil, errors.Join(fmt.Errorf("%w: the coupled successor's candidate is not retained", ErrAssignmentEvidence), err)
		}
	} else {
		retained, err := decodeRetainedBody(raw)
		if err != nil {
			return nil, err
		}
		if confs, provenance, err = validateCommittedAssignment(orchestration, hashAlg, h, record, retained, preimage, configs, key); err != nil {
			return nil, err
		}
	}
	at, err := previewConfigs(orchestration, confs, provenance, record.ActivationRound)
	if err != nil {
		return nil, err
	}
	// the successor epoch as the request authority of every shard reads it, checked after the first block below
	tip, err := ProjectEpoch(body, record, h.RootHash, control.Digest(), preimage)
	if err != nil {
		return nil, err
	}

	// the anchor, as InstallEpochAnchor writes it, and the first block on it
	anchor := &rctypes.EpochAnchor{GenesisID: genesis.ID(), Epoch: genesis.Epoch, Slot: genesis.Start - 1, StateRoot: bytes.Clone(h.RootHash)}
	if err := anchor.IsValid(); err != nil {
		return nil, err
	}
	root := &ExecutedBlock{HashAlgo: hashAlg, RootHash: bytes.Clone(h.RootHash), ShardState: h.ShardState,
		BlockData: &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: anchor.Epoch, Round: anchor.Slot, Timestamp: h.BlockData.Timestamp,
			Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}, Anchor: anchor}}
	first := &rctypes.BlockData{Version: rctypes.VersionHandoff, Epoch: anchor.Epoch, Round: genesis.Start, Timestamp: root.EarliestChildTime(),
		Payload: &rctypes.Payload{Version: rctypes.VersionHandoff}, Anchor: anchor}
	successor := &v1HandoffAuthority{trust: tb, predecessor: bytes.Clone(record.NextBodyID), priorVersion: freezeV3Version, v3: v3RulesOf(authority)}
	var successorLeaders LeaderInputs
	if leaders != nil {
		successorLeaders = boundaryLeaders{LeaderInputs: leaders, epoch: tb.Epoch, body: body}
	}
	if services != nil {
		boundary := *services
		boundary.boundary = true
		services = &boundary
	} else if _, profile, err := qualityConfig(at); err != nil {
		return nil, err
	} else if profile != 0 {
		services = &PosServices{boundary: true}
	}
	preview := previewOrchestration{Orchestration: orchestration, from: record.ActivationRound, configs: at}
	if len(preimage) != 0 {
		candidate, err := assignment.DecodeCommittedCandidate(preimage)
		if err != nil {
			return nil, err
		}
		preview.identities, preview.parameters = candidate.Identities, candidate.Parameters
		preview.identityShard = key
		preview.identityEpoch = at[key].Epoch
	}
	executed, err := root.extendWithAuthority(first, nil, preview,
		hashAlg, log, successor, candidates, services, successorLeaders)
	if err != nil {
		return nil, fmt.Errorf("the first block of epoch %d: %w", anchor.Epoch, err)
	}
	// the request authority of every shard, as the requests of the epoch are judged: the production chain through the verified history and
	// the projected epoch, and the view bound to the shard's actual parent (#1511 final review B2)
	var requests SuccessorRequestHistory
	if src, ok := candidates.(successorRequestSource); ok {
		requests = src.successorRequestHistory()
	}
	if err := checkSuccessorRequests(requests, tip, h, executed, hashAlg); err != nil {
		return nil, fmt.Errorf("the request authority of epoch %d: %w", anchor.Epoch, err)
	}
	output, err := SuccessorOutput(anchor.GenesisID, at, hashAlg)
	if err != nil {
		return nil, err
	}
	return &SuccessorBoundary{Trust: tb, Configs: at, First: executed, Output: output}, nil
}

// previewConfigs is the set of configurations in effect at round once confs are installed. An orchestration that can preview runs its
// installer's checks; any other one (a test double) gets the configurations overlaid in memory.
func previewConfigs(orchestration Orchestration, confs []*types.PartitionDescriptionRecord, provenance []byte, round uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	if len(confs) == 0 {
		return orchestration.ShardConfigs(round)
	}
	if p, ok := orchestration.(DerivedPreview); ok {
		return p.PreviewDerivedShardConfigs(confs, provenance, round)
	}
	at, err := orchestration.ShardConfigs(round)
	if err != nil {
		return nil, err
	}
	at = maps.Clone(at)
	for _, conf := range confs {
		if conf.EpochStart <= round {
			at[types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}] = conf
		}
	}
	return at, nil
}

// previewOrchestration answers with the previewed configurations from the activation round on. The histories the executor reads through the
// orchestration are the installed ones: a derived configuration enters them only at its installation.
type previewOrchestration struct {
	Orchestration
	from          uint64
	configs       map[types.PartitionShardID]*types.PartitionDescriptionRecord
	identities    []assignment.Identity
	identityShard types.PartitionShardID
	identityEpoch uint64
	parameters    bool // that epoch starts by a parameter result
}

func (o previewOrchestration) ShardConfigs(round uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error) {
	if round < o.from {
		return o.Orchestration.ShardConfigs(round)
	}
	return maps.Clone(o.configs), nil
}

func (o previewOrchestration) ShardConfig(partition types.PartitionID, shard types.ShardID, round uint64) (*types.PartitionDescriptionRecord, error) {
	if round < o.from {
		return o.Orchestration.ShardConfig(partition, shard, round)
	}
	if conf := o.configs[types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}]; conf != nil {
		return conf, nil
	}
	return nil, fmt.Errorf("shard conf missing for shard %s_%s", partition, shard)
}

func (o previewOrchestration) AcknowledgedIdentities(partition types.PartitionID, shard types.ShardID, epoch uint64) ([]assignment.Identity, [32]byte, error) {
	if epoch == o.identityEpoch && o.identityShard == (types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}) && len(o.identities) != 0 {
		digest, err := assignment.IdentitiesDigest(o.identities)
		if err != nil {
			return nil, [32]byte{}, err
		}
		hash, err := assignment.AssignmentHash(o.configs[o.identityShard], digest)
		return o.identities, hash, err
	}
	h, ok := o.Orchestration.(identityHistory)
	if !ok {
		return nil, [32]byte{}, fmt.Errorf("%w: orchestration keeps no incumbent baseline", ErrLifecycle)
	}
	return h.AcknowledgedIdentities(partition, shard, epoch)
}

func (o previewOrchestration) ParameterEpoch(partition types.PartitionID, shard types.ShardID, epoch uint64) (bool, error) {
	if epoch == o.identityEpoch && o.identityShard == (types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}) && len(o.identities) != 0 {
		return o.parameters, nil
	}
	if h, ok := o.Orchestration.(parameterHistory); ok {
		return h.ParameterEpoch(partition, shard, epoch)
	}
	return false, nil
}

func (o previewOrchestration) DerivedChain(partition types.PartitionID, shard types.ShardID, afterEpoch uint64) ([]assignment.ChainStep, error) {
	h, ok := o.Orchestration.(derivedHistory)
	if !ok {
		return nil, fmt.Errorf("%w: orchestration keeps no derived history", ErrAssignmentHistory)
	}
	return h.DerivedChain(partition, shard, afterEpoch)
}

func (o previewOrchestration) ShardConfigByEpoch(partition types.PartitionID, shard types.ShardID, epoch uint64) (*types.PartitionDescriptionRecord, error) {
	h, ok := o.Orchestration.(derivedHistory)
	if !ok {
		return nil, fmt.Errorf("%w: orchestration keeps no derived history", ErrAssignmentHistory)
	}
	return h.ShardConfigByEpoch(partition, shard, epoch)
}

// boundaryLeaders names the successor epoch's leader policy and committee as the trust-base store will once the epoch is installed
// (trustLeaderInputs): the body's tuple, which revision 4 pins for every epoch, and its members in sorted order.
type boundaryLeaders struct {
	LeaderInputs
	epoch uint64
	body  q3format.BodyV3
}

func (l boundaryLeaders) LeaderCommittee(epoch uint64) ([]string, bool, error) {
	if epoch != l.epoch {
		return l.LeaderInputs.LeaderCommittee(epoch)
	}
	if l.body.Config.LeaderPolicy != q3format.LeaderPolicyReputationV3 {
		return nil, false, nil
	}
	committee := make([]string, 0, len(l.body.Members))
	for _, m := range l.body.Members {
		committee = append(committee, m.NodeID)
	}
	slices.Sort(committee)
	return committee, true, nil
}

func (l boundaryLeaders) QualityRoot(epoch uint64) (QualityRoot, error) {
	if epoch != l.epoch {
		if inputs, ok := l.LeaderInputs.(qualityLeaderInputs); ok {
			return inputs.QualityRoot(epoch)
		}
		return QualityRoot{}, ErrLeaderInputs
	}
	if l.body.Config.SigningScheme != 2 {
		return QualityRoot{}, ErrLeaderInputs
	}
	root := QualityRoot{Policy: l.body.Config.LeaderPolicy, Quorum: l.body.RootThreshold}
	for _, m := range l.body.Members {
		root.Members = append(root.Members, &types.NodeInfo{NodeID: m.NodeID, SigKey: m.ConsensusKey, Stake: m.Weight})
	}
	return root, nil
}

func (l boundaryLeaders) QualityLeader(root QualityRoot, ring *rctypes.LeaderState, round uint64) (string, error) {
	if inputs, ok := l.LeaderInputs.(qualityLeaderInputs); ok {
		return inputs.QualityLeader(root, ring, round)
	}
	return "", ErrLeaderInputs
}
