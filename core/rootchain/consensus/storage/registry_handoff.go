package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// On a chain with a validator registry one block orders the whole handoff of a registry result: a Commit record with the Freeze v5 companion.
// Every root judges the block on the state of its parent and the certificate for the parent, which the block carries:
//
//  1. a Prepare could be ordered: no other handoff is open, and the previous one is acknowledged;
//  2. the last certification of the EVM shard is committed, at the latest by that certificate, so P, the EVM block it names, is final;
//  3. the record names this network, epoch and round, the current body and the open attempt;
//  4. it names the body, the frozen commitment and the activation round that follow from the companion, P and the block's round;
//  5. the registry admission passes, with the time of the block as the time of the Prepare;
//  6. the successor's technical record is the one the candidate gives, and the first block of the new epoch can be executed;
//  7. the block certifies nothing of the EVM shard and orders no handoff view.
//
// Check 2 is the condition for a request of the EVM shard, so the handoff can take the place of one, however often the shard is certified. A root
// takes in the certificate before it executes the block. So it has committed the certification of P, and queued its
// certificate for delivery, before it votes.
//
// A block that is abandoned changes nothing. After it, its branch carries empty blocks only, so the EVM stays at P.
//
// The exact recovery keeps its three records, because the committee in office signs it after seeing the first.

var (
	// ErrRegistryHandoff refuses a block that orders the handoff of a registry result against the rules above.
	ErrRegistryHandoff = errors.New("registry handoff refused")
	// ErrEVMNotCommitted refuses it while the last certification of the EVM shard is not known, or not committed by a certificate the chain carries.
	ErrEVMNotCommitted = fmt.Errorf("%w: the last certification of the EVM shard is not committed", ErrRegistryHandoff)
	// ErrHandoffWithView refuses it with a handoff view in the same block.
	ErrHandoffWithView = fmt.Errorf("%w: the block also orders a handoff view", ErrRegistryHandoff)
)

// registryAuthority is the authority of a registry chain. No other chain orders a handoff in one block.
type registryAuthority interface {
	// VerifyRegistryHandoff checks the record against the companion and the certified EVM block, which it returns.
	VerifyRegistryHandoff(r handoffstate.OrderedHandoffRecord, companion []byte) (parent []byte, err error)
}

// applyRegistryHandoff is the control transition of the block: from a state that admits a Prepare to the committed one.
func applyRegistryHandoff(previous *handoffstate.ControlState, r handoffstate.OrderedHandoffRecord, data []byte, round uint64, authority handoffAuthority,
	companion []byte) (*handoffstate.ControlState, error) {
	registry, ok := authority.(registryAuthority)
	if !ok {
		return nil, errors.Join(ErrHandoffRecord, ErrRegistryHandoff, errors.New("a Commit carries no companion on a chain without a validator registry"))
	}
	parent, err := registry.VerifyRegistryHandoff(r, companion)
	if err != nil {
		return nil, errors.Join(ErrHandoffRecord, err)
	}
	digest := sha256.Sum256(companion)
	return &handoffstate.ControlState{Network: r.Network, Epoch: r.Epoch, PredecessorBodyID: bytes.Clone(r.PredecessorBodyID), Attempt: r.Attempt,
		Phase: "committed", OrderedRound: round, RecordBytes: bytes.Clone(data), PreviousDigest: previous.Digest(), FrozenParent: parent,
		FreezeCompanionHash: digest[:]}, nil
}

// openForHandoff holds the checks that need no derivation.
func (a *vrFreezeAuthority) openForHandoff() error {
	switch {
	case a.evm == nil || a.evm.IR == nil || len(a.evm.IR.BlockHash) != 32:
		return ErrPrepareNoEVMParent
	case !a.evm.Reference.Committed():
		return ErrEVMNotCommitted
	case len(a.query.Control.UnackedParent) != 0 && bytes.Equal(a.query.Control.UnackedParent, a.evm.IR.BlockHash):
		return fmt.Errorf("%w: the previous root-only handoff has no EVM block after its frozen parent yet", ErrAssignmentAckPending)
	case slices.ContainsFunc(a.controls, func(c rctypes.PosControl) bool { return c.Op == rctypes.OpHandoffView && c.Registry }):
		return ErrHandoffWithView
	}
	return nil
}

// VerifyRegistryHandoff derives the successor from the companion at the certified EVM block and matches the record to it.
func (a *vrFreezeAuthority) VerifyRegistryHandoff(r handoffstate.OrderedHandoffRecord, companion []byte) ([]byte, error) {
	if !validFreezeCompanionSize(len(companion)) {
		return nil, fmt.Errorf("%w: a companion of %d bytes", ErrRegistryHandoff, len(companion))
	}
	if err := a.openForHandoff(); err != nil {
		return nil, err
	}
	fv, err := handoffview.DecodeFreezeV5(companion)
	if err != nil {
		return nil, errors.Join(ErrRegistryHandoff, err)
	}
	if err := a.deriveV5(r, fv); err != nil {
		return nil, err
	}
	want, ok := CommitActivationRound(a.vr.intent.Body.EarliestActivation, r.OrderedRound)
	if err := requireActivationRound(r, want, ok); err != nil {
		return nil, err
	}
	cd := sha256.Sum256(fv.Candidate)
	if !bytes.Equal(r.FrozenID, handoffstate.D4FrozenID(r.NextBodyID, a.vr.intent.Body.StateSummary, a.query.LatestEVMBlock, cd[:], r.Attempt, r.PredecessorBodyID)) {
		return nil, fmt.Errorf("%w: the frozen commitment", ErrVRFreeze)
	}
	return bytes.Clone(a.query.LatestEVMBlock), nil
}

// orderRegistryHandoff judges the rest of the block over its state and takes it over: the Prepare and the Freeze of the backoff, the staged result,
// the pending assignment and the committed schedule. It returns the candidates with the ones of this block, for the check of the next epoch.
func (x *ExecutedBlock) orderRegistryHandoff(v *vrStep, pos *posStep, svc *VRServices, r handoffstate.OrderedHandoffRecord, block *rctypes.BlockData, state ShardStates,
	confs map[types.PartitionShardID]*types.PartitionDescriptionRecord, orchestration Orchestration, authority handoffAuthority, candidates candidateSource,
	hash crypto.Hash) (candidateSource, error) {
	key, _, err := frozenEVMShard(state, confs) // found by VerifyRegistryHandoff
	if err != nil {
		return nil, err
	}
	evm := state.States[key]
	if err := v.prepare(block.Epoch, r.Attempt, block.Timestamp); err != nil {
		return nil, err
	}
	if err := x.admitV5(v, pos, svc, r, block, evm, confs[key], state.States, confs, orchestration, authority, key); err != nil {
		return nil, err
	}
	want, err := AssignmentSuccessorTRHash(evm, v.fv5.Candidate, r.ActivationRound, hash)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(want, r.SuccessorTRHash) {
		return nil, fmt.Errorf("%w: %w: the record names another technical record of the successor than the candidate gives", ErrHandoffRecord, ErrAssignmentHistory)
	}
	if err := pos.commit(r, true); err != nil {
		return nil, err
	}
	next, err := v.state.CommitSchedule(r.Epoch + 1)
	if err != nil {
		return nil, errors.Join(ErrVRMode, err)
	}
	v.set(next)
	return &orderedCandidates{candidateSource: candidates, id: bytes.Clone(r.NextBodyID), retention: v.frozen}, nil
}

// orderedCandidates is the store's candidates with the successor that the block being executed brings along: it is retained only when the block
// is added.
type orderedCandidates struct {
	candidateSource
	id        []byte
	retention *vrRetention
}

func (c *orderedCandidates) HandoffBody(id []byte) ([]byte, error) {
	if bytes.Equal(id, c.id) {
		return c.retention.Body, nil
	}
	return readHandoffBody(c.candidateSource, id)
}

func (c *orderedCandidates) HandoffCandidate(id []byte) ([]byte, error) {
	if bytes.Equal(id, c.id) {
		return c.retention.V5, nil
	}
	return readCandidate(c.candidateSource, id)
}

func (c *orderedCandidates) HandoffVRCandidate(id []byte) ([]byte, error) {
	if bytes.Equal(id, c.id) {
		return c.retention.V6, nil
	}
	if s, ok := c.candidateSource.(vrCandidateSource); ok {
		return s.HandoffVRCandidate(id)
	}
	return nil, nil
}

func (c *orderedCandidates) successorRequestHistory() SuccessorRequestHistory {
	if s, ok := c.candidateSource.(successorRequestSource); ok {
		return s.successorRequestHistory()
	}
	return nil
}
