package storage

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ProjectedEpoch is the successor epoch a final handoff record H commits, as a shard's request authority reads it, before the verified
// history holds it (#1511 final review B2). Everything in it is derived from H's committed bytes and H's state, as the history derives its entry
// from the same bytes once the commit is certified: the record, the retained body and the committed candidate, the projected trust base,
// and whether the epoch is root-only (the body's change-record hash commits the operator candidate of its own members). It is a
// VerifiedContinuation, so the production derivation of a shard's chain takes it in place of a verified entry; nothing in it is signed.
type ProjectedEpoch struct {
	epoch, start, earliest uint64
	bodyID, commitID       [32]byte
	tb                     *types.RootTrustBaseV1
	record                 handoffstate.OrderedHandoffRecord
	preimage               []byte
	rootOnly, derived      bool
	standing               bool // the body's tuple is the standing-consent profile
}

var _ VerifiedContinuation = ProjectedEpoch{}

// ProjectEpoch is the successor epoch of the body that the committed record names, H's state root and control digest, and the committed
// candidate (none for a root-only epoch). A body that does not name the operator candidate of its own members commits an assignment, whose
// candidate must be supplied: missing candidate bytes are never evidence that no shard changes.
func ProjectEpoch(body q3format.BodyV3, record handoffstate.OrderedHandoffRecord, stateRoot, controlDigest, preimage []byte) (ProjectedEpoch, error) {
	id := body.Identity()
	if record.Kind != "commit" || !bytes.Equal(record.NextBodyID, id[:]) {
		return ProjectedEpoch{}, fmt.Errorf("%w: the record does not commit the body", ErrAssignmentHistory)
	}
	tb, genesis, err := q3format.SuccessorProjection(body, record, stateRoot, controlDigest)
	if err != nil {
		return ProjectedEpoch{}, errors.Join(ErrAssignmentHistory, err)
	}
	operator, err := handoffstate.D4OperatorCandidateDigest(body.Members)
	if err != nil {
		return ProjectedEpoch{}, errors.Join(ErrAssignmentHistory, err)
	}
	rootOnly := bytes.Equal(body.ChangeRecordHash, handoffstate.D4CandidateContextHash(record.Network, record.PredecessorBodyID, record.Attempt, operator[:],
		body.EarliestActivation))
	if !rootOnly && len(preimage) == 0 {
		return ProjectedEpoch{}, fmt.Errorf("%w: epoch %d commits an assignment whose candidate is not retained", ErrAssignmentEvidence, genesis.Epoch)
	}
	if rootOnly {
		preimage = nil
	}
	return ProjectedEpoch{epoch: genesis.Epoch, start: record.ActivationRound, earliest: body.EarliestActivation, bodyID: id, commitID: [32]byte(record.ID()),
		tb: tb, record: record, preimage: bytes.Clone(preimage), rootOnly: rootOnly, derived: body.Config.Derived(),
		standing: body.Config.StandingConsent()}, nil
}

// Handoff is the committed record alone: the commit evidence does not exist before H is certified, and no request derivation reads it.
func (e ProjectedEpoch) Handoff() (handoffmodel.VerifiedHandoff, handoffstate.EpochGenesis, bool) {
	return handoffmodel.VerifiedHandoff{RecordID: bytes.Clone(e.commitID[:]), Record: e.record}, handoffstate.EpochGenesis{}, true
}
func (e ProjectedEpoch) Epoch() uint64                      { return e.epoch }
func (e ProjectedEpoch) Start() uint64                      { return e.start }
func (e ProjectedEpoch) EarliestActivation() uint64         { return e.earliest }
func (e ProjectedEpoch) BodyID() [32]byte                   { return e.bodyID }
func (e ProjectedEpoch) ActivationCommitID() [32]byte       { return e.commitID }
func (e ProjectedEpoch) Projection() *types.RootTrustBaseV1 { return e.tb }
func (e ProjectedEpoch) RootOnly() bool                     { return e.rootOnly }

// Record is the committed record H holds, Preimage the committed candidate (nil for a root-only epoch), and Derived whether the body is of
// protocol revision 4.
func (e ProjectedEpoch) Record() handoffstate.OrderedHandoffRecord { return e.record }
func (e ProjectedEpoch) Preimage() []byte                          { return bytes.Clone(e.preimage) }
func (e ProjectedEpoch) Derived() bool                             { return e.derived }

// StandingConsent is whether the body's tuple is the standing-consent profile.
func (e ProjectedEpoch) StandingConsent() bool { return e.standing }

// SuccessorRequestHistory is the request history H is judged with: the root's verified history, read-only, with the successor epoch appended by
// the same steps that derive an epoch of the verified history (q3active.RequestHistory).
type SuccessorRequestHistory interface {
	Network() uint64
	Version() uint64
	// ProjectedRequestChain is the shard's validated chain through the verified history and then tip; nothing of it is kept.
	ProjectedRequestChain(partition types.PartitionID, shard types.ShardID, tip ProjectedEpoch) (*RequestChain, error)
}

type successorRequestsRef struct{ h SuccessorRequestHistory }

// SetSuccessorRequestHistory sets the request history the final check of a block that orders H judges the successor's request authority with.
// A root of protocol revision 4 sets it at startup, before any activation: without it every H is refused, because the authority could not be
// judged before the last reversible decision.
func (x *BlockStore) SetSuccessorRequestHistory(h SuccessorRequestHistory) {
	if h == nil {
		x.successorRequests.Store(nil)
		return
	}
	x.successorRequests.Store(&successorRequestsRef{h})
}

// SuccessorRequestHistory is the history SetSuccessorRequestHistory set, nil without one: a store that replaces this one takes it over.
func (x *BlockStore) SuccessorRequestHistory() SuccessorRequestHistory {
	return x.successorRequestHistory()
}

func (x *BlockStore) successorRequestHistory() SuccessorRequestHistory {
	if r := x.successorRequests.Load(); r != nil {
		return r.h
	}
	return nil
}

// successorRequestSource is the capability of a candidate source (a BlockStore) that holds the successor request history.
type successorRequestSource interface {
	successorRequestHistory() SuccessorRequestHistory
}

// checkSuccessorRequests runs, at H, the production request-authority checks of the successor epoch on every shard the old checkpoint holds and
// the successor keeps (#1511 final review B2): the shard's chain through the verified history and the projected epoch (the prior activation or
// continuation, the real activation of an assignment or a registry change, each linked to the one before), then the view a request of the
// epoch's second round is judged under, bound to the shard's actual parent: the first block of the epoch, executed. A shard whose history
// cannot be derived, or whose parent is not the state the chain names for it, refuses the block before any root votes for it.
//
// Two kinds of shard are outside the check. A partition the handoff adds has no chain before its installation: its anchor is the adding
// handoff's own configuration, which the installation checks. A shard without a certificate has no certified parent to bind a view to, as at
// any round: its first request is judged once it has one.
func checkSuccessorRequests(src SuccessorRequestHistory, tip ProjectedEpoch, old, first *ExecutedBlock, hashAlg crypto.Hash) error {
	if src == nil {
		return fmt.Errorf("%w: this root has no request history to judge the successor's request authority with", ErrAssignmentHistory)
	}
	parentID, err := first.BlockData.Hash(hashAlg)
	if err != nil {
		return err
	}
	round := first.GetRound() + 1
	if round <= tip.Start() {
		return fmt.Errorf("%w: the first block of the successor is not at its activation round", ErrAssignmentHistory)
	}
	keys := slices.SortedFunc(maps.Keys(old.ShardState.States), func(a, b types.PartitionShardID) int { return strings.Compare(a.String(), b.String()) })
	for _, key := range keys {
		parent := first.ShardState.States[key]
		if rctypes.ReservedPartition(key.PartitionID) || parent == nil {
			continue // the control partition holds no requests; a shard the successor removes has none either
		}
		shard := parent.ShardID
		chain, err := src.ProjectedRequestChain(key.PartitionID, shard, tip)
		if err != nil {
			return fmt.Errorf("the request history of shard %s: %w", key, err)
		}
		if chain == nil || chain.network != src.Network() {
			return fmt.Errorf("%w: the request chain of shard %s is not of network %d", quorumweight.ErrRequestContext, key, src.Network())
		}
		if parent.LastCR == nil {
			continue
		}
		snap, err := NewRequestSnapshotOf(chain, hashAlg, parent, parentID, nil)
		if err != nil {
			return fmt.Errorf("the request view of shard %s: %w", key, err)
		}
		q := RequestQuery{Network: src.Network(), Partition: key.PartitionID, Shard: shard, RootEpoch: tip.Epoch(), RootRound: round,
			RootBodyID: bytes.Clone(tip.bodyID[:]), Version: src.Version(), ParentID: parentID, PrevUCDigest: snap.parent.ucDigest, Purpose: PurposeExecute}
		if _, err := ResolveRequestContext(q, snap); err != nil {
			return fmt.Errorf("the request view of shard %s: %w", key, err)
		}
	}
	return nil
}
