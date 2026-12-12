package consensus

import (
	"context"
	"errors"
	"log/slog"
	"sync"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The stall phases of an opted-in endorsed handoff (the phase label of unicity_root_handoff_stall_total and the phase field of the logs).
// commit_build: the leader could not construct H from the authenticated Freeze and its verified retained evidence (before any trial).
// expiry_abort: the mandatory expiry Abort was not proposed (construction or local trial failed); no ordinary block is signed instead.
// utb_apply: a QC could not be applied because its UTB binding or retention failed.
const (
	handoffStallCommitBuild = "commit_build"
	handoffStallExpiryAbort = "expiry_abort"
	handoffStallUTBApply    = "utb_apply"
)

func (x *ConsensusManager) noteHandoffStall(phase string) {
	if x.handoffStallCnt != nil {
		x.handoffStallCnt.WithLabelValues(phase).Inc()
	}
}

// handoffStallNotes remembers the attempts whose stall was already logged at warning level: a leader retries H every round it leads, and
// every repetition after the first is logged at debug level only. Bounded: it holds the latest attempt per phase.
type handoffStallNotes struct {
	mu   sync.Mutex
	seen map[string]handoffStallKey
}

type handoffStallKey struct {
	epoch, attempt uint64
	reason         string
}

func (n *handoffStallNotes) first(phase string, key handoffStallKey) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.seen == nil {
		n.seen = map[string]handoffStallKey{}
	}
	if n.seen[phase] == key {
		return false
	}
	n.seen[phase] = key
	return true
}

// logCommitBuild reports a Commit that could not be constructed for an opted-in endorsed attempt: once per attempt and reason at warning
// level, then at debug level. The ordinary block stays valid until the expiry round, when the Abort is mandatory.
func (x *ConsensusManager) logCommitBuild(ctx context.Context, round uint64, control *handoffstate.ControlState, err error) {
	x.noteHandoffStall(handoffStallCommitBuild)
	err = errors.Join(ErrCommitBuild, err)
	level := slog.LevelDebug
	if x.stallNotes.first(handoffStallCommitBuild, handoffStallKey{control.Epoch, control.Attempt, err.Error()}) {
		level = slog.LevelWarn
	}
	var left uint64
	if control.CommitExpiryRound > round {
		left = control.CommitExpiryRound - round
	}
	x.log.Log(ctx, level, "handoff: Commit construction deferred", "phase", "commit-build", "round", round, "epoch", control.Epoch,
		"attempt", control.Attempt, "freezeRound", control.OrderedRound, "expiryRound", control.CommitExpiryRound, "roundsLeft", left,
		"error", err)
}

// logExpiryAbortFault reports a leader round that could not propose the mandatory expiry Abort. It is always an error: the ordinary fallback
// is invalid past the cutoff, so the round ends without a proposal and the next leader must order the same Freeze-bound Abort.
func (x *ConsensusManager) logExpiryAbortFault(ctx context.Context, msg string, round uint64, control *handoffstate.ControlState, err error) {
	x.noteHandoffStall(handoffStallExpiryAbort)
	var epoch, attempt, expiry uint64
	if control != nil {
		epoch, attempt, expiry = control.Epoch, control.Attempt, control.CommitExpiryRound
	}
	x.log.ErrorContext(ctx, msg, "phase", "expiry-abort", "round", round, "epoch", epoch, "attempt", attempt, "expiryRound", expiry,
		"error", errors.Join(storage.ErrHandoffExpiryTrial, err))
}

// HandoffDeadline is the deadline state of the committed head's handoff control, as the q3 status reports it. Rule is empty for a legacy
// attempt (no deadline: the Prepare was ordered before the rule was active, or the chain schedules no rule).
type HandoffDeadline struct {
	Epoch   uint64 `json:"epoch"`
	Attempt uint64 `json:"attempt"`
	Phase   string `json:"phase"`
	// OrderedRound is the round of the control's last ordered record (the Freeze while endorsed).
	OrderedRound uint64 `json:"orderedRound"`
	// CommitDeadlineRounds is N, fixed at Prepare; CommitExpiryRound is the first round at which an extension of the endorsed parent
	// must carry the expiry Abort, fixed at Freeze (zero before it).
	CommitDeadlineRounds uint64 `json:"commitDeadlineRounds,omitempty"`
	CommitExpiryRound    uint64 `json:"commitExpiryRound,omitempty"`
	// ProtectedBlocks counts the ordinary blocks still owed after an opted-in endorsed Abort; no Prepare is valid while it is positive.
	ProtectedBlocks uint64 `json:"protectedBlocks,omitempty"`
	// Outcome is the terminal decision: commit, signed_abort, expiry_abort or reject_result; empty while the attempt is open.
	Outcome string `json:"outcome,omitempty"`
	// CommittedRound is the round of the committed root block the fields are read from.
	CommittedRound uint64 `json:"committedRound"`
}

// HandoffDeadline reads the deadline state from the committed head; nil when the chain has no handoff control.
func (x *ConsensusManager) HandoffDeadline() *HandoffDeadline {
	store := x.blockStore()
	if store == nil {
		return nil
	}
	state, err := store.GetStatusState()
	if err != nil || state == nil || state.CommittedHead == nil || state.CommittedHead.Block == nil || state.CommittedHead.Control == nil {
		return nil
	}
	c := state.CommittedHead.Control
	return &HandoffDeadline{Epoch: c.Epoch, Attempt: c.Attempt, Phase: c.Phase, OrderedRound: c.OrderedRound,
		CommitDeadlineRounds: c.CommitDeadlineRounds, CommitExpiryRound: c.CommitExpiryRound, ProtectedBlocks: c.ProtectedBlocks,
		Outcome: storage.HandoffTerminalOutcome(c), CommittedRound: state.CommittedHead.Block.Round}
}
