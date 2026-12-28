package consensus

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"time"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/monitoring"
)

// Automatic exact-K recovery (design exactk-auto-recovery v2.1, owner-approved 2026-12-09).
//
// The exact recovery to K of a committed, unacknowledged VR primary (vr_recovery.go, #1221) needed an operator twice on every root: the plan,
// then the endorsement of the committed Prepare. This file does both as proposer and endorser POLICY once the recovery is due, i.e. once the
// canonical root progress has advanced T_ack (recoveryAfter) past the pending primary's H on this root's committed snapshot:
//
//   - proposer: a root whose committed snapshot shows the recovery due, with an attempt to plan and no plan held for it, derives the exact
//     recovery (planVRRecoveryAt, unchanged) and holds it as its intent; whichever root leads next orders its Prepare through the unchanged
//     route, which re-judges eligibility on the proposal branch (vrRecoveryRoute);
//   - endorser: every incumbent, leader or not, that sees a committed recovery Prepare takes the plan that Prepare was ordered for (its
//     companion, else a plan authenticated by the committed body id: one this root built, or one carried by a peer's valid endorsement),
//     checks the deadline on ITS OWN committed snapshot, and endorses through the unchanged endorseHandoffAtState, which verifies the plan
//     against this root's committed state (P, the pending primary, K, the attempt, the prepared record) before it signs;
//   - while the Prepare is active a root re-shares the endorsement it holds, so a lost send or a leader that restarted with an empty tally
//     still assembles the quorum (a duplicate signer counts once).
//
// Nothing here is validity: block admission, eligibility, the endorsement precondition, the one-recovery allowance, Freeze v3 and H are the
// existing rules, and the operator's request still works before the deadline (the early override). Seeing a plan or another root's Prepare is
// not that override: the automatic endorsement checks the deadline itself. The poll runs in its own goroutine under the operator barrier and
// never takes a lock the voting path waits on for longer than a map read; every error is logged once and dropped.

const (
	autoRecoveryPoll    = time.Second      // how often the committed head is looked at
	autoRecoveryReshare = 10 * time.Second // how often a held endorsement is sent again while its Prepare is active
	autoRecoveryBudget  = 5 * time.Second  // the bound of one endorsement
	autoRecoveryPlans   = 2                // plans this root built, kept past their intent's retirement (a primary has one recovery)
)

// autoRecoveryState is the policy's own volatile state; a restart loses it and the next poll rebuilds what is needed from committed state.
type autoRecoveryState struct {
	mu      sync.Mutex
	planned map[[32]byte]abdrc.HandoffApprovalMsg // plans this root derived, by successor body id
	shared  map[[32]byte]time.Time                // when this root last sent its endorsement of a body
	noted   string                                // the last situation logged, so a waiting root logs one line per change
}

func (s *autoRecoveryState) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.planned, s.shared, s.noted = nil, nil, ""
}

// recoveryDueAge is the age of the sole pending primary on a committed control state at the given round: the canonical progress since its H
// (State.Progress - p_H, with p_H = the pending entry's Offset - 1, both read from the same snapshot). ok is false without exactly one pending
// primary, on a chain without a record state, and if the progress is below p_H (checked subtraction): nothing is due then.
func recoveryDueAge(control *handoffstate.ControlState, round uint64) (age uint64, ok bool) {
	if control == nil || len(control.Pos) == 0 {
		return 0, false
	}
	st, err := rootrecords.DecodeState(control.Pos)
	if err != nil || len(st.Pending) != 1 || st.Pending[0].Offset == 0 {
		return 0, false
	}
	pH := st.Pending[0].Offset - 1
	now, err := st.Progress(round)
	if err != nil || now < pH {
		return 0, false
	}
	return now - pH, true
}

// recoveryTurns are the turns of EVM leaders that must fit before the recovery is due: two that are lost, and an ordinary block.
const recoveryTurns = 3

// recoveryAfter is the progress after which the recovery is due here: the value of --vr-recovery-after, or more if recoveryTurns timeouts of the
// EVM shard take longer. A lost turn costs T2 in certified time, and the progress can go on at the early end all that time. The values are those
// in force at the given committed state. They stay until the acknowledgement, which ends the wait. Zero is off.
func (x *ConsensusManager) recoveryAfter(control *handoffstate.ControlState) (uint64, error) {
	if x.autoRecoveryAfter == 0 {
		return 0, nil
	}
	pace, err := storage.PaceAt(x.orchestration, control)
	if err != nil {
		return 0, fmt.Errorf("the timing values in force: %w", err)
	}
	round := pace.EarlyEnd
	if round <= 0 { // the network sets no round length
		round = x.params.BlockRate / 2
	}
	return max(x.autoRecoveryAfter, uint64((recoveryTurns*pace.T2+round-1)/round)), nil // #nosec G115 -- never negative
}

// recoveryDeadline is the deadline of this root's policy on a committed snapshot.
type recoveryDeadline struct {
	due        bool
	age, after uint64 // in canonical root progress
}

func (x *ConsensusManager) recoveryDue(control *handoffstate.ControlState, round uint64) recoveryDeadline {
	age, ok := recoveryDueAge(control, round)
	if !ok || x.autoRecoveryAfter == 0 {
		return recoveryDeadline{age: age}
	}
	after, err := x.recoveryAfter(control)
	if err != nil {
		x.noteAutoRecovery("after", "VR recovery: the wait can't be determined, so nothing is due here", "error", err)
		return recoveryDeadline{age: age}
	}
	return recoveryDeadline{due: age >= after, age: age, after: after}
}

// runAutoRecoveryUntil polls the committed head until the context ends or the worker drains (an epoch switch: the next context starts a new
// poll, which is also the re-scan after a restart or a catch-up).
func (x *ConsensusManager) runAutoRecoveryUntil(ctx context.Context, drain <-chan struct{}) {
	if x.autoRecoveryAfter == 0 || x.vr == nil {
		return
	}
	control, _ := x.blockStore().CommittedControl()
	after, err := x.recoveryAfter(control)
	if err != nil {
		x.log.Warn("VR recovery: automatic exact recovery is on, but the wait can't be determined yet", "configured", x.autoRecoveryAfter, "error", err)
	} else {
		x.log.Info("VR recovery: automatic exact recovery is on", "afterProgress", after, "configured", x.autoRecoveryAfter)
	}
	every := autoRecoveryPoll
	if x.autoRecoveryEvery > 0 {
		every = x.autoRecoveryEvery
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-drain:
			return
		case now := <-tick.C:
			x.autoRecoveryPoll(ctx, now)
		}
	}
}

// autoRecoveryPoll is one look: a cheap read of the committed control decides whether the full committed state is needed at all. It never
// waits for the operator barrier: an epoch switch holds (or waits for) the write side while it waits for this worker to drain, so a poll
// blocked on the read side would never see the drain (#1576 review P1). The tick is skipped instead.
func (x *ConsensusManager) autoRecoveryPoll(ctx context.Context, now time.Time) {
	_ = x.tryOperator(func() error {
		control, round := x.blockStore().CommittedControl()
		if control == nil {
			return nil
		}
		if !x.recoveryDue(control, round).due && control.Phase != "prepared" {
			return nil
		}
		state, err := x.blockStore().GetState()
		if err != nil {
			x.noteAutoRecovery("state", "VR recovery: the committed state can't be read", "error", err)
			return nil
		}
		x.autoRecoveryStep(ctx, state, now)
		return nil
	})
}

// autoRecoveryStep applies the policy to one committed state.
func (x *ConsensusManager) autoRecoveryStep(ctx context.Context, state *abdrc.StateMsg, now time.Time) {
	if x.vr == nil || x.autoRecoveryAfter == 0 || state == nil || state.CommittedHead == nil || state.CommittedHead.Block == nil ||
		state.CommittedHead.Control == nil || !x.isIncumbent() {
		return
	}
	control, round := state.CommittedHead.Control, state.CommittedHead.Block.Round
	deadline := x.recoveryDue(control, round)
	if control.Phase == "prepared" && !storage.PrepareLapsed(control, x.momentAtHead(state)) {
		x.autoEndorse(ctx, state, deadline, now)
		return
	}
	if deadline.due {
		x.autoPlan(state, deadline)
	}
}

// isIncumbent reports whether this root is a member of its installed committee: only a member's endorsement counts.
func (x *ConsensusManager) isIncumbent() bool {
	tb := x.trustBase.Load()
	if tb == nil {
		return false
	}
	self := x.id.String()
	for _, n := range tb.RootNodes {
		if n != nil && n.NodeID == self {
			return true
		}
	}
	return false
}

// autoPlan holds the exact recovery as this root's intent when an attempt is plannable and nothing is held for it (an operator's plan is
// never replaced). The intent is spent by the Prepare whichever root orders it; a lapse, an Abort or a restart leaves nothing behind, and the
// next poll plans the next attempt once one opens.
func (x *ConsensusManager) autoPlan(state *abdrc.StateMsg, deadline recoveryDeadline) {
	control := state.CommittedHead.Control
	attempt, err := plannedAttempt(control, x.momentAtHead(state))
	if err != nil {
		return // a handoff in progress, or the cooldown after a lapse
	}
	if x.pendingIntent(attempt) != nil {
		return
	}
	plan, err := x.deriveVRRecoveryAt(state)
	if err != nil {
		x.noteAutoRecovery(fmt.Sprintf("plan/%d/%d", control.Epoch, attempt), "VR recovery: due, but no exact recovery can be planned",
			"attempt", attempt, "age", deadline.age, "error", err)
		return
	}
	if x.autoRecoveryBeforeInstall != nil {
		x.autoRecoveryBeforeInstall()
	}
	// Refuse any operator intent or equal or newer automatic intent registered during derivation.
	if installed, err := x.installHandoffIntent(plan, true); err != nil || !installed {
		return
	}
	x.rememberAutoPlan(plan)
	x.log.Info("VR recovery: due; this root holds the exact recovery for its next turn as leader", "attempt", attempt, "age", deadline.age,
		"afterProgress", deadline.after, monitoring.Event(monitoring.EvVRRecoveryDue))
}

// autoEndorse endorses the committed recovery Prepare once it is due here, or re-shares the endorsement this root already holds.
func (x *ConsensusManager) autoEndorse(ctx context.Context, state *abdrc.StateMsg, deadline recoveryDeadline, now time.Time) {
	control := state.CommittedHead.Control
	prepared, err := storage.DecodeOrderedHandoffRecord(control.RecordBytes)
	if err != nil || len(prepared.NextBodyID) != 32 {
		return
	}
	id := [32]byte(prepared.NextBodyID)
	if mine, ok := x.ownEndorsement(id, control.Attempt); ok {
		if _, recovery := isRecoveryPlan(mine); recovery {
			x.reshareEndorsement(ctx, id, mine, now)
		}
		return
	}
	plan, source, ok := x.committedRecoveryPlan(control, prepared)
	if !ok {
		x.noteAutoRecovery(fmt.Sprintf("evidence/%x", id[:4]), "VR recovery: the committed Prepare's plan is not held here; a peer's endorsement brings it, else the Prepare lapses",
			"attempt", control.Attempt, "body", fmt.Sprintf("%x", id))
		return
	}
	if _, recovery := isRecoveryPlan(plan); !recovery {
		return // an ordinary Prepare: not this policy's
	}
	if !deadline.due {
		x.noteAutoRecovery(fmt.Sprintf("notdue/%x", id[:4]), "VR recovery: a recovery Prepare is committed, not yet due here; this root does not endorse it before the deadline",
			"attempt", control.Attempt, "age", deadline.age, "afterProgress", deadline.after)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, autoRecoveryBudget)
	defer cancel()
	if err := x.endorseHandoffAtState(sctx, plan, state); err != nil {
		x.noteAutoRecovery(fmt.Sprintf("endorse/%x", id[:4]), "VR recovery: the committed recovery Prepare is not endorsed",
			"attempt", control.Attempt, "source", source, "error", err)
		return
	}
	x.autoRecovery.mu.Lock()
	if x.autoRecovery.shared == nil {
		x.autoRecovery.shared = map[[32]byte]time.Time{}
	}
	x.autoRecovery.shared[id] = now
	x.autoRecovery.mu.Unlock()
	x.log.Info("VR recovery: due; this root endorses the committed exact recovery", "attempt", control.Attempt, "age", deadline.age, "source", source,
		monitoring.Event(monitoring.EvVRRecoveryEndorsed))
}

// committedRecoveryPlan is the plan the committed Prepare was ordered for, unsigned, from the first source that holds it: the Prepare's companion,
// an intent this root holds, a plan it derived, or the plan a peer's verified endorsement carried. Each is accepted only for the committed body id and attempt; the
// endorsement then verifies the rest against this root's own committed state.
func (x *ConsensusManager) committedRecoveryPlan(control *handoffstate.ControlState, prepared handoffstate.OrderedHandoffRecord) (abdrc.HandoffApprovalMsg, string, bool) {
	matches := func(plan abdrc.HandoffApprovalMsg) bool {
		body, err := x.decodePlanBody(plan.Body)
		return err == nil && bytes.Equal(body.id[:], prepared.NextBodyID) && plan.Attempt == control.Attempt
	}
	unsigned := func(plan abdrc.HandoffApprovalMsg) abdrc.HandoffApprovalMsg {
		plan.Signer, plan.Signature, plan.AbortSignature, plan.FrozenParent = "", nil, nil, nil
		plan.ActivationRound = prepared.ActivationRound
		return plan
	}
	if raw, err := x.blockStore().CommittedPrepareCompanion(control.RecordBytes); err == nil && len(raw) != 0 {
		if auth, err := storage.DecodePrepareCompanion(raw); err == nil {
			plan := abdrc.HandoffApprovalMsg{Body: auth.Body, Candidate: auth.Candidate, CandidatePreimage: auth.Preimage, Receipts: auth.Receipts,
				Attempt: control.Attempt, ActivationRound: prepared.ActivationRound}
			if matches(plan) {
				return plan, "companion", true
			}
		}
	}
	if intent := x.pendingIntent(control.Attempt); intent != nil && matches(*intent) {
		return unsigned(*intent), "held intent", true
	}
	id := [32]byte(prepared.NextBodyID)
	x.autoRecovery.mu.Lock()
	own, ok := x.autoRecovery.planned[id]
	x.autoRecovery.mu.Unlock()
	if ok && matches(own) {
		return unsigned(own), "own plan", true
	}
	x.handoffMu.Lock()
	stored := x.handoffPlans[id]
	var peer abdrc.HandoffApprovalMsg
	if stored != nil {
		peer = stored.plan
	}
	x.handoffMu.Unlock()
	if stored != nil && matches(peer) {
		return unsigned(peer), "endorsement", true
	}
	return abdrc.HandoffApprovalMsg{}, "", false
}

// ownEndorsement is this root's signed approval of the body for the attempt, when it holds one.
func (x *ConsensusManager) ownEndorsement(id [32]byte, attempt uint64) (abdrc.HandoffApprovalMsg, bool) {
	self := x.id.String()
	x.handoffMu.Lock()
	defer x.handoffMu.Unlock()
	p := x.handoffPlans[id]
	if p == nil || p.plan.Attempt != attempt {
		return abdrc.HandoffApprovalMsg{}, false
	}
	sig, abortSig := p.signatures[self], p.abortSignatures[self]
	if len(sig) == 0 || len(abortSig) == 0 {
		return abdrc.HandoffApprovalMsg{}, false
	}
	msg := p.plan
	msg.Body, msg.Candidate, msg.CandidatePreimage = bytes.Clone(p.plan.Body), bytes.Clone(p.plan.Candidate), bytes.Clone(p.plan.CandidatePreimage)
	msg.Receipts, msg.PrimaryPoPs, msg.FrozenParent = bytes.Clone(p.plan.Receipts), bytes.Clone(p.plan.PrimaryPoPs), bytes.Clone(p.plan.FrozenParent)
	msg.Signer, msg.Signature, msg.AbortSignature = self, bytes.Clone(sig), bytes.Clone(abortSig)
	return msg, true
}

// reshareEndorsement sends this root's endorsement to the committee again, at most once per autoRecoveryReshare.
func (x *ConsensusManager) reshareEndorsement(ctx context.Context, id [32]byte, msg abdrc.HandoffApprovalMsg, now time.Time) {
	x.autoRecovery.mu.Lock()
	if x.autoRecovery.shared == nil {
		x.autoRecovery.shared = map[[32]byte]time.Time{}
	}
	last, ok := x.autoRecovery.shared[id]
	if ok && now.Sub(last) < autoRecoveryReshare {
		x.autoRecovery.mu.Unlock()
		return
	}
	for k := range x.autoRecovery.shared {
		if k != id {
			delete(x.autoRecovery.shared, k) // only the active Prepare's body is worth remembering
		}
	}
	x.autoRecovery.shared[id] = now
	x.autoRecovery.mu.Unlock()
	if !ok {
		return // the first look after the endorsement (or after a restart that kept it): it was just sent
	}
	for _, validator := range x.Validators() {
		if validator.String() == msg.Signer {
			continue
		}
		if err := x.net.Send(ctx, &msg, validator); err != nil {
			x.log.Debug("VR recovery: re-sharing the endorsement failed", "validator", validator.String(), "error", err)
		}
	}
}

// rememberAutoPlan keeps a plan this root derived by its body id, so that this root can still endorse the Prepare ordered for it after its
// intent is retired, on a chain whose Prepare carries no companion.
func (x *ConsensusManager) rememberAutoPlan(plan abdrc.HandoffApprovalMsg) {
	body, err := x.decodePlanBody(plan.Body)
	if err != nil {
		return
	}
	x.autoRecovery.mu.Lock()
	defer x.autoRecovery.mu.Unlock()
	if x.autoRecovery.planned == nil {
		x.autoRecovery.planned = map[[32]byte]abdrc.HandoffApprovalMsg{}
	}
	if _, ok := x.autoRecovery.planned[body.id]; !ok && len(x.autoRecovery.planned) >= autoRecoveryPlans {
		for k := range x.autoRecovery.planned {
			delete(x.autoRecovery.planned, k)
			break
		}
	}
	x.autoRecovery.planned[body.id] = plan
}

// noteAutoRecovery logs a waiting or failing situation once per change of key.
func (x *ConsensusManager) noteAutoRecovery(key, msg string, args ...any) {
	x.autoRecovery.mu.Lock()
	same := x.autoRecovery.noted == key
	x.autoRecovery.noted = key
	x.autoRecovery.mu.Unlock()
	if !same {
		x.log.Info(msg, args...)
	}
}
