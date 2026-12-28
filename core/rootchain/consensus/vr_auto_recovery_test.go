package consensus

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// Automatic exact-K recovery (design exactk-auto-recovery v2.1 section 8): proposer and endorser policy over the #1221 path, judged on each root's
// own committed snapshot. The committed snapshots are the recovery world's (round 7, the primary pending on frozen parent P) with a record state
// whose sole pending primary is `age` progress old.

const testAfter = 4 // T_ack of these tests

// posAged is a record state at round 7 of epoch 2 whose sole pending primary is age progress units old (1 <= age <= 6): H at round 1 of epoch 1
// (p_H = 0), the successor active from round 8-age.
func posAged(t *testing.T, age uint64) []byte {
	t.Helper()
	require.True(t, age >= 1 && age <= 6)
	st := rootrecords.NewState(1, 1)
	st, err := st.Commit(1, 2, 8-age, true, [32]byte{7})
	require.NoError(t, err)
	st, err = st.Block(2, 8-age)
	require.NoError(t, err)
	got, ok := recoveryDueAge(&handoffstate.ControlState{Pos: st.Bytes()}, 7)
	require.True(t, ok)
	require.Equal(t, age, got, "premise: the clock")
	return st.Bytes()
}

// aged is a copy of control with the record state of the given age.
func aged(t *testing.T, control *handoffstate.ControlState, age uint64) *handoffstate.ControlState {
	c := *control
	c.Pos = posAged(t, age)
	return &c
}

// autoWorld is a recovery world with the automation on and the VR proposer stubbed (ordinary VR output is not this test's).
func autoWorld(t *testing.T, same *recoveryWorld, index int) *recoveryWorld {
	t.Helper()
	var w *recoveryWorld
	if same == nil {
		w = newRecoveryWorld(t)
	} else {
		w = newRecoveryWorldAs(t, same.f, index)
	}
	x := w.r.manager
	x.vr = &vrProposalState{LeaderState: &handoffview.LeaderState{}}
	x.vrRecordsForRound = func(uint64, *storage.ExecutedBlock, *rctypes.QuorumCert) ([][]byte, error) { return nil, nil }
	x.autoRecoveryAfter = testAfter
	params := *x.params
	params.BlockRate = 20 * time.Second // the timeout of the shard is no longer than a round, so the wait is the configured one
	x.params = &params
	return w
}

// ownSignature reports whether the root holds its own endorsement of the body.
func ownSignature(x *ConsensusManager, id [32]byte) bool {
	x.handoffMu.Lock()
	defer x.handoffMu.Unlock()
	p := x.handoffPlans[id]
	return p != nil && len(p.signatures[x.id.String()]) != 0
}

func TestRecoveryDueAge(t *testing.T) {
	_, ok := recoveryDueAge(nil, 7)
	require.False(t, ok)
	_, ok = recoveryDueAge(&handoffstate.ControlState{}, 7)
	require.False(t, ok, "no record state: nothing is due")
	_, ok = recoveryDueAge(&handoffstate.ControlState{Pos: rootrecords.NewState(1, 1).Bytes()}, 7)
	require.False(t, ok, "no pending primary")

	// frozen between H and the successor's first block: the progress is the endpoint, age 0
	st, err := rootrecords.NewState(1, 1).Commit(5, 2, 9, true, [32]byte{1})
	require.NoError(t, err)
	age, ok := recoveryDueAge(&handoffstate.ControlState{Pos: st.Bytes()}, 7)
	require.True(t, ok)
	require.Zero(t, age)

	// a primary and its committed recovery: nothing is due any more
	st, err = st.Block(2, 9)
	require.NoError(t, err)
	st, err = st.Commit(20, 3, 30, true, [32]byte{2})
	require.NoError(t, err)
	_, ok = recoveryDueAge(&handoffstate.ControlState{Pos: st.Bytes()}, 25)
	require.False(t, ok)

	// the clock counts round distance, skips included
	for _, a := range []uint64{1, 3, 6} {
		got, ok := recoveryDueAge(&handoffstate.ControlState{Pos: posAged(t, a)}, 7)
		require.True(t, ok)
		require.Equal(t, a, got)
	}

	w := autoWorld(t, nil, 0)
	deadline := w.r.manager.recoveryDue(&handoffstate.ControlState{Pos: posAged(t, testAfter-1)}, 7)
	require.False(t, deadline.due)
	deadline = w.r.manager.recoveryDue(&handoffstate.ControlState{Pos: posAged(t, testAfter)}, 7)
	require.True(t, deadline.due)
	w.r.manager.autoRecoveryAfter = 0
	deadline = w.r.manager.recoveryDue(&handoffstate.ControlState{Pos: posAged(t, 6)}, 7)
	require.False(t, deadline.due, "0 turns the automation off")
}

// The proposer: nothing before the deadline, the exact recovery once due, ordered by the unchanged route; an operator's plan is never replaced.
// The wait has room for two lost EVM turns and a block at the timeout in force. A root with a longer one keeps it, and zero stays off.
func TestAutoRecoveryWaitsForTheTimeoutInForce(t *testing.T) {
	x := autoWorld(t, nil, 0).r.manager
	for _, tc := range []struct {
		name              string
		earlyEnd, t2      uint64 // milliseconds
		configured, after uint64
	}{
		{"the values of today", 500, 18_000, 240, 240},
		{"the longest timeout", 500, 120_000, 240, 720},
		{"with the shortest early end", 100, 120_000, 240, 3600},
		{"rounded up", 700, 120_000, 240, 515},
		{"a longer wait stays", 500, 120_000, 1200, 1200},
		{"off", 500, 120_000, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pace, err := certification.PaceOfMillis(800, tc.earlyEnd, 10_000, tc.t2)
			require.NoError(t, err)
			state := rootregistry.GenesisRootState(1, 4)
			state.Timing, state.PrecedingTiming = &pace, &pace
			raw, err := state.Encode()
			require.NoError(t, err)
			log, err := rootrecords.NewState(1, 1).Commit(1, 2, 8, true, [32]byte{7})
			require.NoError(t, err)
			log, err = log.Block(2, 8)
			require.NoError(t, err)
			control := &handoffstate.ControlState{VR: raw, Pos: log.Bytes()}

			x.autoRecoveryAfter = tc.configured
			after, err := x.recoveryAfter(control)
			require.NoError(t, err)
			require.Equal(t, tc.after, after)
			require.False(t, x.recoveryDue(control, 6+after).due)
			deadline := x.recoveryDue(control, 7+after)
			require.Equal(t, tc.configured != 0, deadline.due)
			require.Equal(t, after, deadline.after)
			require.Equal(t, after, deadline.age)
		})
	}
}

func TestAutoRecoveryPlansOnceDue(t *testing.T) {
	ctx := context.Background()
	w := autoWorld(t, nil, 0)
	x := w.r.manager
	parentHash := bytes.Repeat([]byte{0x31}, 32)
	qc, parent := w.idleVRParent(t, parentHash)
	idle := parent.ShardState.Control

	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, idle, testAfter-1), parentHash), time.Now())
	require.Nil(t, x.pendingIntent(0), "not due: no plan")
	records, err := x.handoffRecordsForRound(8, qc)
	require.NoError(t, err)
	require.Empty(t, records)

	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, idle, testAfter), parentHash), time.Now())
	intent := x.pendingIntent(0)
	require.NotNil(t, intent, "due: the exact recovery is held")
	c, ok := isRecoveryPlan(*intent)
	require.True(t, ok)
	require.Equal(t, w.candidate.Identities, c.Identities, "exactly K")
	require.Empty(t, intent.Receipts)
	require.Empty(t, intent.PrimaryPoPs)

	_, gen := x.pendingIntentGen(0)
	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, idle, testAfter+1), parentHash), time.Now())
	_, again := x.pendingIntentGen(0)
	require.Equal(t, gen, again, "a held plan is not replaced")

	records, err = x.handoffRecordsForRound(8, qc)
	require.NoError(t, err)
	require.Len(t, records, 1, "the route orders the Prepare")
	prepare, err := storage.DecodeOrderedHandoffRecord(records[0])
	require.NoError(t, err)
	require.Equal(t, "prepare", prepare.Kind)

	// a follower (not a member of the installed committee) neither plans nor endorses
	x.handoffMu.Lock()
	x.handoffIntent = nil
	x.handoffMu.Unlock()
	saved := x.trustBase.Load()
	tb := *saved
	tb.RootNodes = nil
	for _, n := range saved.RootNodes {
		if n.NodeID != x.id.String() {
			tb.RootNodes = append(tb.RootNodes, n)
		}
	}
	x.trustBase.Store(&tb)
	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, idle, 6), parentHash), time.Now())
	require.Nil(t, x.pendingIntent(0))
	x.trustBase.Store(saved)
}

// J's acknowledgement first: the primary is acknowledged, so no recovery is planned however old the record state's entry looks.
func TestAutoRecoveryNotAfterTheAcknowledgement(t *testing.T) {
	ctx := context.Background()
	w := autoWorld(t, nil, 0)
	x := w.r.manager
	parentHash := bytes.Repeat([]byte{0x31}, 32)
	_, parent := w.idleVRParent(t, parentHash)
	acked := w.committedAt(t, aged(t, parent.ShardState.Control, 6), parentHash)
	acked.CommittedHead.ShardInfo[0].IRTR.Epoch = acked.CommittedHead.ShardInfo[0].IR.Epoch
	x.autoRecoveryStep(ctx, acked, time.Now())
	require.Nil(t, x.pendingIntent(0))

	// planned while pending, then J acknowledges before the Prepare: the route re-judges on the proposal branch and drops it
	qc, parent := w.idleVRParent(t, parentHash)
	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, parent.ShardState.Control, 6), parentHash), time.Now())
	require.NotNil(t, x.pendingIntent(0))
	si := parent.ShardState.States[w.key]
	si.TR.Epoch = si.IR.Epoch
	records, err := x.handoffRecordsForRound(8, qc)
	require.NoError(t, err)
	require.Empty(t, records, "no recovery Prepare after the acknowledgement")
	require.Nil(t, x.pendingIntent(0))
}

// The poll is off without a T_ack or without VR, and stops when the worker drains for an epoch switch.
func TestAutoRecoveryPollLifecycle(t *testing.T) {
	w := autoWorld(t, nil, 0)
	x := w.r.manager
	done := make(chan struct{})
	drain := make(chan struct{})
	go func() { x.runAutoRecoveryUntil(context.Background(), drain); close(done) }()
	close(drain)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the poll did not stop on drain")
	}
	x.autoRecoveryAfter = 0
	x.runAutoRecoveryUntil(context.Background(), make(chan struct{})) // returns at once: off
	x.autoRecoveryAfter, x.vr = testAfter, nil
	x.runAutoRecoveryUntil(context.Background(), make(chan struct{})) // returns at once: no VR
	// one poll on the replica's own committed head (no pending primary): it reads nothing further and changes nothing
	x.vr = &vrProposalState{LeaderState: &handoffview.LeaderState{}}
	x.autoRecoveryPoll(context.Background(), time.Now())
	require.Nil(t, x.pendingIntent(0))
}

// The whole automatic path on J's roots with independently advancing heads: root A plans and orders the Prepare; every root endorses the
// committed Prepare only once it is due on its own snapshot (B lags and endorses later, never disagreeing about the plan); C never planned and
// takes the plan from a peer's verified endorsement (no companion on this chain); the fourth member stays silent and the quorum still forms;
// the Freeze the existing admission accepts follows. A restart after the endorsement re-endorses from committed state, and a held endorsement
// is re-shared while the Prepare is active.
func TestAutoRecoveryEndorsesTheCommittedPrepare(t *testing.T) {
	ctx := context.Background()
	a := autoWorld(t, nil, 0)
	b := autoWorld(t, a, 1)
	c := autoWorld(t, a, 2)
	worlds := []*recoveryWorld{a, b, c}
	parentHash := bytes.Repeat([]byte{0x31}, 32)
	var qcs []*rctypes.QuorumCert
	var parents []*storage.ExecutedBlock
	for _, w := range worlds {
		qc, parent := w.idleVRParent(t, parentHash)
		qcs, parents = append(qcs, qc), append(parents, parent)
	}
	// J differs from K (the fixture replaced one member); the policy endorses the derived exact K
	ids := func(c assignment.Candidate) []string {
		var out []string
		for _, id := range c.Identities {
			out = append(out, id.RootNodeID)
		}
		return out
	}
	var j []string
	for _, n := range a.r.manager.trustBase.Load().RootNodes {
		j = append(j, n.NodeID)
	}
	require.NotEqual(t, ids(a.candidate), j, "J differs from K: one member was replaced")
	silent := a.f.NewNodes[3].PeerConf.ID.String()
	require.Contains(t, j, silent, "the fourth member of J stays silent throughout")

	// A: due, plans, leads, orders the Prepare
	ax := a.r.manager
	ax.autoRecoveryStep(ctx, a.committedAt(t, aged(t, parents[0].ShardState.Control, testAfter), parentHash), time.Now())
	require.NotNil(t, ax.pendingIntent(0))
	records, err := ax.handoffRecordsForRound(8, qcs[0])
	require.NoError(t, err)
	require.Len(t, records, 1)
	prepare, err := storage.DecodeOrderedHandoffRecord(records[0])
	require.NoError(t, err)
	id := [32]byte(prepare.NextBodyID)
	control := *parents[0].ShardState.Control
	control.Phase, control.OrderedRound, control.RecordBytes, control.FrozenParent = "prepared", prepare.OrderedRound, records[0], bytes.Clone(parentHash)
	control.PreviousDigest = bytes.Repeat([]byte{9}, 32)
	for i := range worlds {
		cp := control
		parents[i].ShardState.Control = &cp
	}
	ax.retireIntent(&control) // the Prepare spent the intent, as on commit
	require.Nil(t, ax.pendingIntent(0))

	// B lags: the same committed Prepare, not yet due on its snapshot. It refuses, though a peer's endorsement would give it the plan.
	bx := b.r.manager
	bx.autoRecoveryStep(ctx, b.committedAt(t, aged(t, &control, testAfter-1), parentHash), time.Now())
	require.False(t, ownSignature(bx, id), "not due: no endorsement")

	// A, due: endorses from the plan it built (the intent is retired; this chain's Prepare has no companion)
	ax.autoRecoveryStep(ctx, a.committedAt(t, aged(t, &control, testAfter), parentHash), time.Now())
	require.True(t, ownSignature(ax, id))
	mineA, ok := ax.ownEndorsement(id, 0)
	require.True(t, ok)

	// C, due, never planned and has no companion: nothing to endorse until a peer's endorsement brings the plan
	cx := c.r.manager
	cx.autoRecoveryStep(ctx, c.committedAt(t, aged(t, &control, 5), parentHash), time.Now())
	require.False(t, ownSignature(cx, id), "no plan held: it waits (else the Prepare lapses)")
	for _, w := range []*recoveryWorld{b, c} {
		msg := mineA
		require.NoError(t, w.r.manager.onHandoffApprovalMsg(ctx, &msg))
	}
	cx.autoRecoveryStep(ctx, c.committedAt(t, aged(t, &control, 5), parentHash), time.Now())
	require.True(t, ownSignature(cx, id), "the plan from A's verified endorsement")

	// B still lags: holding the plan is not authorization
	bx.autoRecoveryStep(ctx, b.committedAt(t, aged(t, &control, testAfter-1), parentHash), time.Now())
	require.False(t, ownSignature(bx, id))
	bx.autoRecoveryStep(ctx, b.committedAt(t, aged(t, &control, 6), parentHash), time.Now())
	require.True(t, ownSignature(bx, id), "B endorses once due on its own snapshot")
	mineB, _ := bx.ownEndorsement(id, 0)
	mineC, _ := cx.ownEndorsement(id, 0)

	// A learns the others' endorsements (the fourth member is silent) and orders the Freeze the admission accepts
	for _, m := range []abdrc.HandoffApprovalMsg{mineB, mineC} {
		msg := m
		require.NoError(t, ax.onHandoffApprovalMsg(ctx, &msg))
	}
	freezeRecords, err := ax.handoffRecordsForRound(control.OrderedRound+2, qcs[0])
	require.NoError(t, err)
	require.Len(t, freezeRecords, 2, "three of four: the quorum without the silent member")
	freeze, err := storage.DecodeOrderedHandoffRecord(freezeRecords[0])
	require.NoError(t, err)
	require.Equal(t, "freeze", freeze.Kind)
	got, err := ax.blockStore().VerifyFreezeCompanion(freeze, freezeRecords[1])
	require.NoError(t, err)
	require.Equal(t, parentHash, got)
	companion, err := storage.ParseFreezeCompanion(freezeRecords[1])
	require.NoError(t, err)
	cand, err := assignment.DecodeCandidate(companion.Preimage)
	require.NoError(t, err)
	require.Equal(t, assignment.KindRecovery, cand.Kind)
	require.Equal(t, a.candidate.Identities, cand.Identities, "exactly K")

	// re-share: within the period nothing is sent again, after it the held endorsement goes to every other member
	net := a.r.net
	net.ResetSentMessages(network.ProtocolRootHandoffApproval)
	t0 := time.Now()
	ax.autoRecoveryStep(ctx, a.committedAt(t, aged(t, &control, 6), parentHash), t0)
	require.Empty(t, net.SentMessages(network.ProtocolRootHandoffApproval), "just endorsed")
	ax.autoRecoveryStep(ctx, a.committedAt(t, aged(t, &control, 6), parentHash), t0.Add(autoRecoveryReshare+time.Second))
	sent := net.SentMessages(network.ProtocolRootHandoffApproval)
	require.Len(t, sent, len(ax.Validators())-1)
	for _, m := range sent {
		msg := m.Message.(*abdrc.HandoffApprovalMsg)
		require.Equal(t, ax.id.String(), msg.Signer)
		require.Equal(t, mineA.Signature, msg.Signature)
	}

	// restart of C after its endorsement: nothing volatile is left; it re-endorses from committed state once a plan source is back
	cx.handoffMu.Lock()
	cx.handoffPlans, cx.handoffIntent = nil, nil
	cx.handoffMu.Unlock()
	cx.autoRecovery = autoRecoveryState{}
	cx.autoRecoveryStep(ctx, c.committedAt(t, aged(t, &control, 6), parentHash), time.Now())
	require.False(t, ownSignature(cx, id), "no companion and no plan after the restart")
	msg := mineB // a re-shared endorsement of a peer
	require.NoError(t, cx.onHandoffApprovalMsg(ctx, &msg))
	cx.autoRecoveryStep(ctx, c.committedAt(t, aged(t, &control, 6), parentHash), time.Now())
	require.True(t, ownSignature(cx, id), "re-endorsed after the restart")
}

// After an Abort of the recovery attempt the allowance is unused (only a committed recovery H spends it): the next attempt is planned again.
func TestAutoRecoveryPlansAgainAfterAnAbort(t *testing.T) {
	ctx := context.Background()
	w := autoWorld(t, nil, 0)
	x := w.r.manager
	parentHash := bytes.Repeat([]byte{0x31}, 32)
	qc, parent := w.idleVRParent(t, parentHash)
	idle := parent.ShardState.Control
	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, idle, testAfter), parentHash), time.Now())
	require.NotNil(t, x.pendingIntent(0), "the previous automatic plan is still held")

	aborted := *idle
	aborted.Phase, aborted.Attempt, aborted.VR = "aborted", 0, vrBytes(t, 2, 1)
	parent.ShardState.Control = &aborted
	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, &aborted, testAfter), parentHash), time.Now())
	intent := x.pendingIntent(1)
	require.NotNil(t, intent, "the next attempt is planned")
	require.Nil(t, x.pendingIntent(0), "the newer automatic plan replaces the previous automatic plan")
	_, ok := isRecoveryPlan(*intent)
	require.True(t, ok)
	records, err := x.handoffRecordsForRound(8, qc)
	require.NoError(t, err)
	require.Len(t, records, 1)
	prepare, err := storage.DecodeOrderedHandoffRecord(records[0])
	require.NoError(t, err)
	require.EqualValues(t, 1, prepare.Attempt)
}

// The operator's explicit request is the early override, unchanged: a root that is not due does not endorse on its own, but its operator can.
func TestAutoRecoveryKeepsTheOperatorOverride(t *testing.T) {
	ctx := context.Background()
	w := autoWorld(t, nil, 0)
	x := w.r.manager
	parentHash := bytes.Repeat([]byte{0x31}, 32)
	qc, parent := w.idleVRParent(t, parentHash)
	plan, err := x.planVRRecoveryAt(w.committedAt(t, parent.ShardState.Control, parentHash)) // the operator's request, before any deadline
	require.NoError(t, err)
	records, err := x.handoffRecordsForRound(8, qc)
	require.NoError(t, err)
	require.Len(t, records, 1)
	prepare, err := storage.DecodeOrderedHandoffRecord(records[0])
	require.NoError(t, err)
	control := *parent.ShardState.Control
	control.Phase, control.OrderedRound, control.RecordBytes, control.FrozenParent = "prepared", prepare.OrderedRound, records[0], bytes.Clone(parentHash)
	control.PreviousDigest = bytes.Repeat([]byte{9}, 32)
	id := [32]byte(prepare.NextBodyID)
	x.autoRecoveryStep(ctx, w.committedAt(t, aged(t, &control, 1), parentHash), time.Now())
	require.False(t, ownSignature(x, id), "not due: the policy does not endorse, a plan in hand is no authorization")
	require.NoError(t, x.endorseHandoffAtState(ctx, plan, w.committedAt(t, aged(t, &control, 1), parentHash)))
	require.True(t, ownSignature(x, id), "the operator's endorsement")
}

// #1576 review P1: an epoch switch holds the barrier's write side while it waits for this worker to drain. The poll must not wait for the read
// side, or it never sees the drain and the root never enters its next epoch. (With a blocking barrier this test times out.)
func TestAutoRecoveryPollDrainsWhileASwitchHoldsTheBarrier(t *testing.T) {
	w := autoWorld(t, nil, 0)
	x := w.r.manager
	x.ctxMu.Lock() // the outgoing loop's switch owns the barrier
	drain, done := make(chan struct{}), make(chan struct{})
	go func() { x.runAutoRecoveryUntil(context.Background(), drain); close(done) }()
	time.Sleep(autoRecoveryPoll + 300*time.Millisecond) // at least one tick under the held barrier
	close(drain)
	select {
	case <-done:
		x.ctxMu.Unlock()
	case <-time.After(3 * time.Second):
		x.ctxMu.Unlock()
		<-done
		t.Fatal("the poll waited for the barrier and missed the drain: the switch would never complete")
	}

	// a switch waiting for the write side (an operator call holds the read side): the poll skips its turn instead of queueing behind it
	x.autoRecoveryEvery = 10 * time.Millisecond
	x.ctxMu.RLock()
	locked := make(chan struct{})
	go func() { x.ctxMu.Lock(); close(locked) }()
	time.Sleep(50 * time.Millisecond) // the writer is waiting now
	drain, done = make(chan struct{}), make(chan struct{})
	go func() { x.runAutoRecoveryUntil(context.Background(), drain); close(done) }()
	time.Sleep(100 * time.Millisecond)
	close(drain)
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the poll queued behind a waiting switch")
	}
	x.ctxMu.RUnlock()
	<-locked
	x.ctxMu.Unlock()
}

// #1576 review P2: an operator's intent registered while the automatic policy derives its own plan is kept; the automatic plan is not installed.
func TestAutoRecoveryNeverReplacesAnOperatorIntentRegisteredMeanwhile(t *testing.T) {
	for _, tc := range []struct {
		name                string
		automatic, operator uint64
	}{
		{"same attempt", 0, 0},
		{"newer operator attempt", 0, 1},
		{"older operator attempt", 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			w := autoWorld(t, nil, 0)
			x := w.r.manager
			parentHash := bytes.Repeat([]byte{0x31}, 32)
			_, parent := w.idleVRParent(t, parentHash)
			idle := parent.ShardState.Control
			aborted := *idle
			aborted.Phase, aborted.Attempt, aborted.VR = "aborted", 0, vrBytes(t, 2, 1)
			controls := [2]*handoffstate.ControlState{idle, &aborted}
			automatic := w.committedAt(t, aged(t, controls[tc.automatic], 6), parentHash)
			autoPlan, err := x.deriveVRRecoveryAt(automatic)
			require.NoError(t, err)
			require.Equal(t, tc.automatic, autoPlan.Attempt)

			var operatorPlan abdrc.HandoffApprovalMsg
			x.autoRecoveryBeforeInstall = func() {
				operator := w.committedAt(t, controls[tc.operator], parentHash)
				operator.CommittedHead.Block.Round = 9 // the same attempt can have a different body at a later round
				var err error
				operatorPlan, err = x.planVRRecoveryAt(operator)
				require.NoError(t, err)
				require.Equal(t, tc.operator, operatorPlan.Attempt)
			}
			x.autoRecoveryStep(ctx, automatic, time.Now())
			intent := x.pendingIntent(tc.operator)
			require.NotNil(t, intent, "the operator's intent stands")
			require.Equal(t, operatorPlan.Body, intent.Body)
			require.NotEqual(t, autoPlan.Body, operatorPlan.Body, "premise: the two plans differ")
			x.autoRecovery.mu.Lock()
			defer x.autoRecovery.mu.Unlock()
			require.Empty(t, x.autoRecovery.planned, "the automatic plan was not installed")
		})
	}
}
