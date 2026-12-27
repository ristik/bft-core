package storage_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

// The handoff of a registry result through the real block executor: one block takes the Prepare and the Freeze of the backoff, admits the result at
// the certified EVM block, stages its Boundary, commits the successor, and retains the derived body, the merged receipts and both candidate
// encodings.
func TestVRHandoffInOneBlock(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	require.Equal(t, uint8(0), rootState(t, g).Backoff.Level)

	r := f.final(g, 11)
	h := f.must(g, f.handoff(g, 11, 1_010, f.freezeV5(0)))
	control := h.ShardState.Control
	require.Equal(t, "committed", control.Phase)
	require.Equal(t, f.parentEV, control.FrozenParent, "the last certified EVM block")
	require.Equal(t, r.Bytes(), []byte(control.RecordBytes))
	require.EqualValues(t, 11+storage.HandoffActivationMarginRounds, r.ActivationRound)
	require.Empty(t, control.CandidateDigest, "the commit needs no candidate lookup")
	require.Zero(t, control.CommitExpiryRound)
	s := rootState(t, h)
	require.True(t, s.Backoff.Prepared, "PR")
	require.True(t, s.Backoff.Settled, "FZ settles the attempt")
	require.EqualValues(t, 1_010, s.PrepareUCTime, "the activation time gate reads the block's UC time")
	require.Equal(t, uint8(0), s.Backoff.Level, "decLevel(0, 0, 4) = 0")
	require.Equal(t, f.r, s.StagedResult)
	require.Equal(t, f.q3.Identity(), s.StagedBody)
	require.Zero(t, s.StagedBitmap, "the one change is Accepted")
	pending := posState(t, h).Pending
	require.Len(t, pending, 1)
	require.Equal(t, f.q3.Identity(), pending[0].BodyID)
	require.Zero(t, f.auth.FreezeCalls, "a registry result is not judged by the old-set endorsement")
	body, receipts, v5, v6, ok := storage.VRRetainedForTest(h)
	require.True(t, ok)
	require.Equal(t, f.q3.Encode(), body, "the body is derived, never carried")
	require.Equal(t, f.candRaw, v6)
	c5, err := assignment.DecodeCandidate(v5)
	require.NoError(t, err, "the v5 view is what the install, lifecycle and acknowledgement paths decode")
	require.Equal(t, f.r, vrword.Word(c5.ResultID()))
	require.NotEmpty(t, receipts)
	require.Len(t, f.intents.queries, 1)
	require.Equal(t, f.candRaw, f.intents.queries[0].Candidate, "the intent is derived over the certified candidate")

	// A root that missed the Commit can recover the exact receipts from
	// the companion named by the committed suffix, without a local index.
	suffix := f.must(h, f.block(h, 12, 1_010, nil))
	head := expiryCheckpoint(t, suffix)
	_, recovered := boltStore(t)
	companion := h.BlockData.Payload.HandoffRecords[1]
	hash := sha256.Sum256(companion)
	require.Equal(t, hash[:], head.Control.FreezeCompanionHash)
	require.NoError(t, recovered.StoreWitness(companion))
	got, err := recovered.CommittedFreezeReceipts(head.Control, r)
	require.NoError(t, err)
	require.Equal(t, receipts, got)

	// after it: empty blocks only
	_, err = storage.ExtendVerifiedForTest(h, evmBlock(f, h, 12), f.orch, f.auth, f.candidates, f.svc, &evmVerifier{})
	require.Error(t, err, "no request of the EVM shard")
	_, err = f.exec(h, f.block(h, 12, 1_010, nil, f.intentView(12, 1)))
	require.ErrorIs(t, err, storage.ErrHandoffSuffix, "no control")
	_, err = f.exec(h, f.handoff(h, 12, 1_010, f.freezeV5(0)))
	require.ErrorIs(t, err, storage.ErrHandoffSuffix, "no second handoff")
	for _, kind := range []string{"prepare", "freeze", "abort"} {
		_, err = f.exec(h, f.block(h, 12, 1_010, [][]byte{f.record(kind, 0, 12).Bytes()}))
		require.ErrorIs(t, err, storage.ErrHandoffSuffix, kind)
	}
}

// The handoff can take the turn of any request of the EVM shard: with the shard certified in every round it can be, and after a round without a
// block. It binds the newest certified EVM block. While that certification is not committed yet, handoff and request are refused alike.
func TestVRHandoffCanTakeTheTurnOfEveryEVMRequest(t *testing.T) {
	f := newVXFixture(t)
	handoff := func(parent *storage.ExecutedBlock, round uint64) (*storage.ExecutedBlock, error) {
		return f.exec(parent, f.handoff(parent, round, 960+round-11, f.freezeV5(0)))
	}
	request := func(parent *storage.ExecutedBlock, round uint64) (*storage.ExecutedBlock, error) {
		return storage.ExtendVerifiedForTest(parent, evmBlock(f, parent, round), f.orch, f.auth, f.candidates, f.svc, &evmVerifier{epoch: parent.ShardState.States[vxShard].TR.Epoch})
	}
	head := f.genesis()
	for _, c := range []struct {
		round uint64
		free  bool
	}{{11, true}, {12, false}, {13, true}, {14, false}, {15, true}, {17, false}, {18, false}, {19, true}, {20, false}, {21, true}} {
		h, herr := handoff(head, c.round)
		next, rerr := request(head, c.round)
		if !c.free {
			require.ErrorIs(t, herr, storage.ErrEVMNotCommitted, "round %d", c.round)
			require.ErrorIs(t, rerr, storage.ErrPendingChange, "round %d", c.round)
			head = f.must(head, f.block(head, c.round, 960+c.round-11, nil))
			continue
		}
		require.NoError(t, herr, "round %d", c.round)
		require.Equal(t, f.parentEV, h.ShardState.Control.FrozenParent, "round %d", c.round)
		require.NoError(t, rerr, "round %d", c.round)
		head = next
		ir := head.ShardState.States[vxShard].IR
		f.parentEV, f.stateRoot = ir.BlockHash, [32]byte(ir.Hash)
	}
}

// The activation round is the block's round and a margin, or the body's earliest one when that is later. Nothing else is admitted.
func TestVRHandoffActivationFollowsTheBody(t *testing.T) {
	for _, earliest := range []uint64{18, 19, 20, 27} {
		f := newVXFixture(t)
		digest := sha256.Sum256(f.candRaw)
		f.q3.EarliestActivation = earliest
		f.q3.ChangeRecordHash = handoffstate.D4CandidateContextHash(vxNetwork, f.body[:], f.attempt, digest[:], earliest)
		f.intents.in.Body = f.q3
		g, companion := f.genesis(), f.freezeV5(0)
		r := f.final(g, 11)
		require.Equal(t, max(19, earliest), r.ActivationRound)
		f.must(g, f.block(g, 11, 1_010, [][]byte{r.Bytes(), companion}))
		for _, other := range []uint64{r.ActivationRound - 1, r.ActivationRound + 1} {
			r.ActivationRound = other
			var err error
			r.SuccessorTRHash, err = storage.AssignmentSuccessorTRHash(g.ShardState.States[vxShard], f.candRaw, other, crypto.SHA256)
			require.NoError(t, err)
			_, err = f.exec(g, f.block(g, 11, 1_010, [][]byte{r.Bytes(), companion}))
			require.ErrorIs(t, err, storage.ErrActivationRound)
			r.ActivationRound = max(19, earliest)
		}
	}
}

// The three records of an operator's handoff carry no registry result: a Prepare or a Freeze with the companion of one is refused, and so is a
// Commit without its companion.
func TestVRResultInSeparateRecordsIsRefused(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	c := f.freezeV5(0)
	_, err := f.exec(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes(), c}))
	require.ErrorIs(t, err, storage.ErrHandoffRecord)
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	_, err = f.exec(prep, f.block(prep, 12, 1_020, [][]byte{f.record("freeze", 0, 12).Bytes(), c}))
	require.ErrorIs(t, err, storage.ErrVRFreeze)
	_, err = f.exec(prep, f.handoff(prep, 12, 1_020, c))
	require.ErrorIs(t, err, storage.ErrHandoffRecord, "a Commit of an attempt that another Prepare opened")
	_, err = f.exec(g, f.block(g, 11, 1_010, [][]byte{f.final(g, 11).Bytes()}))
	require.ErrorIs(t, err, storage.ErrHandoffRecord)

	// a Commit that ends an exact recovery's Freeze has no companion, not even that of a result
	control := prep.ShardState.Control
	control.Phase, control.FrozenParent, control.RecordBytes = "endorsed", f.parentEV, f.record("freeze", 0, 11).Bytes()
	commit := f.record("freeze", 0, 12)
	commit.Kind, commit.SuccessorTRHash = "commit", bytes.Repeat([]byte{7}, 32)
	_, err = f.exec(prep, f.block(prep, 12, 1_020, [][]byte{commit.Bytes(), c}))
	require.ErrorContains(t, err, "the Commit does not match its Freeze (phase endorsed)")
	_, err = f.exec(prep, f.block(prep, 12, 1_020, [][]byte{commit.Bytes()}))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "the Commit does not match its Freeze", "without it the record itself passes")
}

// A success decrements relative to the clamped effective level: at L = 2 with a certificate of view 1 (n = 4) the level becomes
// decLevel(2, 1, 4) = 1.
func TestVRHandoffOfALaterViewDecrementsFromTheEffectiveLevel(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	s := rootState(t, g)
	s.Backoff.Level = 2
	raw, err := s.Encode()
	require.NoError(t, err)
	g.ShardState.Control.VR = raw
	_, err = f.exec(g, f.block(g, 11, 1_039, nil, f.intentView(11, 1)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "T(2, 0) = 40 s")
	b1 := f.must(g, f.block(g, 11, 1_040, nil, f.intentView(11, 1)))
	h := f.must(b1, f.handoff(b1, 12, 1_041, f.freezeV5(1)))
	require.Equal(t, uint8(1), rootState(t, h).Backoff.Level)
	require.True(t, rootState(t, h).Backoff.Settled)
}

// HandoffView through the executor: the replay rule over the committed backoff and the derivable intent, the HV transition and the view's
// open time; refused before the replay floor, for a non-derivable intent, out of order and after a Prepare.
func TestVRHandoffViewThroughTheExecutor(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	view := func(round, v uint64) rctypes.PosControl {
		return rctypes.PosControl{Registry: true, Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: round,
			Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: f.intent, View: v}}
	}
	// T(0, 0) = 10 s from the anchor's UC time 1000
	_, err := f.exec(g, f.block(g, 11, 1_009, nil, view(11, 1)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "before the replay floor")
	_, err = f.exec(g, f.block(g, 11, 1_010, nil, view(11, 2)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "not the next view")
	f.intents.ok = false
	_, err = f.exec(g, f.block(g, 11, 1_010, nil, view(11, 1)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "no derivable intent")
	f.intents.ok = true

	b1 := f.must(g, f.block(g, 11, 1_010, nil, view(11, 1)))
	s := rootState(t, b1)
	require.Equal(t, f.intent[:], []byte(s.Backoff.Intent), "view 1 binds the intent")
	require.EqualValues(t, 1, s.Backoff.LastView)
	require.EqualValues(t, 1_010, s.OpenUCTime)
	_, err = f.exec(b1, f.block(b1, 12, 1_019, nil, view(12, 2)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "T(0, 1) = 10 s after view 1 opened")
	b2 := f.must(b1, f.block(b1, 12, 1_020, nil, view(12, 2)))
	require.EqualValues(t, 2, rootState(t, b2).Backoff.LastView)

	// a Prepare committed for the attempt ends the views
	prep := f.must(b2, f.block(b2, 13, 1_021, [][]byte{f.record("prepare", 0, 13).Bytes()}))
	_, err = f.exec(prep, f.block(prep, 14, 1_100, nil, view(14, 3)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "PrepareCommitted")
}

// The backoff through the executor: a Prepare that lapses and cools down opens the next attempt in the first block past the cooldown,
// settles the prepared attempt with its level unchanged, and only then admits a Prepare or a registry handoff of the new attempt (the
// plannedAttempt alignment); either is refused during the cooldown and for an attempt that is not open yet.
func TestVRBackoffLapseCooldownAndTheNextAttempt(t *testing.T) {
	f := newVXFixture(t)
	f.attempt = 1 // the candidate is of the attempt after the lapsed one
	f.build()
	g := f.genesis()
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	b := prep
	for r := uint64(12); r <= 59; r++ { // OrderedRound + 48 = 59: still in the cooldown
		b = f.must(b, f.block(b, r, 1_010+r, nil))
	}
	s := rootState(t, b)
	require.EqualValues(t, 0, s.Backoff.Attempt, "no next attempt during the cooldown")
	_, err := f.exec(b, f.handoff(b, 60, 1_100, f.freezeV5(0)))
	require.ErrorIs(t, err, storage.ErrVRMode, "a handoff of an attempt that is not open yet")
	_, err = f.exec(b, f.block(b, 60, 1_100, [][]byte{f.record("prepare", 1, 60).Bytes()}))
	require.ErrorIs(t, err, storage.ErrVRMode, "the first block past the cooldown opens attempt 1 only at its end")
	b60 := f.must(b, f.block(b, 60, 1_100, nil))
	s = rootState(t, b60)
	require.EqualValues(t, 1, s.Backoff.Attempt, "Open at the end of the first block past the cooldown")
	require.Equal(t, uint8(0), s.Backoff.Level, "a prepared attempt settles with its level unchanged")
	require.False(t, s.Backoff.Prepared)
	require.Zero(t, s.PrepareUCTime)
	next := f.must(b60, f.block(b60, 61, 1_101, [][]byte{f.record("prepare", 1, 61).Bytes()}))
	require.True(t, rootState(t, next).Backoff.Prepared)
	require.Equal(t, "committed", f.must(b60, f.handoff(b60, 61, 1_101, f.freezeV5(0))).ShardState.Control.Phase)
}

// rejectControl is the RejectResult v2 of R for the parent's certified EVM state.
func (f *vxFixture) rejectControl(t *testing.T, round, attempt uint64, data recordcodec.OutputRejected) rctypes.PosControl {
	witness := bytes.Clone(f.stateRoot[:])
	h := sha256.Sum256(witness)
	f.witnesses[h] = witness
	root := f.stateRoot
	var bh [32]byte
	copy(bh[:], f.parentEV)
	return rctypes.PosControl{Registry: true, Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: round,
		Op: rctypes.OpRejectResult, Reject: &rctypes.RejectContext{PredecessorBodyID: f.body, Attempt: attempt, EVMBlockHash: bh, EVMStateRoot: root},
		Data: data.Encode(), WitnessHash: h}
}

// RejectResult v2 through the executor at an idle root, over the real two-account witness: an expired R projects OutputRejected and
// SessionClosed at one anchor, resolves R, aborts the root's attempt 0, and the Open step settles it with incLevel; a second rejection, a
// later Freeze of R, a rejection that is not due and a rejection naming another reason are refused.
func TestVRRejectResultThroughTheExecutor(t *testing.T) {
	f := newVXFixture(t)
	f.progress = 100 + testVRLifetime // the expiry, counted from reservation
	f.certifyState()
	g := f.genesis()
	expired := recordcodec.OutputRejected{ResultID: f.r, Reason: recordcodec.RejExpired}

	_, err := f.exec(g, f.block(g, 11, 1_010, nil, f.rejectControl(t, 11, 0, recordcodec.OutputRejected{ResultID: f.r, Reason: recordcodec.RejInvalid})))
	require.ErrorIs(t, err, storage.ErrVRControlRefused, "the due table gives Expired")
	_, err = f.exec(g, f.block(g, 11, 1_010, nil, f.rejectControl(t, 11, 1, expired)))
	require.ErrorIs(t, err, storage.ErrRejectAttempt, "the root's next attempt is 0 at idle")

	b := f.must(g, f.block(g, 11, 1_010, nil, f.rejectControl(t, 11, 0, expired)))
	recs := b.ShardState.Records
	require.Len(t, recs, 2)
	require.Equal(t, rootrecords.KindOutputRejected, recs[0].Kind)
	require.Equal(t, expired.Encode(), recs[0].Data)
	require.Equal(t, rootrecords.KindSessionClosed, recs[1].Kind)
	require.Equal(t, f.r[:], recs[1].Data)
	require.Equal(t, recs[0].Progress, recs[1].Progress)
	require.True(t, posState(t, b).IsResolved(f.r))
	require.Equal(t, "aborted", b.ShardState.Control.Phase)
	s := rootState(t, b)
	require.EqualValues(t, 1, s.Backoff.Attempt, "aborted at 0: attempt 1 opens")
	require.Equal(t, uint8(1), s.Backoff.Level, "the unprepared attempt settles with incLevel(0, 0, 4) = 1")

	_, err = f.exec(b, f.block(b, 12, 1_011, nil, f.rejectControl(t, 12, 1, expired)))
	require.ErrorIs(t, err, storage.ErrResolvedResult, "a resolved result is never rejected again")

	// not due one progress unit before the expiry
	f2 := newVXFixture(t)
	f2.progress = 100 + testVRLifetime - 1
	f2.certifyState()
	g2 := f2.genesis()
	_, err = f2.exec(g2, f2.block(g2, 11, 1_010, nil, f2.rejectControl(t, 11, 0, expired)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused)
	require.ErrorIs(t, err, errTestRegistryReject)
}

// A rejection is refused once a Prepare protects the attempt, and the handoff of R is refused after its rejection (S2a: RejectResult first
// refuses it, even before the EVM imports the closure).
func TestVRRejectFirstRefusesALaterHandoffAndAPrepareProtectsTheAttempt(t *testing.T) {
	f := newVXFixture(t)
	f.progress, f.attempt = 100+testVRLifetime, 1 // the candidate of the root's attempt 1, the one after the rejection
	f.build()
	g := f.genesis()
	expired := recordcodec.OutputRejected{ResultID: f.r, Reason: recordcodec.RejExpired}
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	_, err := f.exec(prep, f.block(prep, 12, 1_011, nil, f.rejectControl(t, 12, 1, expired)))
	require.ErrorIs(t, err, storage.ErrRejectNotQuiet, "a Prepare ordered first protects the attempt")

	rej := f.must(g, f.block(g, 11, 1_010, nil, f.rejectControl(t, 11, 0, expired)))
	_, err = f.exec(rej, f.handoff(rej, 12, 1_011, f.freezeV5(0))) // attempt 1 opened at the end of block 11
	require.ErrorIs(t, err, storage.ErrVRFreeze, "the resolved R gets no handoff")
}

// Freeze v5 admission refusals through the executor, each one input away from the admitted control.
func TestVRHandoffRefusalsThroughTheExecutor(t *testing.T) {
	cases := map[string]struct {
		mut  func(f *vxFixture) []byte // returns the companion
		want error
	}{
		"the witness is of another state root": {func(f *vxFixture) []byte {
			c := f.freezeV5(0)
			f.progress++ // the certified state moved after the witness was issued
			f.certifyState()
			return c
		}, storage.ErrVRFreeze},
		"VR is Inconsistent at P": {func(f *vxFixture) []byte {
			f.freezeError = errors.New("inconsistent registry state")
			return f.freezeV5(0)
		}, storage.ErrVRFreeze},
		"R is not published": {func(f *vxFixture) []byte {
			f.freezeError = errors.New("result not published")
			return f.freezeV5(0)
		}, storage.ErrVRFreeze},
		"no derivable intent":                  {func(f *vxFixture) []byte { f.intents.ok = false; return f.freezeV5(0) }, storage.ErrVRFreeze},
		"a body that does not link":            {func(f *vxFixture) []byte { f.auth.Link = bytes.Repeat([]byte{0x12}, 32); return f.freezeV5(0) }, storage.ErrVRFreeze},
		"a certificate of an uncommitted view": {func(f *vxFixture) []byte { return f.freezeV5(1) }, storage.ErrVRFreeze},
		"a companion other than Freeze v5":     {func(f *vxFixture) []byte { return []byte{0x81, 0x04} }, storage.ErrRegistryHandoff},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newVXFixture(t)
			companion := c.mut(f)
			g := f.genesis()
			_, err := f.exec(g, f.handoff(g, 11, 1_010, companion))
			require.ErrorIs(t, err, c.want)
			require.ErrorIs(t, err, storage.ErrHandoffRecord)
		})
	}
}

// The VR mode is the control state's: a P85 control on a VR chain and a VR control on a P85 chain are refused; the closure duty is on.
func TestVRModeIsTheControlStates(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	p85 := rctypes.PosControl{Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: 11,
		Op: rctypes.OpRejectResult, Reject: &rctypes.RejectContext{PredecessorBodyID: f.body}, Data: f.r[:], WitnessHash: [32]byte{1}}
	_, err := f.exec(g, f.block(g, 11, 1_010, nil, p85))
	require.ErrorIs(t, err, storage.ErrVRMode)

	pre := f.genesis()
	pre.ShardState.Control.VR = nil
	view := rctypes.PosControl{Registry: true, Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: 11,
		Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: f.intent, View: 1}}
	_, err = f.exec(pre, f.block(pre, 11, 1_010, nil, view))
	require.ErrorIs(t, err, storage.ErrVRMode)

	// a VR chain without the VR services refuses even an empty block
	svc := f.svc.Registry
	f.svc.Registry = nil
	_, err = f.exec(g, f.block(g, 11, 1_010, nil))
	require.ErrorIs(t, err, storage.ErrVRMode)
	f.svc.Registry = svc
}

// Replay determinism: the same blocks executed again from the same parents give the same root hashes and control digests, and executing a
// child never changes its parent (forks never share state).
func TestVRReplayIsDeterministic(t *testing.T) {
	run := func() [][]byte {
		f := newVXFixture(t)
		g := f.genesis()
		before := g.ShardState.Control.Digest()
		view := rctypes.PosControl{Registry: true, Network: vxNetwork, ChainID: f.dep.ChainID, Custody: f.dep.Registry, OrderingEpoch: 1, OrderingRound: 11,
			Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: f.intent, View: 1}}
		b1 := f.must(g, f.block(g, 11, 1_010, nil, view))
		again := f.must(g, f.block(g, 11, 1_010, nil, view))
		require.Equal(t, b1.RootHash, again.RootHash)
		require.Equal(t, before, g.ShardState.Control.Digest(), "the parent is unchanged")
		b2 := f.must(b1, f.handoff(b1, 12, 1_020, f.freezeV5(1)))
		b3 := f.must(b2, f.block(b2, 13, 1_020, nil))
		return [][]byte{b1.RootHash, b1.ShardState.Control.Digest(), b2.RootHash, b2.ShardState.Control.Digest(), b3.RootHash, b3.ShardState.Control.Digest()}
	}
	require.Equal(t, run(), run())
}

// The control digest commits the VR root state: two states that differ only in it differ in the digest, and a P85 state keeps its encoding.
func TestVRRootStateIsInTheControlDigest(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	c := *g.ShardState.Control
	d := c.Digest()
	s := rootState(t, g)
	s.Backoff.Level = 1
	raw, err := s.Encode()
	require.NoError(t, err)
	c.VR = raw
	require.NotEqual(t, d, c.Digest())
	c.VR = nil
	p85 := c.Bytes()
	c.UnackedParent = nil
	require.Equal(t, p85, c.Bytes())
}
