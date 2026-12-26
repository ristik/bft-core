package storage_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

// #1659: no HandoffView or PoP request binds an election result the root has already resolved. The EVM imports the root's records some
// blocks after the root projects them, so VR's certified state can still show a resolved result as the open Published output: after its
// acknowledgement, after a rejection, and after an Abort that closes its frozen primary. These tests run the real executor over an intent
// derivation that keeps deriving the stale result (the delayed import) and applies the shared rule, VRIntentQuery.ResultResolved, to the
// query the executor passes. The derivation itself is tested in evm/registry/schedule.

// ruledIntents is the fixture's derivation under the resolved-result rule, recording what the executor passed when it was consulted
// (the query's control is the block's working copy, which the executor overwrites at the end of the block).
type ruledIntents struct {
	inner *vxIntents
	seen  []ruledQuery
}

type ruledQuery struct {
	state rootregistry.RootState
	log   rootrecords.State
	facts storage.VRRootFacts
}

func (r *ruledIntents) Intent(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	state, err := rootregistry.DecodeRootState(q.Control.VR)
	if err != nil {
		return storage.VRIntent{}, false, err
	}
	log, err := rootrecords.DecodeState(q.Control.Pos)
	if err != nil {
		return storage.VRIntent{}, false, err
	}
	facts, err := q.Root()
	if err != nil {
		return storage.VRIntent{}, false, err
	}
	r.seen = append(r.seen, ruledQuery{state: state, log: log, facts: facts})
	in, ok, err := r.inner.Intent(q)
	if err != nil || !ok {
		return in, ok, err
	}
	resolved, err := q.ResultResolved(in.Result)
	if err != nil || resolved {
		return storage.VRIntent{}, false, err
	}
	return in, true, nil
}

func (r *ruledIntents) IntentCached(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	return r.Intent(q)
}

// rule puts the fixture's derivation under the rule, deriving R's intent until switched.
func rule(f *vxFixture) *ruledIntents {
	f.intents.in.Result = [32]byte(f.r)
	r := &ruledIntents{inner: f.intents}
	f.svc.Registry.Intents = r
	return r
}

// publish switches the derivation to the intent of a later publication R2 (VR imported the closure and published the next election).
func publish(f *vxFixture) {
	f.intent = [32]byte{0x22, 0x22}
	f.intents.in.Digest, f.intents.in.Result = f.intent, [32]byte{0x22}
}

func refusedNotDerivable(t *testing.T, err error, msg string) {
	t.Helper()
	require.ErrorIs(t, err, storage.ErrVRControlRefused, msg)
	require.ErrorContains(t, err, "IntentNotDerivable", msg)
}

// The acknowledgement block. The executor applies the shard certifications before the controls, so the EVM shard's lifecycle is the
// updated one (nothing pending) while the encoded root state is still the parent's. The record log the rule reads already holds the
// block's own Ack, so a view of the acknowledged result is refused in that block and in every later one. The next publication proceeds.
func TestVRAcknowledgementBlockRefusesAViewOfTheAcknowledgedResult(t *testing.T) {
	f := newVXPartitions(t, nil, false)
	checkpoint, commit, retained := f.committed(t)
	require.NoError(t, storage.InstallCommittedForTest(retained, f.orch, checkpoint, commit))
	first, err := f.activate(t, checkpoint, commit, retained)
	require.NoError(t, err)
	parentAck := rootState(t, first).Acknowledged
	require.NotEqual(t, f.r, parentAck)
	require.NotEmpty(t, posState(t, first).Pending, "the committed handoff waits for the EVM acknowledgement")
	require.False(t, posState(t, first).IsResolved(f.r))
	shard := first.ShardState.States[vxShard]
	require.NotEqual(t, shard.IR.Epoch, shard.TR.Epoch)
	probe := rule(f.vxFixture)

	authority := *f.auth
	authority.Pred = commit.NextBodyID
	child := func(parent *storage.ExecutedBlock, view uint64) *rctypes.BlockData {
		round := parent.GetRound() + 1
		c := f.intentView(round, view)
		c.OrderingEpoch = 2
		b := f.block(parent, round, 3_000+round, nil, c)
		b.Epoch, b.Qc.VoteInfo.Epoch, b.Qc.VoteInfo.RoundNumber = 2, 2, parent.GetRound()
		return b
	}
	extend := func(parent *storage.ExecutedBlock, b *rctypes.BlockData, verifier storage.IRChangeReqVerifier) (*storage.ExecutedBlock, error) {
		return storage.ExtendVerifiedForTest(parent, b, f.orch, &authority, f.candidates, f.svc, verifier)
	}

	idle := child(first, 1)
	idle.Payload.PosControls = nil
	first, err = extend(first, idle, nil) // its child is the first that sees the activation certified
	require.NoError(t, err)

	// the EVM shard certifies its first block of the new configuration, and the same block carries a due HandoffView of R
	input := *shard.IR
	input.Epoch, input.RoundNumber = shard.TR.Epoch, shard.TR.Round
	input.PreviousHash, input.Hash, input.BlockHash = shard.IR.Hash, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	request := &certification.BlockCertificationRequest{PartitionID: vxShard.PartitionID, NodeID: f.members[1].evm, InputRecord: &input}
	require.NoError(t, request.Sign(f.members[1].ek.signer))
	ackBlock := func(view bool) *rctypes.BlockData {
		b := child(first, 1)
		if !view {
			b.Payload.PosControls = nil
		}
		b.Payload.Requests = []*rctypes.IRChangeReq{{Partition: vxShard.PartitionID, CertReason: rctypes.Quorum,
			Requests: []*certification.BlockCertificationRequest{request}}}
		return b
	}
	verifier := &expiryAckVerifier{input: &input}
	_, err = extend(first, ackBlock(true), verifier)
	refusedNotDerivable(t, err, "the block's own acknowledgement resolves R before its controls")
	require.Len(t, probe.seen, 1)
	require.Equal(t, parentAck, probe.seen[0].state.Acknowledged, "the encoded root state is still the parent's")
	require.True(t, probe.seen[0].log.IsResolved(f.r), "the record log is the block's working one, with its Ack")
	require.Zero(t, probe.seen[0].facts.Lifecycle.Pending, "the lifecycle reads the shard's updated epoch")
	require.Nil(t, probe.seen[0].facts.Lifecycle.Head)

	acked, err := extend(first, ackBlock(false), verifier)
	require.NoError(t, err)
	require.Len(t, acked.ShardState.Records, 2)
	require.Equal(t, rootrecords.KindAck, acked.ShardState.Records[0].Kind)
	require.Equal(t, rootrecords.KindBoundary, acked.ShardState.Records[1].Kind)
	require.Equal(t, f.r, rootState(t, acked).Acknowledged)
	require.Zero(t, rootState(t, acked).Backoff.LastView)
	for _, parent := range []*storage.ExecutedBlock{acked, restoreExpiryCheckpoint(t, f.vxFixture, acked)} {
		_, err = extend(parent, child(parent, 1), nil)
		refusedNotDerivable(t, err, "R stays resolved in the child, live and from a checkpoint")
	}

	publish(f.vxFixture)
	next, err := extend(acked, child(acked, 1), nil)
	require.NoError(t, err)
	require.Equal(t, f.intent[:], []byte(rootState(t, next).Backoff.Intent), "the next publication binds the attempt")
	f.candidates = vxCandidates{}
	replayed, err := extend(restoreExpiryCheckpoint(t, f.vxFixture, acked), child(acked, 1), nil)
	require.NoError(t, err)
	require.Equal(t, next.RootHash, replayed.RootHash, "identical from a checkpoint with empty caches")
}

// A rejection of a result VR still shows Published aborts the attempt and opens the next one. Until the EVM imports the closure, the stale
// output still passes every candidate check; the new attempt must not bind it, neither in the rejecting block nor after. The next
// publication proceeds, identically from a checkpoint with empty caches.
func TestVRRejectedResultBindsNoLaterAttempt(t *testing.T) {
	f := newVXFixture(t)
	f.progress = 100 + testVRLifetime
	f.certifyState()
	rule(f)
	g := f.genesis()
	expired := recordcodec.OutputRejected{ResultID: f.r, Reason: recordcodec.RejExpired}

	_, err := f.exec(g, f.block(g, 11, 1_010, nil, f.rejectControl(t, 11, 0, expired), f.intentView(11, 1)))
	refusedNotDerivable(t, err, "a view after the rejection in the same block")
	rejected := f.must(g, f.block(g, 11, 1_010, nil, f.rejectControl(t, 11, 0, expired)))
	require.True(t, posState(t, rejected).IsResolved(f.r))
	require.EqualValues(t, 1, rootState(t, rejected).Backoff.Attempt)
	for _, parent := range []*storage.ExecutedBlock{rejected, restoreExpiryCheckpoint(t, f, rejected)} {
		_, err = f.exec(parent, f.block(parent, 12, 5_000, nil, f.intentView(12, 1)))
		refusedNotDerivable(t, err, "attempt 1 binds no rejected result, live and from a checkpoint")
	}
	// control op 6 reads the same rule: no PoP request of the rejected result's intent at attempt 1
	request := func() {
		f.intents.in.Request = possession.PoPRequest{Epoch: 1, Network: vxNetwork, Predecessor: bytes.Clone(f.body[:]),
			ResultID: bytes.Clone(f.intents.in.Result[:]), Attempt: 1, Roster: []uint64{1, 2, 3, 5}, Intent: bytes.Clone(f.intent[:])}
	}
	request()
	_, err = f.exec(rejected, f.block(rejected, 12, 5_000, nil, f.popRequest(12)))
	require.ErrorIs(t, err, storage.ErrVRControlRefused)
	require.ErrorContains(t, err, "names no derivable intent")

	publish(f)
	request()
	requested := f.must(rejected, f.block(rejected, 12, 5_000, nil, f.popRequest(12)))
	require.Equal(t, f.intent[:], []byte(rootState(t, requested).Request.Intent), "the next publication's request is admitted")
	bound := f.must(rejected, f.block(rejected, 12, 5_000, nil, f.intentView(12, 1)))
	s := rootState(t, bound)
	require.Equal(t, f.intent[:], []byte(s.Backoff.Intent))
	require.EqualValues(t, 1, s.Backoff.Attempt)
	f.candidates = vxCandidates{}
	require.Equal(t, bound.RootHash, f.must(restoreExpiryCheckpoint(t, f, rejected), f.block(rejected, 12, 5_000, nil, f.intentView(12, 1))).RootHash)
}

// An Abort that closes a frozen primary (here the Freeze-to-Commit expiry) resolves its result with SessionClosed and aborts the attempt.
// VR still shows the result Published until it imports the closure; the next attempt must not bind it. The next publication proceeds.
func TestVRAbortClosedResultBindsNoLaterAttempt(t *testing.T) {
	f := newVXFixture(t)
	f.schedule = expirySchedule(1, rules.ActLatched)
	g := f.genesis()
	const p, fr = uint64(11), uint64(12)
	const last = fr + vrrules.FreezeCommitExpiryRounds
	prep := f.must(g, f.block(g, p, 1_010, [][]byte{f.record("prepare", 0, p).Bytes()}))
	ruleID := f.schedule[0].RuleID
	freeze := f.record("freeze", 0, fr)
	warm := f.must(prep, f.block(prep, fr, 1_020, [][]byte{freeze.Bytes(), f.freezeV5WithSupport(0, &ruleID, false)}))
	f.candidates.retainFrozen(t, freeze.NextBodyID, warm)
	record, proof, err := storage.HandoffExpiryAbort(warm.ShardState.Control, last+1)
	require.NoError(t, err)
	abortBlock := func(controls ...rctypes.PosControl) *rctypes.BlockData {
		b := f.block(warm, last+1, 1_050, [][]byte{record, proof}, controls...)
		b.Qc.VoteInfo.RoundNumber = fr
		return b
	}

	// The Abort's own block. Its control transition replaces the control state without the root state; the intent rule still reads the
	// root state the block started from (the parent's acknowledgement) together with the working log, which holds R's closure.
	probe := rule(f)
	_, err = f.exec(warm, abortBlock(f.intentView(last+1, 1)))
	refusedNotDerivable(t, err, "a view after the Abort in the same block")
	require.Len(t, probe.seen, 1)
	require.Equal(t, rootState(t, warm).Acknowledged, probe.seen[0].state.Acknowledged, "the parent's acknowledgement")
	require.True(t, probe.seen[0].log.IsResolved(f.r), "the Abort's closure, earlier in the block")

	aborted := f.must(warm, abortBlock())
	require.Equal(t, "expiry_abort", storage.HandoffTerminalOutcome(aborted.ShardState.Control))
	require.True(t, posState(t, aborted).IsResolved(f.r), "the Abort's SessionClosed resolves R")

	probe.seen = nil
	round := aborted.GetRound() + 1
	for _, parent := range []*storage.ExecutedBlock{aborted, restoreExpiryCheckpoint(t, f, aborted)} {
		_, err = f.exec(parent, f.block(parent, round, 5_000, nil, f.intentView(round, 1)))
		refusedNotDerivable(t, err, "the next attempt binds no closed result, live and from a checkpoint")
	}
	require.NotEmpty(t, probe.seen)

	publish(f)
	bound := f.must(aborted, f.block(aborted, round, 5_000, nil, f.intentView(round, 1)))
	require.Equal(t, f.intent[:], []byte(rootState(t, bound).Backoff.Intent))
	f.candidates = vxCandidates{}
	require.Equal(t, bound.RootHash, f.must(restoreExpiryCheckpoint(t, f, aborted), f.block(aborted, round, 5_000, nil, f.intentView(round, 1))).RootHash)
}
