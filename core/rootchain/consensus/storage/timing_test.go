package storage_test

import (
	"bytes"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

func paceMillis(t *testing.T, rootRound, earlyEnd, blockInterval, t2 uint64) certification.Pace {
	t.Helper()
	p, err := certification.PaceOfMillis(rootRound, earlyEnd, blockInterval, t2)
	require.NoError(t, err)
	return p
}

func timingChange(t *testing.T, p certification.Pace, verdict uint8) *rootregistry.RegistryChange {
	t.Helper()
	v := p.Millis()
	payload, err := rootregistry.EncodeChange(rootregistry.KindSetParameters, uint64(rootregistry.ParametersVersion), v[0], v[1], v[2], v[3])
	require.NoError(t, err)
	return &rootregistry.RegistryChange{ID: 5, Kind: uint64(rootregistry.KindSetParameters), Payload: payload, Verdict: uint64(verdict)}
}

// timingFixture is a network whose genesis runs at 800/500/10,000/18,000 ms, with a result that changes these values.
type timingFixture struct {
	*vxPartitions
	genesisPace, next certification.Pace
	authority         storage.TestVRAuthority // of root epoch 2
}

func newTimingFixture(t *testing.T, verdict uint8) *timingFixture {
	f := &timingFixture{vxPartitions: newVXPartitionsWith(t, map[string]string{certification.RootRoundLengthParam: "800ms",
		certification.MinCertifiedBlockIntervalParam: "10s"}, nil, nil, false),
		genesisPace: paceMillis(t, 800, 500, 10_000, 18_000), next: paceMillis(t, 1_000, 500, 8_000, 16_000)}
	f.current.T2Timeout = 18 * time.Second
	var err error
	f.j = f.k // such a result keeps the committee
	f.succ, err = epochtrust.NewSuccessor(f.current, f.current.Validators)
	require.NoError(t, err)
	kd, err := assignment.IdentitiesDigest(f.k)
	require.NoError(t, err)
	f.baseHash, err = assignment.AssignmentHash(f.current, kd)
	require.NoError(t, err)
	f.timing = timingChange(t, f.next, verdict)
	f.build()
	f.orch = f.realOrchestration(t)
	return f
}

// t2Verifier certifies input and records the T2 that the block judges by.
type t2Verifier struct {
	input              *types.InputRecord
	timeout, rootRound time.Duration
}

func (v *t2Verifier) VerifyIRChangeReq(_ uint64, si *storage.ShardInfo, _ *rctypes.IRChangeReq) (*types.InputRecord, error) {
	v.timeout, v.rootRound = si.T2()
	return v.input, nil
}

func (f *timingFixture) child(parent *storage.ExecutedBlock, ts uint64, requests ...*rctypes.IRChangeReq) *rctypes.BlockData {
	b := f.block(parent, parent.GetRound()+1, ts, nil)
	b.Epoch, b.Qc.VoteInfo.Epoch, b.Qc.VoteInfo.RoundNumber = 2, 2, parent.GetRound()
	b.Payload.Requests = requests
	return b
}

func (f *timingFixture) extend(parent *storage.ExecutedBlock, b *rctypes.BlockData, v storage.IRChangeReqVerifier) (*storage.ExecutedBlock, error) {
	return storage.ExtendVerifiedForTest(parent, b, f.orch, &f.authority, f.candidates, f.svc, v)
}

// installed runs the result up to the first blocks of root epoch 2, where it waits for the acknowledgement of the EVM shard.
func (f *timingFixture) installed(t *testing.T) *storage.ExecutedBlock {
	checkpoint, commit, retained := f.committed(t)
	require.NoError(t, storage.InstallCommittedForTest(retained, f.orch, checkpoint, commit))
	first, err := f.activate(t, checkpoint, commit, retained)
	require.NoError(t, err)
	f.authority = *f.auth
	f.authority.Pred = commit.NextBodyID
	idle, err := f.extend(first, f.child(first, 2_001), nil)
	require.NoError(t, err)
	return idle
}

// acknowledge is a block after parent in which the EVM shard certifies its first block of the new configuration.
func (f *timingFixture) acknowledge(t *testing.T, parent *storage.ExecutedBlock, ts uint64) (*rctypes.BlockData, *t2Verifier) {
	shard := parent.ShardState.States[vxShard]
	input := *shard.IR
	input.Epoch, input.RoundNumber = shard.TR.Epoch, shard.TR.Round
	input.PreviousHash, input.Hash, input.BlockHash = shard.IR.Hash, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	request := &certification.BlockCertificationRequest{PartitionID: vxShard.PartitionID, NodeID: f.members[1].evm, InputRecord: &input}
	require.NoError(t, request.Sign(f.members[1].ek.signer))
	return f.child(parent, ts, &rctypes.IRChangeReq{Partition: vxShard.PartitionID, CertReason: rctypes.Quorum,
		Requests: []*certification.BlockCertificationRequest{request}}), &t2Verifier{input: &input}
}

func timeoutOf(shard types.PartitionShardID) *rctypes.IRChangeReq {
	return &rctypes.IRChangeReq{Partition: shard.PartitionID, CertReason: rctypes.T2Timeout}
}

func repeatVerifier(b *storage.ExecutedBlock, shard types.PartitionShardID) *t2Verifier {
	input := *b.ShardState.States[shard].IR
	input.RoundNumber++
	return &t2Verifier{input: &input}
}

// An accepted record is staged by the block that orders the handoff and comes into force with the acknowledgement: the acknowledging block still
// judges by the values before it, its first child by the new ones. A root that starts from a checkpoint before, between or after them agrees.
func TestAcceptedRecordSurvivesAcknowledgement(t *testing.T) {
	f := newTimingFixture(t, rootregistry.VerdictAccepted)
	g := f.genesis()
	handoff := f.handoff(g, 11, 1_010, f.freezeV5(0))
	h := f.must(g, handoff)
	require.Equal(t, h.RootHash, f.must(restoreExpiryCheckpoint(t, f.vxFixture, g), handoff).RootHash)
	s := rootState(t, h)
	require.Equal(t, f.genesisPace, *s.Timing, "the genesis values are written down")
	require.Equal(t, f.next, *s.StagedTiming)
	require.Nil(t, s.PrecedingTiming)

	waiting := f.installed(t)
	require.Equal(t, f.next, *rootState(t, waiting).StagedTiming, "it is there until the acknowledgement, across the root epoch")
	pace, err := storage.PaceAt(f.orch, waiting.ShardState.Control)
	require.NoError(t, err)
	require.Equal(t, f.genesisPace, pace)

	block, verifier := f.acknowledge(t, waiting, 2_002)
	acked, err := f.extend(waiting, block, verifier)
	require.NoError(t, err)
	require.Equal(t, []time.Duration{18 * time.Second, 800 * time.Millisecond}, []time.Duration{verifier.timeout, verifier.rootRound},
		"the acknowledging block is judged by the record of its parent")
	require.Equal(t, rootrecords.KindAck, acked.ShardState.Records[0].Kind)
	s = rootState(t, acked)
	require.Equal(t, f.next, *s.Timing)
	require.Equal(t, f.genesisPace, *s.PrecedingTiming)
	require.Nil(t, s.StagedTiming)
	replayed, err := f.extend(restoreExpiryCheckpoint(t, f.vxFixture, waiting), block, verifier)
	require.NoError(t, err)
	require.Equal(t, acked.RootHash, replayed.RootHash)

	// the first child: the other shard keeps its own T2 and counts it in the new rounds
	block = f.child(acked, 2_003, timeoutOf(vxAgg))
	for _, parent := range []*storage.ExecutedBlock{acked, restoreExpiryCheckpoint(t, f.vxFixture, acked)} {
		verifier = repeatVerifier(parent, vxAgg)
		_, err = f.extend(parent, block, verifier)
		require.NoError(t, err)
		require.Equal(t, []time.Duration{2500 * time.Millisecond, time.Second}, []time.Duration{verifier.timeout, verifier.rootRound})
	}
	pace, err = storage.PaceAt(f.orch, acked.ShardState.Control)
	require.NoError(t, err)
	require.Equal(t, f.next, pace)

	// what the pacemaker reads for the round after a block
	for _, tc := range []struct {
		block *storage.ExecutedBlock
		want  certification.Pace
	}{{waiting, f.genesisPace}, {acked, f.next}} {
		store := storage.StoreOfBlockForTest(tc.block)
		pace, ok := store.TimingAfter(tc.block.GetRound())
		require.True(t, ok)
		require.Equal(t, tc.want, pace)
		_, ok = store.TimingAfter(tc.block.GetRound() + 1)
		require.False(t, ok, "a block that is not here")
	}
}

// The certified seconds of T2 follow the record of the parent block on both sides: 18 s before the acknowledgement, 16 s after it.
func TestT2SecondsFollowTheRecordOfTheParent(t *testing.T) {
	f := newTimingFixture(t, rootregistry.VerdictAccepted)
	waiting := f.installed(t)
	judge := func(parent *storage.ExecutedBlock, elapsed uint64) error {
		// a block without a request, whose time is that of the parent that is judged
		reference := parent.ShardState.States[vxShard].Reference.Next(storage.CertOfBlockForTest(parent))
		quiet, err := f.extend(parent, f.child(parent, reference.Time+elapsed), nil)
		require.NoError(t, err)
		var results []error
		for _, p := range []*storage.ExecutedBlock{quiet, restoreExpiryCheckpoint(t, f.vxFixture, quiet)} {
			_, err = f.extend(p, f.child(p, reference.Time+elapsed+100, timeoutOf(vxShard)), repeatVerifier(p, vxShard))
			results = append(results, err)
		}
		require.Equal(t, results[0] == nil, results[1] == nil, "a root restored from a checkpoint judges alike")
		return results[0]
	}
	require.ErrorIs(t, judge(waiting, 17), rctypes.ErrInvalidRequest)
	require.NotErrorIs(t, judge(waiting, 18), rctypes.ErrInvalidRequest)

	block, verifier := f.acknowledge(t, waiting, 2_002)
	acked, err := f.extend(waiting, block, verifier)
	require.NoError(t, err)
	settled, err := f.extend(acked, f.child(acked, 2_003), nil) // its certificate commits the acknowledgement
	require.NoError(t, err)
	require.ErrorIs(t, judge(settled, 15), rctypes.ErrInvalidRequest)
	require.NoError(t, judge(settled, 16))
}

// A refused record changes no value, and the state keeps the encoding it had.
func TestRefusedRecordIsNotStaged(t *testing.T) {
	f := newTimingFixture(t, rootregistry.VerdictInvalid)
	waiting := f.installed(t)
	s := rootState(t, waiting)
	require.EqualValues(t, 1, s.StagedBitmap)
	require.Nil(t, s.Timing)
	require.Nil(t, s.StagedTiming)
	block, verifier := f.acknowledge(t, waiting, 2_002)
	acked, err := f.extend(waiting, block, verifier)
	require.NoError(t, err)
	require.Zero(t, verifier.rootRound, "the genesis values hold")
	require.Equal(t, 18*time.Second, verifier.timeout)
	require.Nil(t, rootState(t, acked).Timing)
}

// A return to the predecessor drops the accepted record and keeps the one in force, also when that is not the genesis one.
func TestReturnKeepsOldRecord(t *testing.T) {
	f := newVXFixture(t)
	v5 := rootregistry.V5Of(f.cand)
	jRaw, err := v5.Encode()
	require.NoError(t, err)
	v5.Kind, v5.Identities, v5.PoPs, v5.ReplacedAssignment = assignment.KindRecovery, f.k, nil, vxReplaced[:]
	kRaw, err := v5.Encode()
	require.NoError(t, err)
	jBody, kBody := [32]byte{0xb1}, [32]byte{0xb2}
	f.candidates[string(jBody[:])], f.candidates[string(kBody[:])] = jRaw, kRaw

	genesis, first, second := paceMillis(t, 800, 500, 10_000, 18_000), paceMillis(t, 800, 500, 8_000, 18_000), paceMillis(t, 1_000, 600, 8_000, 18_000)
	st, err := rootrecords.NewState(1, 1).Commit(20, 2, 60, true, jBody)
	require.NoError(t, err)
	st, err = st.Block(2, 60)
	require.NoError(t, err)
	returned, err := st.Commit(70, 3, 100, true, kBody)
	require.NoError(t, err)
	returned, err = returned.Block(3, 100)
	require.NoError(t, err)

	staged := rootregistry.GenesisRootState(2, 4)
	staged.StagedBody, staged.StagedResult = jBody, f.r
	unchanged := staged.StageTiming(&first, genesis)
	changed := staged
	changed.Timing, changed.PrecedingTiming = &first, &genesis
	changed = changed.StageTiming(&second, first)

	for name, tc := range map[string]struct {
		vr                rootregistry.RootState
		pending           rootrecords.State
		round             uint64
		current, previous *certification.Pace
	}{
		"the first record returns":     {unchanged, returned, 101, &genesis, nil},
		"the first record takes force": {unchanged, st, 61, &first, &genesis},
		"a later record returns":       {changed, returned, 101, &first, &genesis},
		"a later record takes force":   {changed, st, 61, &second, &first},
	} {
		old := rootregistry.Stakes{MinBond: big.NewInt(100), VotingLimit: big.NewInt(200)}
		next := rootregistry.Stakes{MinBond: big.NewInt(150), VotingLimit: big.NewInt(200)}
		tc.vr.Stakes = &old
		_, _, after, err := storage.AckVRForTest(tc.pending, tc.vr.StageStakes(&next), f.candidates, tc.round, 3_000, 5)
		require.NoError(t, err, name)
		require.Equal(t, &next, after.Stakes, "%s: stake values come into force in both cases", name)
		require.Nil(t, after.StagedStakes, name)
		_, _, after, err = storage.AckVRForTest(tc.pending, tc.vr, f.candidates, tc.round, 3_000, 5)
		require.NoError(t, err, name)
		require.Equal(t, &old, after.Stakes, name)
		require.Equal(t, tc.current, after.Timing, name)
		require.Equal(t, tc.previous, after.PrecedingTiming, name)
		require.Nil(t, after.StagedTiming, name)
		_, err = after.Encode()
		require.NoError(t, err, name)
	}
}

// A Prepare is judged by the rounds and seconds that it was ordered with, also when a new record comes into force while it is open.
func TestPrepareKeepsTheWindowItWasOrderedWith(t *testing.T) {
	f := newWindowFixture(t, windowStart)
	old, next := paceMillis(t, 800, 500, 8_000, 18_000), paceMillis(t, 800, 500, 4_000, 18_000)
	require.Zero(t, rootState(t, f.prep).PrepareSeconds, "the genesis values cannot change while a Prepare is open")
	control := func(b *storage.ExecutedBlock, change func(*rootregistry.RootState)) *storage.ExecutedBlock {
		s := rootState(t, b)
		change(&s)
		raw, err := s.Encode()
		require.NoError(t, err)
		c := *b.ShardState.Control
		c.VR = raw
		out := *b
		out.ShardState.Control = &c
		tree, _, err := out.ShardState.UnicityTree(b.HashAlgo)
		require.NoError(t, err)
		out.RootHash = tree.RootHash()
		return &out
	}
	parent := control(f.genesis(), func(s *rootregistry.RootState) { s.Timing = &old })
	prep := f.must(parent, f.block(parent, windowPrepared, windowStart, [][]byte{f.record("prepare", 0, windowPrepared).Bytes()}))
	require.EqualValues(t, 24, rootState(t, prep).PrepareSeconds)
	f.prep = control(prep, func(s *rootregistry.RootState) { s.PrecedingTiming, s.Timing = &old, &next })
	ended, reopened := f.run(func(round uint64) uint64 { return windowStart + (round-windowPrepared)/2 })
	require.Equal(t, uint64(49), ended-windowPrepared, "24 s, not the 12 s of the new record")
	require.Equal(t, uint64(97), reopened-windowPrepared)
}

// factsAtQuery reads the timing values and the rule schedule at the moment of each query, as the real derivation does: the end of the block completes the control state.
type factsAtQuery struct {
	*vxIntents
	timing   []rootregistry.Timing
	schedule [][]rules.Activation
	err      error
}

func (i *factsAtQuery) Intent(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	facts, err := q.Root()
	i.timing, i.schedule, i.err = append(i.timing, facts.Fold.Timing), append(i.schedule, facts.Fold.Schedule), errors.Join(i.err, err)
	return i.vxIntents.Intent(q)
}

// A control beside an ordered record is judged by the timing record and the rule schedule in force, as in a block of its own: the ordered record has replaced the control state
// by then.
func TestControlBesideAnOrderedRecordIsJudgedByTheStateInForce(t *testing.T) {
	f := newTimingFixture(t, rootregistry.VerdictAccepted)
	f.schedule = []rules.Activation{{RuleID: rules.RuleID("rule"), ReleaseDigest: vrword.Keccak([]byte("release")), RootEpoch: 9, State: rules.ActActive, ChangeID: 2}}
	f.withRequest()
	g := f.genesis()
	s := rootState(t, g)
	s.Timing, s.PrecedingTiming = &f.next, &f.genesisPace
	raw, err := s.Encode()
	require.NoError(t, err)
	g.ShardState.Control.VR = raw

	asked := &factsAtQuery{vxIntents: f.intents}
	f.svc.Registry.Intents = asked
	prepare := f.record("prepare", 0, 11)
	for name, records := range map[string][][]byte{"alone": nil, "beside a Prepare": {prepare.Bytes()}} {
		*asked = factsAtQuery{vxIntents: f.intents}
		_, err := f.exec(g, f.block(g, 11, 1_010, records, f.popRequest(11)))
		require.NoError(t, err, name)
		require.NoError(t, asked.err, name)
		require.Equal(t, []rootregistry.Timing{{Current: f.next, Preceding: f.genesisPace}}, asked.timing, name)
		require.Equal(t, [][]rules.Activation{f.schedule}, asked.schedule, name)
	}
}
