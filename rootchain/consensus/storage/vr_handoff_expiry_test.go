package storage_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/rootrecords"
	"github.com/unicitynetwork/bft-core/vrrules"
	"github.com/unicitynetwork/bft-core/vrschema"
	"github.com/unicitynetwork/bft-go-base/types"
)

func expirySchedule(epoch uint64, state uint8) []vrschema.Activation {
	return []vrschema.Activation{{RuleID: vrschema.RuleID(vrrules.FreezeCommitExpiryRule), RootEpoch: epoch,
		ReleaseDigest: vrschema.Keccak([]byte("release")), State: state}}
}

// restoreExpiryCheckpoint uses the real checkpoint decoder with a caller-authenticated state hash.
func restoreExpiryCheckpoint(t *testing.T, f *vxFixture, b *storage.ExecutedBlock) *storage.ExecutedBlock {
	t.Helper()
	head := expiryCheckpoint(t, b)
	back, err := storage.NewRootBlock(head, crypto.SHA256, f.orch, storage.ProfileHandoff)
	require.NoError(t, err)
	require.Equal(t, b.RootHash, back.RootHash)
	return back
}

func expiryCheckpoint(t *testing.T, b *storage.ExecutedBlock) *abdrc.CommittedBlock {
	t.Helper()
	head, err := storage.CheckpointFromExecutedForTest(b)
	require.NoError(t, err)
	var raw []byte
	raw, err = types.Cbor.Marshal(head)
	require.NoError(t, err)
	var decoded abdrc.CommittedBlock
	require.NoError(t, types.Cbor.Unmarshal(raw, &decoded))
	return &decoded
}

func TestVRExpiryCutoffReplayAndProtectedBlocks(t *testing.T) {
	f := newVXFixture(t)
	f.schedule = expirySchedule(1, vrschema.ActLatched)
	g := f.genesis()
	const p, fr = uint64(11), uint64(12)
	const last = fr + vrrules.FreezeCommitExpiryRounds
	prep := f.must(g, f.block(g, p, 1_010, [][]byte{f.record("prepare", 0, p).Bytes()}))
	rule := f.schedule[0].RuleID
	freeze := f.record("freeze", 0, fr)
	freezeBlock := f.block(prep, fr, 1_020, [][]byte{freeze.Bytes(), f.freezeV5WithSupport(0, &rule, false)})
	warm := f.must(prep, freezeBlock)
	require.EqualValues(t, 24, warm.ShardState.Control.CommitDeadlineRounds)
	require.Equal(t, last+1, warm.ShardState.Control.CommitExpiryRound)
	id := sha256.Sum256(f.candRaw)
	require.Equal(t, id[:], warm.ShardState.Control.CandidateDigest)
	cold := restoreExpiryCheckpoint(t, f, warm)

	// Four replicas, including independently restored roots, derive an identical Abort after a TC jump.
	// Two roots have verified canonical v6 bytes, and two have no retained candidate.
	for _, round := range []uint64{last - 1, last} {
		f.candidates.retainFrozen(t, freeze.NextBodyID, warm)
		commit := freeze
		commit.Kind, commit.OrderedRound = "commit", round
		tr, err := storage.ExpectedCommitTRForTest(f.candidates, warm.ShardState.Control, commit, warm.ShardState.States[vxShard])
		require.NoError(t, err)
		commit.SuccessorTRHash = tr
		block := f.block(warm, round, 1_030, [][]byte{commit.Bytes()})
		block.Qc.VoteInfo.RoundNumber = fr
		executed := f.must(warm, block)
		retained := f.candidates
		f.candidates = vxCandidates{}
		_, err = f.exec(cold, block)
		require.ErrorIs(t, err, storage.ErrAssignmentEvidence)
		f.candidates = retained
		require.Equal(t, executed.RootHash, f.must(cold, block).RootHash)
		suffix := f.must(executed, f.block(executed, last+4, 1_040, nil))
		require.Equal(t, executed.RootHash, suffix.RootHash)
	}

	record, companion, err := storage.HandoffExpiryAbort(warm.ShardState.Control, last+1)
	require.NoError(t, err)
	delayed, delayedProof, err := storage.HandoffExpiryAbort(warm.ShardState.Control, last+4)
	require.NoError(t, err)
	require.Equal(t, companion, delayedProof, "the proof binds the Freeze across timeout jumps")
	require.NotEqual(t, record, delayed, "the Abort binds its carrying round")
	_, err = f.exec(warm, f.block(warm, last+1, 1_040, nil))
	require.ErrorIs(t, err, storage.ErrHandoffExpiryRequired)
	late := freeze
	late.Kind, late.OrderedRound, late.SuccessorTRHash = "commit", last+1, bytes.Repeat([]byte{1}, 32)
	_, err = f.exec(warm, f.block(warm, last+1, 1_040, [][]byte{late.Bytes()}))
	require.ErrorIs(t, err, storage.ErrHandoffExpiryRequired)
	wrong := bytes.Clone(companion)
	wrong[len(wrong)-1] ^= 1
	_, err = f.exec(warm, f.block(warm, last+1, 1_040, [][]byte{record, wrong}))
	require.ErrorIs(t, err, storage.ErrHandoffExpiryRequired)

	ac := f.block(warm, last+4, 1_050, [][]byte{delayed, delayedProof})
	ac.Qc.VoteInfo.RoundNumber = fr
	var agreed []byte
	for i := range 4 {
		parent := warm
		if i%2 != 0 {
			parent = restoreExpiryCheckpoint(t, f, warm)
			f.candidates = vxCandidates{}
		} else {
			f.candidates.retainFrozen(t, freeze.NextBodyID, warm)
		}
		accepted := f.must(parent, ac)
		if i == 0 {
			agreed = accepted.RootHash
		}
		require.Equal(t, agreed, []byte(accepted.RootHash))
		require.Equal(t, "expiry_abort", storage.HandoffTerminalOutcome(accepted.ShardState.Control))
		require.EqualValues(t, 2, accepted.ShardState.Control.ProtectedBlocks)
		require.Empty(t, rootState(t, accepted).StagedSchedule)
		require.Empty(t, posState(t, accepted).Pending)
		require.Len(t, accepted.ShardState.Records, 1)
		require.Equal(t, rootrecords.KindSessionClosed, accepted.ShardState.Records[0].Kind)
		require.Equal(t, f.r[:], []byte(accepted.ShardState.Records[0].Data))
	}

	aborted := f.must(cold, ac)
	proposed := f.record("prepare", 1, aborted.GetRound()+1)
	_, err = f.exec(aborted, f.block(aborted, proposed.OrderedRound, 1_060, [][]byte{proposed.Bytes()}))
	require.ErrorIs(t, err, storage.ErrHandoffProtected)
	first := f.must(aborted, f.block(aborted, proposed.OrderedRound, 1_060, nil))
	require.EqualValues(t, 1, first.ShardState.Control.ProtectedBlocks)
	first = restoreExpiryCheckpoint(t, f, first)
	proposed.OrderedRound += 3 // missed rounds leave the remaining ordinary opportunity intact
	_, err = f.exec(first, f.block(first, proposed.OrderedRound, 1_070, [][]byte{proposed.Bytes()}))
	require.ErrorIs(t, err, storage.ErrHandoffProtected)
	second := f.must(first, f.block(first, proposed.OrderedRound, 1_070, nil))
	require.Zero(t, second.ShardState.Control.ProtectedBlocks)
	require.Empty(t, second.ShardState.Records)
	proposed.OrderedRound++
	require.Equal(t, "prepared", f.must(second, f.block(second, proposed.OrderedRound, 1_080, [][]byte{proposed.Bytes()})).ShardState.Control.Phase)
	late.OrderedRound = proposed.OrderedRound
	_, err = f.exec(second, f.block(second, late.OrderedRound, 1_080, [][]byte{late.Bytes()}))
	require.ErrorIs(t, err, storage.ErrHandoffRecord, "an Abort branch cannot order H for the same attempt")
}

func TestVRExpiryLegacyReplayAndEpochCrossingRefused(t *testing.T) {
	parts := newVXPartitions(t, nil, false)
	f := parts.vxFixture
	f.orch = parts.realOrchestration(t)
	f.schedule = expirySchedule(2, vrschema.ActActive)
	g := f.genesis()
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	rule := f.schedule[0].RuleID
	freeze := f.record("freeze", 0, 12)
	block := f.block(prep, 12, 1_020, [][]byte{freeze.Bytes(), f.freezeV5WithSupport(0, &rule, true)})
	endorsed := f.must(prep, block)
	require.Equal(t, endorsed.RootHash, f.must(restoreExpiryCheckpoint(t, f, prep), block).RootHash)
	require.Zero(t, endorsed.ShardState.Control.CommitDeadlineRounds)
	require.Zero(t, endorsed.ShardState.Control.CommitExpiryRound)
	_, _, err := storage.HandoffExpiryAbort(endorsed.ShardState.Control, 38)
	require.ErrorIs(t, err, storage.ErrHandoffExpiryRequired)
	f.candidates.retainFrozen(t, freeze.NextBodyID, endorsed)
	late := freeze
	late.Kind, late.OrderedRound = "commit", 38
	late.SuccessorTRHash, err = storage.ExpectedCommitTRForTest(f.candidates, endorsed.ShardState.Control, late, endorsed.ShardState.States[vxShard])
	require.NoError(t, err)
	h := f.block(endorsed, 38, 1_030, [][]byte{late.Bytes()})
	h.Qc.VoteInfo.RoundNumber = 12
	warm := f.must(endorsed, h)
	require.Equal(t, warm.RootHash, f.must(restoreExpiryCheckpoint(t, f, endorsed), h).RootHash, "legacy H may be ordered after F+24")

	bad := freeze
	bad.Epoch = 2
	_, err = f.exec(prep, f.block(prep, 12, 1_020, [][]byte{bad.Bytes(), block.Payload.HandoffRecords[1]}))
	require.ErrorIs(t, err, storage.ErrHandoffRecord)
	jump := f.block(prep, 12, 1_020, [][]byte{bad.Bytes(), block.Payload.HandoffRecords[1]})
	jump.Epoch = 2
	_, err = f.exec(restoreExpiryCheckpoint(t, f, prep), jump)
	require.ErrorIs(t, err, storage.ErrNetworkProfile)
	head := expiryCheckpoint(t, endorsed)
	head.Block.Epoch = 2
	_, err = storage.NewRootBlock(head, crypto.SHA256, f.orch, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrNetworkProfile)

	// The original carrier committed the schedule into E. Its fresh successor control selects N for E's first Prepare.
	require.Equal(t, vrschema.ActLatched, rootState(t, warm).Schedule[0].State)
	body, _, v5, v6, ok := storage.VRRetainedForTest(endorsed)
	require.True(t, ok)
	id := string(late.NextBodyID)
	retained := vxRetained{body: map[string][]byte{id: body}, v5: map[string][]byte{id: v5}, v6: map[string][]byte{id: v6}}
	require.NoError(t, storage.InstallCommittedForTest(retained, f.orch, warm, late))
	first, err := parts.activate(t, warm, late, retained)
	require.NoError(t, err)
	require.Equal(t, "idle", first.ShardState.Control.Phase)
	next := evmroot.OrderedHandoffRecord{Network: vxNetwork, Epoch: 2, Kind: "prepare", OrderedRound: first.GetRound() + 1,
		ActivationRound: first.GetRound() + 40, PredecessorBodyID: late.NextBodyID, NextBodyID: bytes.Repeat([]byte{10}, 32),
		FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	proposal := f.block(first, next.OrderedRound, 2_010, [][]byte{next.Bytes()})
	proposal.Epoch, proposal.Qc.VoteInfo.Epoch = 2, 2
	authority := *f.auth
	authority.Pred = late.NextBodyID
	second, err := storage.ExtendForTest(first, proposal, f.orch, &authority, f.candidates, f.svc)
	require.NoError(t, err)
	require.EqualValues(t, vrrules.FreezeCommitExpiryRounds, second.ShardState.Control.CommitDeadlineRounds)

	// A recovery Freeze checkpoint retains the already installed primary's staging rather than staging its own body.
	// Its candidate is deliberately unavailable here. The recovery Abort must preserve everything the Ack still needs.
	recovery := next
	recovery.Kind, recovery.OrderedRound, recovery.FrozenID = "freeze", next.OrderedRound+1, bytes.Repeat([]byte{0x23}, 32)
	endorsedRecovery := *second
	control := *second.ShardState.Control
	control.Phase, control.OrderedRound, control.RecordBytes = "endorsed", recovery.OrderedRound, recovery.Bytes()
	control.CandidateDigest = bytes.Repeat([]byte{0x31}, 32)
	control.CommitExpiryRound = recovery.OrderedRound + vrrules.FreezeCommitExpiryRounds + 1
	endorsedRecovery.ShardState.Control = &control
	expiry := control.CommitExpiryRound
	abort, companion, err := storage.HandoffExpiryAbort(&control, expiry)
	require.NoError(t, err)
	child := func(parent *storage.ExecutedBlock, round uint64, records ...[]byte) *rctypes.BlockData {
		b := f.block(parent, round, 3_000+round, records)
		b.Epoch, b.Qc.VoteInfo.Epoch, b.Qc.VoteInfo.RoundNumber = 2, 2, parent.GetRound()
		return b
	}
	extend := func(parent *storage.ExecutedBlock, block *rctypes.BlockData, verifier storage.IRChangeReqVerifier) *storage.ExecutedBlock {
		out, err := storage.ExtendVerifiedForTest(parent, block, f.orch, &authority, f.candidates, f.svc, verifier)
		require.NoError(t, err)
		return out
	}
	aborted := extend(&endorsedRecovery, child(&endorsedRecovery, expiry, abort, companion), nil)
	require.Empty(t, aborted.ShardState.Records, "a recovery Abort closes no session")
	require.Equal(t, posState(t, second).Pending, posState(t, aborted).Pending)
	require.Equal(t, rootState(t, second).StagedBody, rootState(t, aborted).StagedBody)
	require.Equal(t, rootState(t, second).Schedule, rootState(t, aborted).Schedule)

	t.Run("committee_unavailable", func(t *testing.T) {
		one := extend(aborted, child(aborted, expiry+1), nil)
		two := extend(one, child(one, expiry+3), nil)
		require.Zero(t, two.ShardState.Control.ProtectedBlocks)
		require.Equal(t, posState(t, aborted).Pending, posState(t, two).Pending)
		require.Empty(t, one.ShardState.Records)
		require.Empty(t, two.ShardState.Records)
	})
	t.Run("committee_available", func(t *testing.T) {
		shard := aborted.ShardState.States[vxShard]
		require.NotEqual(t, shard.IR.Epoch, shard.TR.Epoch)
		input := *shard.IR
		input.Epoch, input.RoundNumber = shard.TR.Epoch, shard.TR.Round
		input.PreviousHash, input.Hash, input.BlockHash = shard.IR.Hash, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
		request := &certification.BlockCertificationRequest{PartitionID: vxShard.PartitionID, NodeID: f.members[1].evm, InputRecord: &input}
		require.NoError(t, request.Sign(f.members[1].ek.signer))
		ack := child(aborted, expiry+1)
		ack.Payload.Requests = []*rctypes.IRChangeReq{{Partition: vxShard.PartitionID, CertReason: rctypes.Quorum, Requests: []*certification.BlockCertificationRequest{request}}}
		one := extend(aborted, ack, &expiryAckVerifier{input: &input})
		require.EqualValues(t, 1, one.ShardState.Control.ProtectedBlocks)
		require.Empty(t, posState(t, one).Pending)
		require.Len(t, one.ShardState.Records, 2)
		require.Equal(t, rootrecords.KindAck, one.ShardState.Records[0].Kind)
		require.Equal(t, rootrecords.KindBoundary, one.ShardState.Records[1].Kind)
		require.Equal(t, f.r, rootState(t, one).Acknowledged)
		two := extend(one, child(one, expiry+3), nil)
		require.Zero(t, two.ShardState.Control.ProtectedBlocks)
		require.Empty(t, two.ShardState.Records, "no duplicate Ack or Boundary")
	})
}

type expiryAckVerifier struct{ input *types.InputRecord }

func (v *expiryAckVerifier) VerifyIRChangeReq(_, _ uint64, _ *rctypes.IRChangeReq) (*types.InputRecord, error) {
	return v.input, nil
}
