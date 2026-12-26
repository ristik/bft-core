package storage_test

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
)

func expirySchedule(epoch uint64, state uint8) []rules.Activation {
	return []rules.Activation{{RuleID: rules.RuleID(vrrules.FreezeCommitExpiryRule), RootEpoch: epoch,
		ReleaseDigest: vrword.Keccak([]byte("release")), State: state}}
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

// recoveryFreeze is the endorsed state of an exact recovery whose Freeze follows prep at round, with the candidate it bound: on a registry chain
// only a recovery has one. Its companion's admission is the base authority's and is tested there.
func (f *vxFixture) recoveryFreeze(prep *storage.ExecutedBlock, round uint64) (*storage.ExecutedBlock, handoffstate.OrderedHandoffRecord, []byte) {
	t := f.t
	t.Helper()
	c := rootregistry.V5Of(f.cand)
	c.Kind, c.PoPs, c.ReplacedAssignment = assignment.KindRecovery, nil, vxReplaced[:]
	raw, err := c.Encode()
	require.NoError(t, err)
	r := f.record("freeze", prep.ShardState.Control.Attempt, round)
	control := *prep.ShardState.Control
	digest := sha256.Sum256(raw)
	control.Phase, control.OrderedRound, control.RecordBytes, control.PreviousDigest = "endorsed", round, r.Bytes(), prep.ShardState.Control.Digest()
	control.CandidateDigest = digest[:]
	if control.CommitDeadlineRounds != 0 {
		control.CommitExpiryRound = round + control.CommitDeadlineRounds + 1
	}
	b := *prep
	data := *prep.BlockData
	data.Round, data.Payload = round, &rctypes.Payload{Version: rctypes.VersionHandoff}
	b.BlockData, b.ShardState.Control = &data, &control
	tree, _, err := b.ShardState.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	b.RootHash = tree.RootHash()
	return &b, r, raw
}

func TestVRExpiryCutoffReplayAndProtectedBlocks(t *testing.T) {
	f := newVXFixture(t)
	f.schedule = expirySchedule(1, rules.ActLatched)
	g := f.genesis()
	const p, fr = uint64(11), uint64(12)
	const last = fr + vrrules.FreezeCommitExpiryRounds
	prep := f.must(g, f.block(g, p, 1_010, [][]byte{f.record("prepare", 0, p).Bytes()}))
	warm, freeze, candidate := f.recoveryFreeze(prep, fr)
	require.EqualValues(t, 24, warm.ShardState.Control.CommitDeadlineRounds)
	require.Equal(t, last+1, warm.ShardState.Control.CommitExpiryRound)
	cold := restoreExpiryCheckpoint(t, f, warm)

	// Four replicas, including independently restored roots, derive an identical Abort after a TC jump.
	// Two roots hold the candidate, and two have none.
	for _, round := range []uint64{last - 1, last} {
		f.candidates[string(freeze.NextBodyID)] = candidate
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
			f.candidates[string(freeze.NextBodyID)] = candidate
		}
		accepted := f.must(parent, ac)
		if i == 0 {
			agreed = accepted.RootHash
		}
		require.Equal(t, agreed, []byte(accepted.RootHash))
		require.Equal(t, "expiry_abort", storage.HandoffTerminalOutcome(accepted.ShardState.Control))
		require.EqualValues(t, 2, accepted.ShardState.Control.ProtectedBlocks)
		require.Empty(t, accepted.ShardState.Records, "the Abort of a recovery closes no result")
		require.False(t, posState(t, accepted).IsResolved(f.r))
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
	f.schedule = expirySchedule(2, rules.ActActive)
	g := f.genesis()
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	endorsed, freeze, candidate := f.recoveryFreeze(prep, 12)
	companion := []byte{0x81, 0x04}
	require.Zero(t, endorsed.ShardState.Control.CommitDeadlineRounds)
	require.Zero(t, endorsed.ShardState.Control.CommitExpiryRound)
	_, _, err := storage.HandoffExpiryAbort(endorsed.ShardState.Control, 38)
	require.ErrorIs(t, err, storage.ErrHandoffExpiryRequired)
	f.candidates[string(freeze.NextBodyID)] = candidate
	commit := freeze
	commit.Kind, commit.OrderedRound = "commit", 38
	commit.SuccessorTRHash, err = storage.ExpectedCommitTRForTest(f.candidates, endorsed.ShardState.Control, commit, endorsed.ShardState.States[vxShard])
	require.NoError(t, err)
	h := f.block(endorsed, 38, 1_030, [][]byte{commit.Bytes()})
	h.Qc.VoteInfo.RoundNumber = 12
	require.Equal(t, f.must(endorsed, h).RootHash, f.must(restoreExpiryCheckpoint(t, f, endorsed), h).RootHash, "legacy H may be ordered after F+24")

	// A legacy endorsed attempt never acquires the expiry semantics, live or restored: an Abort past F+24 goes through the signed-Abort
	// verifier (this fixture's test authority admits any companion; the real verifier's refusal of the expiry companion is
	// TestLegacyEndorsedRefusesExpiryCompanion), leaves no protected interval and reports a signed Abort.
	legacyAbort := freeze
	legacyAbort.Kind, legacyAbort.OrderedRound, legacyAbort.SuccessorTRHash = "abort", 38, make([]byte, 32)
	legacyProof, err := types.Cbor.Marshal([]any{"UNICITY_HANDOFF_EXPIRY_ABORT", uint64(1), freeze.ID()})
	require.NoError(t, err)
	var legacyHash []byte
	for i, parent := range []*storage.ExecutedBlock{endorsed, restoreExpiryCheckpoint(t, f, endorsed)} {
		ab := f.block(parent, 38, 1_030, [][]byte{legacyAbort.Bytes(), legacyProof})
		ab.Qc.VoteInfo.RoundNumber = 12
		aborted := f.must(parent, ab)
		require.Equal(t, "signed_abort", storage.HandoffTerminalOutcome(aborted.ShardState.Control))
		require.Zero(t, aborted.ShardState.Control.ProtectedBlocks, "a legacy Abort opens no protected interval")
		require.Zero(t, aborted.ShardState.Control.CommitExpiryRound)
		if i == 0 {
			legacyHash = aborted.RootHash
		}
		require.Equal(t, legacyHash, []byte(aborted.RootHash))
		// and an ordinary block past F+24 stays valid for it
		ordinary := f.block(parent, 38, 1_030, nil)
		ordinary.Qc.VoteInfo.RoundNumber = 12
		f.must(parent, ordinary)
	}

	// Negative: a Freeze claiming another root epoch than its Prepare is refused in execution, from a restored parent, and at restore.
	bad := freeze
	bad.Epoch = 2
	for _, parent := range []*storage.ExecutedBlock{prep, restoreExpiryCheckpoint(t, f, prep)} {
		_, err = f.exec(parent, f.block(parent, 12, 1_020, [][]byte{bad.Bytes(), companion}))
		require.ErrorIs(t, err, storage.ErrHandoffRecord)
	}
	jump := f.block(prep, 12, 1_020, [][]byte{bad.Bytes(), companion})
	jump.Epoch = 2
	_, err = f.exec(restoreExpiryCheckpoint(t, f, prep), jump)
	require.ErrorIs(t, err, storage.ErrNetworkProfile, "nor can the block carrying it change the root epoch")
	head := expiryCheckpoint(t, endorsed)
	head.Block.Epoch = 2
	_, err = storage.NewRootBlock(head, crypto.SHA256, f.orch, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrNetworkProfile)
	// A checkpoint whose endorsed control holds an epoch-2 Freeze over its epoch-1 Prepare chain, under a matching state root.
	reepoched := func(mutate func(*handoffstate.ControlState)) *abdrc.CommittedBlock {
		control := *endorsed.ShardState.Control
		mutate(&control)
		forged := *endorsed
		forged.ShardState.Control = &control
		tree, _, err := forged.ShardState.UnicityTree(crypto.SHA256)
		require.NoError(t, err)
		forged.RootHash = tree.RootHash()
		return expiryCheckpoint(t, &forged)
	}
	_, err = storage.NewRootBlock(reepoched(func(c *handoffstate.ControlState) { c.RecordBytes = bad.Bytes() }), crypto.SHA256, f.orch, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrControlCheckpoint, "the Freeze record's epoch must be its control's")
	_, err = storage.NewRootBlock(reepoched(func(c *handoffstate.ControlState) { c.RecordBytes, c.Epoch = bad.Bytes(), 2 }), crypto.SHA256, f.orch, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrNetworkProfile, "the control's epoch must be its block's")
	// Neither can a restored checkpoint pair a legacy endorsed Freeze with the new rule after the fact.
	_, err = storage.NewRootBlock(reepoched(func(c *handoffstate.ControlState) {
		c.CommitDeadlineRounds, c.CommitExpiryRound = vrrules.FreezeCommitExpiryRounds, 1
	}), crypto.SHA256, f.orch, storage.ProfileHandoff)
	require.ErrorIs(t, err, storage.ErrControlCheckpoint, "an expiry inconsistent with the Freeze round")

	// The original carrier committed the schedule into E. Its fresh successor control selects N for E's first Prepare.
	f.candidates = vxCandidates{}
	warm, late, retained := parts.committed(t)
	require.Equal(t, rules.ActLatched, rootState(t, warm).Schedule[0].State)
	require.NoError(t, storage.InstallCommittedForTest(retained, f.orch, warm, late))
	first, err := parts.activate(t, warm, late, retained)
	require.NoError(t, err)
	require.Equal(t, "idle", first.ShardState.Control.Phase)
	next := handoffstate.OrderedHandoffRecord{Network: vxNetwork, Epoch: 2, Kind: "prepare", OrderedRound: first.GetRound() + 1,
		ActivationRound: first.GetRound() + 40, PredecessorBodyID: late.NextBodyID, NextBodyID: bytes.Repeat([]byte{10}, 32),
		FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	proposal := f.block(first, next.OrderedRound, 2_010, [][]byte{next.Bytes()})
	proposal.Epoch, proposal.Qc.VoteInfo.Epoch = 2, 2
	authority := *f.auth
	authority.Pred = late.NextBodyID
	second, err := storage.ExtendForTest(first, proposal, f.orch, &authority, f.candidates, f.svc)
	require.NoError(t, err)
	require.EqualValues(t, vrrules.FreezeCommitExpiryRounds, second.ShardState.Control.CommitDeadlineRounds)
	require.Zero(t, second.ShardState.Control.CommitExpiryRound, "the expiry is fixed at Freeze")
	// a root restored at epoch E's first block selects the same rule for the same Prepare
	replayed, err := storage.ExtendForTest(restoreExpiryCheckpoint(t, f, first), proposal, f.orch, &authority, f.candidates, f.svc)
	require.NoError(t, err)
	require.Equal(t, second.RootHash, replayed.RootHash)
	require.Equal(t, second.ShardState.Control.Digest(), replayed.ShardState.Control.Digest())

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

	// The next retry is queued before the first protected turn: a Prepare of attempt+1 is refused on either protected parent, in both cases.
	retry := next
	retry.Attempt = recovery.Attempt + 1
	refusePrepare := func(t *testing.T, parent *storage.ExecutedBlock, round uint64) {
		t.Helper()
		retry.OrderedRound, retry.ActivationRound = round, round+40
		_, err := storage.ExtendVerifiedForTest(parent, child(parent, round, retry.Bytes()), f.orch, &authority, f.candidates, f.svc, nil)
		require.ErrorIs(t, err, storage.ErrHandoffProtected)
	}
	acceptPrepare := func(t *testing.T, parent *storage.ExecutedBlock, round uint64) {
		t.Helper()
		retry.OrderedRound, retry.ActivationRound = round, round+40
		prepared := extend(parent, child(parent, round, retry.Bytes()), nil)
		require.Equal(t, "prepared", prepared.ShardState.Control.Phase)
		require.Equal(t, retry.Attempt, prepared.ShardState.Control.Attempt)
	}
	// What the voter checks at a recovery Freeze (verifyFreezeAssignment, via verifySupersession): the recovery must supersede a primary
	// that is still pending on that parent.
	supersedable := func(parent *storage.ExecutedBlock) error {
		return storage.VerifySupersessionAt(&assignment.Supersession{}, parent.ShardState.States[vxShard], f.orch)
	}
	t.Run("committee_unavailable", func(t *testing.T) {
		refusePrepare(t, aborted, expiry+1)
		one := extend(aborted, child(aborted, expiry+1), nil)
		require.EqualValues(t, 1, one.ShardState.Control.ProtectedBlocks)
		refusePrepare(t, one, expiry+3)
		// a restart after the first turn, then rounds skipped by a TC: the remaining turn survives
		one = restoreExpiryCheckpoint(t, f, one)
		refusePrepare(t, one, expiry+6)
		two := extend(one, child(one, expiry+6), nil)
		require.Zero(t, two.ShardState.Control.ProtectedBlocks)
		require.Equal(t, posState(t, aborted).Pending, posState(t, two).Pending)
		require.Empty(t, one.ShardState.Records)
		require.Empty(t, two.ShardState.Records)
		// the same primary is still pending: its exact recovery is not refused as having nothing to supersede
		require.NotErrorIs(t, supersedable(two), storage.ErrNothingToSupersede)
		acceptPrepare(t, two, expiry+7)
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
		refusePrepare(t, aborted, expiry+1)
		one := extend(aborted, ack, &expiryAckVerifier{input: &input})
		require.EqualValues(t, 1, one.ShardState.Control.ProtectedBlocks)
		refusePrepare(t, one, expiry+3)
		require.Empty(t, posState(t, one).Pending)
		require.Len(t, one.ShardState.Records, 2)
		require.Equal(t, rootrecords.KindAck, one.ShardState.Records[0].Kind)
		require.Equal(t, rootrecords.KindBoundary, one.ShardState.Records[1].Kind)
		require.Equal(t, f.r, rootState(t, one).Acknowledged)
		two := extend(one, child(one, expiry+3), nil)
		require.Zero(t, two.ShardState.Control.ProtectedBlocks)
		require.Empty(t, two.ShardState.Records, "no duplicate Ack or Boundary")
		// the bare Prepare carries no recovery evidence and is valid; a queued stale recovery is refused at its Freeze
		require.ErrorIs(t, supersedable(two), storage.ErrNothingToSupersede)
		acceptPrepare(t, two, expiry+4)
	})
}

type expiryAckVerifier struct{ input *types.InputRecord }

func (v *expiryAckVerifier) VerifyIRChangeReq(_ uint64, _ *storage.ShardInfo, _ *rctypes.IRChangeReq) (*types.InputRecord, error) {
	return v.input, nil
}
