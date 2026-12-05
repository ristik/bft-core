package storage

import (
	"bytes"
	"crypto"
	"math"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

type authorizedFixture struct {
	store       *BlockStore
	signers     map[string]abcrypto.Signer
	body        trust.TrustBaseBodyV2
	predecessor []byte
	frozen      []byte
	operator    []byte // the operator candidate of the body's members: what a root-only body commits (#1381 review)
	trHash      []byte // the frozen shard's technical record: what a root-only H commits (#1381 review)
}

func newAuthorizedFixture(t *testing.T) authorizedFixture {
	t.Helper()
	return newAuthorizedFixtureWith(t, "")
}

// newAuthorizedFixtureWith is the fixture whose next committee has the given node ID, or the first old member's when it is empty.
func newAuthorizedFixtureWith(t *testing.T, next string) authorizedFixture {
	t.Helper()
	s := profileStore(t)
	installTestFrozenShard(t, s, bytes.Repeat([]byte{5}, 32))
	signers := make(map[string]abcrypto.Signer)
	for _, id := range []string{nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"), nodeid.Named("old-d")} {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		signers[id] = signer
	}
	tb := testtrustbase.NewTrustBaseFromSigners(t, signers).(*types.RootTrustBaseV1)
	require.NoError(t, s.ConfigureHandoffAuthority(tb))
	predecessor, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	link, err := trust.FirstV2PredecessorHash(trust.V1Anchor{Version: 1, NetworkID: 5, Epoch: 1, HashIncludingSigs: predecessor})
	require.NoError(t, err)
	members := trust.WeightSet{{StakingID: "next-stake", NodeID: tb.RootNodes[0].NodeID, ConsensusKey: tb.RootNodes[0].SigKey, Weight: 1}}
	if next != "" {
		members[0].NodeID = next
	}
	operator, err := handoffstate.D4OperatorCandidateDigest(members)
	require.NoError(t, err)
	body := trust.TrustBaseBodyV2{Version: 2, NetworkID: 5, Epoch: 2, EarliestActivation: profileActivationRound, Members: members, RootThreshold: 1,
		StateSummary: bytes.Repeat([]byte{3}, 32), ChangeRecordHash: handoffstate.D4CandidateContextHash(5, predecessor, 0, operator[:], profileActivationRound), PredecessorHash: link}
	require.NoError(t, body.Validate())
	id := body.Identity()
	frozen := handoffstate.D4FrozenID(id[:], body.StateSummary, bytes.Repeat([]byte{5}, 32), operator[:], 0, predecessor)
	trHash, err := s.tree().Root().ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}].TR.Hash()
	require.NoError(t, err)
	return authorizedFixture{store: s, signers: signers, body: body, predecessor: predecessor, frozen: frozen, operator: operator[:], trHash: trHash}
}

// A version 2 body is never of protocol revision 4, whose Freeze requires canonical node IDs (#1498): a complete and endorsed version 2 Freeze keeps
// the older chains' rule, a node ID of at most 64 bytes (#1511 final review B1).
func TestAV2FreezeKeepsTheOlderNodeIDRule(t *testing.T) {
	for name, next := range map[string]string{"a peer ID": nodeid.Named("new-a"), "no peer ID": "n1"} {
		t.Run(name, func(t *testing.T) {
			f := newAuthorizedFixtureWith(t, next)
			freeze := f.record("freeze", 3, 0)
			_, err := f.store.handoffAuth.VerifyFreeze(freeze, f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c")))
			require.NoError(t, err)
		})
	}
}

func TestFreezeCompanionSizeBounds(t *testing.T) {
	require.False(t, validFreezeCompanionSize(0))
	require.True(t, validFreezeCompanionSize(1))
	require.True(t, validFreezeCompanionSize(1<<20))
	require.False(t, validFreezeCompanionSize((1<<20)+1))
}

func (f authorizedFixture) record(kind string, round, attempt uint64) handoffstate.OrderedHandoffRecord {
	id := f.body.Identity()
	tr := make([]byte, 32)
	if kind == "commit" {
		tr = bytes.Clone(f.trHash)
	}
	frozen := make([]byte, 32)
	if kind == "freeze" || kind == "commit" {
		frozen = f.frozen
	}
	return handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: attempt, OrderedRound: round,
		ActivationRound: profileActivationRound, PredecessorBodyID: f.predecessor, NextBodyID: id[:], FrozenID: frozen,
		SuccessorTRHash: tr, Kind: kind}
}

func (f authorizedFixture) companion(t *testing.T, r handoffstate.OrderedHandoffRecord, names ...string) []byte {
	t.Helper()
	message, err := EndorsementBytes(r)
	require.NoError(t, err)
	sigs := make(map[string]hex.Bytes)
	for _, name := range names {
		sig, err := f.signers[name].SignBytes(message)
		require.NoError(t, err)
		sigs[name] = sig
	}
	encoded, err := (FreezeAuthorization{Version: 1, Body: f.body.Encode(), Parent: bytes.Repeat([]byte{5}, 32), Candidate: bytes.Clone(f.operator), Signatures: sigs}).Bytes()
	require.NoError(t, err)
	return encoded
}

func (f authorizedFixture) abortCompanion(t *testing.T, r handoffstate.OrderedHandoffRecord, names ...string) []byte {
	t.Helper()
	message, err := AbortEndorsementBytes(r)
	require.NoError(t, err)
	sigs := make(map[string]hex.Bytes)
	for _, name := range names {
		sig, err := f.signers[name].SignBytes(message)
		require.NoError(t, err)
		sigs[name] = sig
	}
	encoded, err := (AbortAuthorization{Version: 1, Signatures: sigs}).Bytes()
	require.NoError(t, err)
	return encoded
}

func TestAuthorizedFirstV2HandoffDerivesEpochGenesis(t *testing.T) {
	f := newAuthorizedFixture(t)
	addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
	freeze := f.record("freeze", 3, 0)
	addProfileBlock(t, f.store, 3, [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))})
	retained, err := f.store.HandoffBody(freeze.NextBodyID)
	require.NoError(t, err)
	require.Equal(t, f.body.Encode(), retained)
	commit := f.record("commit", 4, 0)
	h := addProfileBlock(t, f.store, 4, [][]byte{commit.Bytes()})
	v := handoffmodel.VerifiedHandoff{RecordID: commit.ID(), Record: commit, Root: h.RootHash,
		ControlDigest: h.ShardState.Control.Digest(), Epoch: 1, OrderRound: 4, CommitSealRound: 4}
	g, err := handoffmodel.DeriveEpochGenesis(v, f.body)
	require.NoError(t, err)
	require.Equal(t, commit.ActivationRound, g.Start)
	require.EqualValues(t, 2, g.Epoch)
	bad := f.body
	bad.PredecessorHash = bytes.Clone(f.predecessor)
	badV := v
	badID := bad.Identity()
	badV.Record.NextBodyID = badID[:]
	_, err = handoffmodel.DeriveEpochGenesis(badV, bad)
	require.ErrorIs(t, err, handoffmodel.ErrD4Anchor)
}

func TestAbortBlockRejectedAfterCertifiedH(t *testing.T) {
	f := newAuthorizedFixture(t)
	addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
	freeze := f.record("freeze", 3, 0)
	addProfileBlock(t, f.store, 3, [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))})
	commit := f.record("commit", 4, 0)
	committed := addProfileBlock(t, f.store, 4, [][]byte{commit.Bytes()})
	require.Equal(t, "committed", committed.ShardState.Control.Phase)

	abort := f.record("abort", 5, 0)
	companion := f.abortCompanion(t, abort, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))
	block := &rctypes.BlockData{Version: 3, Round: 5, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
		HandoffRecords: [][]byte{abort.Bytes(), companion}}}
	_, err := applyHandoffRecord(committed.ShardState.Control, block.Payload.HandoffRecords[0], 5, 1, block.Round,
		f.store.handoffAuth, block.Payload.HandoffRecords[1])
	require.ErrorIs(t, err, ErrAbortAfterH)
	require.ErrorIs(t, err, ErrHandoffRecord)
}

func TestConfigureHandoffAuthorityRequiresAuthenticCurrentBase(t *testing.T) {
	f := newAuthorizedFixture(t)
	tb := *f.store.handoffAuth.(*v1HandoffAuthority).trust
	tb.Epoch = 2
	require.ErrorIs(t, f.store.ConfigureHandoffAuthority(&tb), ErrHandoffRecord)
	tb.Epoch = 1
	tb.Signatures = nil
	require.ErrorIs(t, f.store.ConfigureHandoffAuthority(&tb), ErrHandoffRecord)
}

func TestVerifiedV2AuthorityUsesBodyIDForNextFreeze(t *testing.T) {
	f := newAuthorizedFixture(t)
	priorID := f.body.Identity()
	prior := trusthistorystore.Record{Epoch: 2, Start: f.body.EarliestActivation, V2: &f.body, BodyID: priorID}
	projected, err := trustactivation.Project(prior)
	require.NoError(t, err)
	require.NoError(t, f.store.ConfigureHandoffV2Authority(projected, prior))
	require.Equal(t, priorID[:], f.store.handoffAuth.Predecessor())

	candidate := bytes.Repeat([]byte{7}, 32)
	parent := bytes.Repeat([]byte{8}, 32)
	prepareRound := prior.Start + 1
	activation := prepareRound + PrepareActivationFloorRounds
	next := trust.TrustBaseBodyV2{Version: 2, NetworkID: 5, Epoch: 3, EarliestActivation: activation,
		Members: f.body.Members, RootThreshold: f.body.RootThreshold,
		StateSummary: bytes.Repeat([]byte{6}, 32), PredecessorHash: priorID[:],
		ChangeRecordHash: handoffstate.D4CandidateContextHash(5, priorID[:], 0, candidate, activation)}
	require.NoError(t, next.Validate())
	nextID := next.Identity()
	r := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 2, Attempt: 0, Kind: "freeze", OrderedRound: prepareRound + 1,
		ActivationRound: activation, PredecessorBodyID: priorID[:], NextBodyID: nextID[:],
		FrozenID:        handoffstate.D4FrozenID(nextID[:], next.StateSummary, parent, candidate, 0, priorID[:]),
		SuccessorTRHash: make([]byte, 32)}
	message, err := EndorsementBytes(r)
	require.NoError(t, err)
	signer := f.signers[next.Members[0].NodeID]
	signature, err := signer.SignBytes(message)
	require.NoError(t, err)
	companion, err := (FreezeAuthorization{Version: 1, Body: next.Encode(), Parent: parent,
		Candidate: candidate, Signatures: map[string]hex.Bytes{next.Members[0].NodeID: signature}}).Bytes()
	require.NoError(t, err)
	_, err = f.store.handoffAuth.VerifyFreeze(r, companion)
	require.NoError(t, err)
	wrong := r
	wrong.PredecessorBodyID = bytes.Repeat([]byte{1}, 32)
	_, err = f.store.handoffAuth.VerifyFreeze(wrong, companion)
	require.ErrorIs(t, err, ErrHandoffRecord)
	prior.BodyID[0] ^= 1
	require.ErrorIs(t, f.store.ConfigureHandoffV2Authority(projected, prior), ErrHandoffRecord)
}

func TestHandoffAuthorizationRejectsUnauthorizedCommit(t *testing.T) {
	t.Run("valid old quorum permits freeze and commit", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		freeze := f.record("freeze", 3, 0)
		addProfileBlock(t, f.store, 3, [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))})
		h := addProfileBlock(t, f.store, 4, [][]byte{f.record("commit", 4, 0).Bytes()})
		require.Equal(t, "committed", h.ShardState.Control.Phase)
	})
	t.Run("no quorum", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		freeze := f.record("freeze", 3, 0)
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
			HandoffRecords: [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"))}},
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("bad next body", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		f.body.PredecessorHash[0] ^= 1
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		freeze := f.record("freeze", 3, 0)
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
			HandoffRecords: [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))}},
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("nonunit next body weight", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		f.body.Members[0].Weight = 2
		f.body.RootThreshold = trust.RootQuorumThreshold(2)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		freeze := f.record("freeze", 3, 0)
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
			HandoffRecords: [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))}},
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("malformed D3 body", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		f.body.RootThreshold++
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		freeze := f.record("freeze", 3, 0)
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
			HandoffRecords: [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))}},
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("forged endorsement signature", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		freeze := f.record("freeze", 3, 0)
		var companion FreezeAuthorization
		require.NoError(t, types.Cbor.Unmarshal(f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"), nodeid.Named("old-d")), &companion))
		companion.Signatures[nodeid.Named("old-a")][0] ^= 1
		bad, err := companion.Bytes()
		require.NoError(t, err)
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
			HandoffRecords: [][]byte{freeze.Bytes(), bad}},
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	for _, tc := range []struct {
		name   string
		change func(*authorizedFixture)
	}{
		{"wrong body identity", nil},
		{"body activation after record", func(f *authorizedFixture) { f.body.EarliestActivation = profileActivationRound + 1 }},
		{"wrong body epoch", func(f *authorizedFixture) { f.body.Epoch = 3 }},
		{"wrong body network", func(f *authorizedFixture) { f.body.NetworkID = 6 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuthorizedFixture(t)
			if tc.change != nil {
				tc.change(&f)
			}
			prepare, freeze := f.record("prepare", 2, 0), f.record("freeze", 3, 0)
			if tc.name == "wrong body identity" {
				prepare.NextBodyID[0] ^= 1
				freeze.NextBodyID[0] ^= 1
			}
			addProfileBlock(t, f.store, 2, [][]byte{prepare.Bytes()})
			parent, err := f.store.Block(2)
			require.NoError(t, err)
			block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
				HandoffRecords: [][]byte{freeze.Bytes(), f.companion(t, freeze, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))}},
				Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
			_, err = f.store.Add(block, nil)
			require.ErrorIs(t, err, ErrHandoffRecord)
		})
	}
	t.Run("wrong predecessor", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		prepare := f.record("prepare", 2, 0)
		prepare.PredecessorBodyID[0] ^= 1
		parent, err := f.store.Block(1)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 2, Epoch: 1, Payload: &rctypes.Payload{Version: 3,
			HandoffRecords: [][]byte{prepare.Bytes()}},
			Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 1, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("commit requires endorsed phase", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		freeze := f.record("freeze", 3, 0)
		control := &handoffstate.ControlState{Network: 5, Epoch: 1, Attempt: 0,
			PredecessorBodyID: f.predecessor, Phase: "frozen", OrderedRound: 3,
			RecordBytes: freeze.Bytes(), PreviousDigest: bytes.Repeat([]byte{1}, 32), FrozenParent: bytes.Repeat([]byte{2}, 32)}
		_, err := applyHandoffRecord(control, f.record("commit", 4, 0).Bytes(), 5, 1, 4, f.store.handoffAuth, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("abort permits next attempt", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		beforeAbort, err := f.store.Block(2)
		require.NoError(t, err)
		wrongAbort := f.record("abort", 3, 0)
		wrongAbort.NextBodyID[0] ^= 1
		invalidAbort := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1,
			Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{wrongAbort.Bytes()}},
			Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: beforeAbort.RootHash}}}
		_, err = f.store.Add(invalidAbort, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
		abort := f.record("abort", 3, 0)
		addProfileBlock(t, f.store, 3, [][]byte{abort.Bytes(), f.abortCompanion(t, abort, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))})
		parent, err := f.store.Block(3)
		require.NoError(t, err)
		skipped := &rctypes.BlockData{Version: 3, Round: 4, Epoch: 1,
			Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{f.record("prepare", 4, 2).Bytes()}},
			Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 3, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(skipped, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
		retry := f.record("prepare", 4, 1)
		retry.ActivationRound = retry.OrderedRound + PrepareActivationFloorRounds
		prepared := addProfileBlock(t, f.store, 4, [][]byte{retry.Bytes()})
		require.Equal(t, "prepared", prepared.ShardState.Control.Phase)
		require.Equal(t, uint64(1), prepared.ShardState.Control.Attempt)
	})
	t.Run("abort proof requires quorum", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		abort := f.record("abort", 3, 0)
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1,
			Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{abort.Bytes(), f.abortCompanion(t, abort, nodeid.Named("old-a"))}},
			Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("abort signature binds attempt", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		abort := f.record("abort", 3, 0)
		wrongAttempt := abort
		wrongAttempt.Attempt++
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1,
			Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{abort.Bytes(), f.abortCompanion(t, wrongAttempt, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))}},
			Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
	t.Run("abort signature binds predecessor", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		addProfileBlock(t, f.store, 2, [][]byte{f.record("prepare", 2, 0).Bytes()})
		abort := f.record("abort", 3, 0)
		wrongPredecessor := abort
		wrongPredecessor.PredecessorBodyID = bytes.Clone(abort.PredecessorBodyID)
		wrongPredecessor.PredecessorBodyID[0] ^= 1
		parent, err := f.store.Block(2)
		require.NoError(t, err)
		block := &rctypes.BlockData{Version: 3, Round: 3, Epoch: 1,
			Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{abort.Bytes(), f.abortCompanion(t, wrongPredecessor, nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c"))}},
			Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 2, Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = f.store.Add(block, nil)
		require.ErrorIs(t, err, ErrHandoffRecord)
	})
}

// ConfigureHandoffAuthority authenticates the genesis trust base through the checked quorum: go-base's own Verify skips
// a signature of a non-member and wraps a stake sum, both of which would otherwise install the base.
func TestConfigureHandoffAuthorityVerifiesThroughTheCheckedQuorum(t *testing.T) {
	clone := func(tb *types.RootTrustBaseV1) *types.RootTrustBaseV1 {
		raw, err := types.Cbor.Marshal(tb)
		require.NoError(t, err)
		var out types.RootTrustBaseV1
		require.NoError(t, types.Cbor.Unmarshal(raw, &out))
		return &out
	}
	t.Run("an added unknown identity", func(t *testing.T) {
		f := newAuthorizedFixture(t)
		tb := clone(f.store.handoffAuth.(*v1HandoffAuthority).trust)
		stranger, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		require.NoError(t, tb.Sign("stranger", stranger))
		require.NoError(t, tb.Verify(nil), "go-base alone accepts the base carrying the stranger's signature")
		err = profileStore(t).ConfigureHandoffAuthority(tb)
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, quorumweight.ErrUnknownSigner)
	})
	t.Run("a member-weight sum that wraps", func(t *testing.T) {
		var nodes []*types.NodeInfo
		signers := map[string]abcrypto.Signer{}
		for _, id := range []string{"a", "b"} {
			s, err := abcrypto.NewInMemorySecp256K1Signer()
			require.NoError(t, err)
			v, err := s.Verifier()
			require.NoError(t, err)
			pub, err := v.MarshalPublicKey()
			require.NoError(t, err)
			signers[id] = s
			nodes = append(nodes, &types.NodeInfo{NodeID: id, SigKey: pub, Stake: math.MaxUint64 - 1})
		}
		tb := &types.RootTrustBaseV1{Version: 1, NetworkID: 5, Epoch: 1, RootNodes: nodes, QuorumThreshold: 5, Signatures: map[string]hex.Bytes{}}
		for id, s := range signers {
			require.NoError(t, tb.Sign(id, s))
		}
		require.NoError(t, tb.Verify(nil), "go-base wraps the sum and still reaches the threshold")
		err := profileStore(t).ConfigureHandoffAuthority(tb)
		require.ErrorIs(t, err, ErrHandoffRecord)
		require.ErrorIs(t, err, quorumweight.ErrWeightOverflow)
	})
}
