package storage

import (
	"crypto"
	"crypto/sha256"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/nodeid"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

func TestFreezeFinalityRetainsTheSelectedSubsetAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	makeEvidence := func(block, receipts, support string) FreezeEvidence {
		companion := []byte("companion for " + receipts)
		return FreezeEvidence{Ref: FreezeEvidenceRef{
			Block: sha256.Sum256([]byte(block)), Companion: sha256.Sum256(companion), Body: sha256.Sum256([]byte("same body")),
			Support: sha256.Sum256([]byte(support)), Epoch: 1, Attempt: 2,
		}, Companion: companion, Receipts: []byte(receipts), VR: []byte(support)}
	}
	a := makeEvidence("first proposal", "A B C", "support from A B C")
	b := makeEvidence("second proposal", "B C D", "support from B C D")
	require.NoError(t, db.StageFreezeEvidence(a))
	require.NoError(t, db.StageFreezeEvidence(b))
	conflict := b
	conflict.Receipts = a.Receipts
	require.ErrorIs(t, db.StageFreezeEvidence(conflict), ErrHandoffRecord)
	premature, err := db.HandoffReceipts(a.Ref.Body[:])
	require.NoError(t, err)
	require.Empty(t, premature, "a proposal must not become exportable before finality")
	require.NoError(t, db.Close())

	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	block := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: 11}}
	require.ErrorContains(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{b.Ref}), "root block must have commit QC")
	final, err := db.FinalizedFreeze(a.Ref.Body[:])
	require.NoError(t, err)
	require.Nil(t, final, "the index and root block commit atomically")
	block.CommitQc = &rctypes.QuorumCert{}
	require.NoError(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{b.Ref}))
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		require.Nil(t, meta.Get(a.Ref.stageKey()))
		require.Nil(t, meta.Get(b.Ref.stageKey()))
		require.Equal(t, b.Companion, meta.Get(witnessKey(b.Ref.Companion)))
		return nil
	}))
	require.NoError(t, db.Close())

	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	final, err = db.FinalizedFreeze(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, &b, final)
	// Staging unrelated successor evidence must not hide a retained freeze
	// when the recovery's memory store checks the durable preimage.
	other := sha256.Sum256([]byte("another body"))
	mem := newMemoryStore()
	mem.local = (StagedEvidence{BodyID: other[:], Body: []byte("another body")}).Overlay(db)
	final, err = mem.FinalizedFreeze(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, &b, final)
	got, err := db.HandoffReceipts(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, b.Receipts, got)
	require.NoError(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{b.Ref}))
	require.ErrorIs(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{a.Ref}), ErrHandoffRecord)
	got, err = db.HandoffReceipts(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, b.Receipts, got)
}

func TestCommittedAbortPrunesOnlyClosedFreezeAttempts(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	stage := func(attempt uint64) FreezeEvidenceRef {
		t.Helper()
		exact := []byte{byte(attempt)}
		r := FreezeEvidenceRef{Epoch: 1, Attempt: attempt, Round: 12, Companion: sha256.Sum256(exact), Support: sha256.Sum256(nil)}
		require.NoError(t, db.StageFreezeEvidence(FreezeEvidence{Ref: r, Companion: exact}))
		return r
	}
	aborted, live := stage(0), stage(1)
	block := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: 11}, CommitQc: &rctypes.QuorumCert{},
		ShardState: ShardStates{Control: &handoffstate.ControlState{Epoch: 1, Attempt: 0, Phase: "aborted"}}}
	require.NoError(t, db.CommitBlock(block, nil, nil, nil))
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		require.Nil(t, meta.Get(aborted.stageKey()))
		require.NotNil(t, meta.Get(live.stageKey()))
		return nil
	}))
}

// A leader can order a handoff in every round it leads and withhold the block. Such a block is of no use once a later round is committed, so a root
// keeps the evidence of the rounds after the committed one only.
func TestCommitPrunesTheHandoffsOfPassedRounds(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	for _, c := range []struct {
		control handoffstate.ControlState
		open    uint64
	}{{handoffstate.ControlState{Epoch: 1, Phase: "idle"}, 0}, {handoffstate.ControlState{Epoch: 1, Attempt: 3, Phase: "aborted"}, 4}} {
		var refs []FreezeEvidenceRef
		for round := uint64(10); round <= 12; round++ {
			exact := []byte{byte(round)}
			r := FreezeEvidenceRef{Epoch: 1, Attempt: c.open, Round: round, Companion: sha256.Sum256(exact), Support: sha256.Sum256(nil)}
			require.NoError(t, db.StageFreezeEvidence(FreezeEvidence{Ref: r, Companion: exact}))
			refs = append(refs, r)
		}
		block := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: 11}, CommitQc: &rctypes.QuorumCert{}, ShardState: ShardStates{Control: &c.control}}
		require.NoError(t, db.CommitBlock(block, nil, nil, nil))
		require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
			meta := tx.Bucket(bucketMetadata)
			require.Nil(t, meta.Get(refs[0].stageKey()))
			require.Nil(t, meta.Get(refs[1].stageKey()))
			require.NotNil(t, meta.Get(refs[2].stageKey()))
			return nil
		}))
	}
}

type quorumFreezeRules struct {
	*fakeV3
	body q3format.BodyV3
}

func (quorumFreezeRules) Derived() bool { return true }

func (q quorumFreezeRules) VerifyReceipts(_, _ []byte, raw []byte, attempt uint64, candidate []byte) error {
	rs, err := q3format.DecodeReceipts(raw)
	if err != nil {
		return err
	}
	_, err = q3format.VerifyReadinessQuorum(q.body, q3format.ContextFor(q.body, attempt, [32]byte(candidate)), rs,
		q3format.ReadinessRoster{RootOnly: true})
	return err
}

func TestCompetingSignedFreezeSubsetsFollowTheCommittedBlockPath(t *testing.T) {
	f := newV3Freeze(t)
	var members epochtrust.WeightSet
	for _, m := range f.tb.RootNodes {
		members = append(members, epochtrust.Member{StakingID: m.NodeID, NodeID: m.NodeID, ConsensusKey: m.SigKey, Weight: m.Stake})
	}
	operator, err := handoffstate.D4OperatorCandidateDigest(members)
	require.NoError(t, err)
	f.candidate, f.body.Operator = operator[:], operator
	f.body.Members = f.auth.CurrentRoot()
	f.body.ChangeRecordHash = handoffstate.D4CandidateContextHash(5, f.predec, 0, f.candidate, f.body.EarliestActivation)
	body := q3format.BodyV3{Network: 5, Epoch: 2, EarliestActivation: f.body.EarliestActivation, Members: members, RootThreshold: 3,
		StateSummary: f.body.StateSummary, ChangeRecordHash: f.body.ChangeRecordHash, PredecessorHash: f.body.PredecessorHash,
		Config: q3format.Q3ConfigDerived(5, [32]byte(f.predec))}
	f.rawBody, f.body.ID = body.Encode(), body.Identity()
	f.rules.bodies[string(f.rawBody)] = f.body
	f.auth.v3 = quorumFreezeRules{fakeV3: f.rules, body: body}
	s := profileStore(t)
	installTestFrozenShard(t, s, f.parent)
	shard := types.PartitionShardID{PartitionID: 8, ShardID: (types.ShardID{}).Key()}
	s.tree().Root().ShardState.States[shard].LastCR.UC.UnicitySeal.NetworkID = f.tb.NetworkID
	s.handoffAuth = f.auth
	prepare := f.record()
	prepare.Kind, prepare.FrozenID, prepare.OrderedRound = "prepare", make([]byte, 32), 2
	activation, ok := PrepareActivationRound(prepare.OrderedRound)
	require.True(t, ok)
	prepare.ActivationRound = activation

	signReceipts := func(names ...string) []byte {
		t.Helper()
		ctx := q3format.ContextFor(body, prepare.Attempt, operator)
		var subset []q3format.Receipt
		for _, name := range names {
			r, err := q3format.SignReceipt(ctx, name, f.signers[name])
			require.NoError(t, err)
			subset = append(subset, r)
		}
		raw, err := q3format.EncodeReceipts(subset)
		require.NoError(t, err)
		return raw
	}
	firstSigners := []string{nodeid.Named("old-a"), nodeid.Named("old-b"), nodeid.Named("old-c")}
	prepareProof, err := PrepareCompanion(f.rawBody, f.candidate, nil, signReceipts(firstSigners...))
	require.NoError(t, err)
	parent := addProfileBlock(t, s, prepare.OrderedRound, [][]byte{prepare.Bytes(), prepareProof})

	addFreeze := func(round uint64, names ...string) (*ExecutedBlock, []byte, []byte) {
		t.Helper()
		freeze := f.record()
		freeze.OrderedRound, freeze.ActivationRound = round, prepare.ActivationRound
		co, err := ParseFreezeCompanion(f.companion(t, freeze, firstSigners...))
		require.NoError(t, err)
		raw := signReceipts(names...)
		companion, err := (FreezeV3Authorization{Version: freezeV3Version, Body: f.rawBody, Parent: f.parent, Candidate: f.candidate,
			Receipts: raw, Signatures: co.Signatures}).Bytes()
		require.NoError(t, err)
		b := &rctypes.BlockData{Version: 3, Author: fmt.Sprint("proposer-", round), Round: round, Epoch: 1,
			Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{freeze.Bytes(), companion}},
			Qc:      &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: parent.GetRound(), Epoch: 1, CurrentRootHash: parent.RootHash}}}
		_, err = s.Add(b, nil)
		require.NoError(t, err)
		executed, err := s.Block(round)
		require.NoError(t, err)
		return executed, companion, raw
	}
	first, _, firstReceipts := addFreeze(3, firstSigners...)
	second, companion, receipts := addFreeze(4, nodeid.Named("old-b"), nodeid.Named("old-c"), nodeid.Named("old-d"))
	require.NotEqual(t, firstReceipts, receipts)
	require.NotEqual(t, first.ShardState.Control.FreezeCompanionHash, second.ShardState.Control.FreezeCompanionHash)
	none, err := s.HandoffReceipts(f.body.ID[:])
	require.ErrorIs(t, err, ErrHandoffRecord)
	require.Empty(t, none)

	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 5, ParentRoundNumber: second.GetRound(), Epoch: 1},
		LedgerCommitInfo: &types.UnicitySeal{RootChainRoundNumber: second.GetRound(), Hash: second.RootHash}}
	_, err = commitChildless(s.tree(), qc, true)
	require.NoError(t, err)
	_, err = s.Block(first.GetRound())
	require.Error(t, err, "the abandoned proposal was pruned")
	h := f.record()
	h.Kind, h.OrderedRound, h.SuccessorTRHash = "commit", 5, testFrozenTR(t)
	h.ActivationRound, ok = CommitActivationRound(prepare.ActivationRound, h.OrderedRound)
	require.True(t, ok)
	// The successor keeps the shard's assignment under a new root interval.
	configs, err := s.orchestration.ShardConfigs(h.OrderedRound)
	require.NoError(t, err)
	anchor, err := NewRequestAnchor(configs[shard], crypto.SHA256, h.Epoch, h.PredecessorBodyID, fxVersion)
	require.NoError(t, err)
	continuation := continuationOf(t, anchor, body.Epoch, h.NextBodyID, h.ActivationRound)
	chain, err := NewRequestChain(h.Network, anchor, continuation)
	require.NoError(t, err)
	s.SetSuccessorRequestHistory(&fakeSuccessorRequests{network: h.Network, chain: chain})
	terminal := addProfileBlock(t, s, 5, [][]byte{h.Bytes()})
	require.Equal(t, second.ShardState.Control.FreezeCompanionHash, terminal.ShardState.Control.FreezeCompanionHash)
	got, err := s.HandoffReceipts(f.body.ID[:])
	require.NoError(t, err)
	require.Equal(t, receipts, got)
	db := s.storage.(BoltDB)
	path := db.db.Path()
	require.NoError(t, db.Close())
	reopened, err := NewBoltStorage(path, WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, reopened.Close()) })
	e, err := reopened.FinalizedFreeze(f.body.ID[:])
	require.NoError(t, err)
	require.NotNil(t, e)
	hash, err := second.BlockData.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, [32]byte(hash), e.Ref.Block)
	require.Equal(t, companion, e.Companion)
	require.Equal(t, e.Ref.Companion[:], second.ShardState.Control.FreezeCompanionHash)
	got, err = reopened.HandoffReceipts(f.body.ID[:])
	require.NoError(t, err)
	require.Equal(t, receipts, got)
	retained, err := reopened.Witness(e.Ref.Companion)
	require.NoError(t, err)
	require.Equal(t, companion, retained)

	recovered := profileStore(t)
	require.NoError(t, recovered.StoreWitness(retained))
	got, err = recovered.CommittedFreezeReceipts(second.ShardState.Control, f.record())
	require.NoError(t, err)
	require.Equal(t, receipts, got, "a checkpoint can authenticate the exact witness without a local Freeze index")
}

func TestFreezeFinalityIndexesAllAttemptsBeforePruning(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	stage := func(attempt uint64) FreezeEvidence {
		t.Helper()
		companion := []byte{byte(attempt)}
		e := FreezeEvidence{Ref: FreezeEvidenceRef{Epoch: 1, Attempt: attempt, Round: 12,
			Body: sha256.Sum256([]byte{0, byte(attempt)}), Companion: sha256.Sum256(companion), Support: sha256.Sum256(nil)}, Companion: companion}
		require.NoError(t, db.StageFreezeEvidence(e))
		return e
	}
	older, newer, future := stage(2), stage(3), stage(4)
	block := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: 11}, CommitQc: &rctypes.QuorumCert{},
		ShardState: ShardStates{Control: &handoffstate.ControlState{Epoch: 1, Attempt: 3, Phase: "endorsed"}}}
	refs := []FreezeEvidenceRef{newer.Ref, older.Ref}
	for range 2 {
		require.NoError(t, db.CommitBlockWithFreezes(block, nil, nil, nil, refs))
		for _, want := range []FreezeEvidence{older, newer} {
			got, err := db.FinalizedFreeze(want.Ref.Body[:])
			require.NoError(t, err)
			require.Equal(t, &want, got)
		}
	}
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		require.Nil(t, meta.Get(older.Ref.stageKey()))
		require.Nil(t, meta.Get(newer.Ref.stageKey()))
		require.NotNil(t, meta.Get(future.Ref.stageKey()))
		return nil
	}))
}
