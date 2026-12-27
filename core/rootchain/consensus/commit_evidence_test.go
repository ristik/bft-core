package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-go-base/types"
)

// dbEvidence is a root's handoff evidence over its own database, as the block store holds it.
type dbEvidence struct{ db storage.BoltDB }

func (d dbEvidence) HandoffEvidenceNeed(c *handoffstate.ControlState) (storage.EvidenceNeed, error) {
	return storage.EvidenceNeedIn(d.db, c)
}
func (d dbEvidence) RetainStagedEvidence(e storage.StagedEvidence) error {
	return storage.RetainEvidenceIn(d.db, e)
}

// committedHandoff is a member's executed state at the committing vote: the committed record, and the successor body from its database.
type committedHandoff struct {
	record handoffstate.OrderedHandoffRecord
	db     storage.BoltDB
}

func (c committedHandoff) HandoffCommittedAt(uint64, uint64, []byte) (handoffstate.OrderedHandoffRecord, bool, error) {
	return c.record, true, nil
}
func (c committedHandoff) FinalHandoff(*drctypes.BlockData) (handoffstate.OrderedHandoffRecord, bool, error) {
	return c.record, true, nil
}
func (c committedHandoff) HandoffBody(id []byte) ([]byte, error) { return c.db.HandoffBody(id) }

func boltDB(t *testing.T, name string) storage.BoltDB {
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), name+".db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// #1381 review: a cold quorum (three of four roots recovered past the Freeze, holding neither the successor body nor the candidate) cannot
// make the committing vote of H: the successor trust-base entry is derived from the body. Once the one root holding the body is reachable,
// each cold root fetches it by the authenticated body id, checks and retains it, and the three cold roots alone make the committing votes,
// their certificate verifies and satisfies the executed-state binding, and the endorsed entry finalizes in the permanent store.
func TestColdQuorumFinalizesTheSuccessorEntryAfterRefill(t *testing.T) {
	chain := utbchain.New(t, 1)
	cfg := votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 5, UTB: true, Genesis: chain.Pin(t)}
	var nodes []*types.NodeInfo
	var members trust.WeightSet
	for _, m := range chain.Members {
		nodes = append(nodes, &types.NodeInfo{NodeID: m.ID, SigKey: m.Key, Stake: 1})
		members = append(members, trust.Member{StakingID: m.ID, NodeID: m.ID, ConsensusKey: m.Key, Weight: 1})
	}
	tbs, err := trustbase.NewTrustBaseStore(memorydb.New(), logger.New(t))
	require.NoError(t, err)
	tb, err := types.NewTrustBase(5, nodes, types.WithEpoch(1), types.WithEpochStart(1))
	require.NoError(t, err)
	for _, m := range chain.Members {
		require.NoError(t, tb.Sign(m.ID, m.Signer))
	}
	require.NoError(t, tbs.Store(tb))
	require.NoError(t, tbs.ActivateSigning(1, cfg))
	finalized := chain.Store(t, 1)
	previous := finalized.Entry

	body := trust.TrustBaseBodyV2{Version: trust.TrustBaseVersion, NetworkID: 5, Epoch: 2, EarliestActivation: 50, Members: members, RootThreshold: 3,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), ChangeRecordHash: bytes.Repeat([]byte{0x33}, 32), PredecessorHash: bytes.Repeat([]byte{5}, 32)}
	id := body.Identity()
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4, ActivationRound: 120, PredecessorBodyID: bytes.Repeat([]byte{1}, 32),
		NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: bytes.Repeat([]byte{3}, 32), Kind: "commit"}
	control := &handoffstate.ControlState{Network: 5, Epoch: 1, PredecessorBodyID: record.PredecessorBodyID, Attempt: 0, Phase: "committed", OrderedRound: 4,
		RecordBytes: record.Bytes(), PreviousDigest: bytes.Repeat([]byte{9}, 32), FrozenParent: bytes.Repeat([]byte{7}, 32)}

	warm := boltDB(t, "warm")
	require.NoError(t, warm.StoreHandoffBody(id[:], body.Encode()))
	cold := []storage.BoltDB{boltDB(t, "a"), boltDB(t, "b"), boltDB(t, "c")}

	executed := CommittedBlockInfo{Epoch: 1, RootHash: bytes.Repeat([]byte{7}, 32), Timestamp: 4242}
	vote := func(i int) (*abdrc.VoteMsg, error) {
		m := chain.Members[i]
		db := boltDB(t, "safety-"+m.ID)
		sm, err := NewSafetyModule(5, m.ID, m.Signer, db, WithDomainBoundSigning(tbs, func(uint64) (CommittedBlockInfo, error) { return executed, nil }),
			WithUTB(UTBSuccessor{State: committedHandoff{record: record, db: cold[i]}, Previous: previous}.Entry))
		require.NoError(t, err)
		info := &drctypes.RoundInfo{Version: 1, RoundNumber: 4, Epoch: 1, ParentRoundNumber: 3, Timestamp: 99, CurrentRootHash: executed.RootHash}
		qc, err := newQuorumCertificate(t, info, nil)
		require.NoError(t, err)
		return sm.MakeVote(&drctypes.BlockData{Round: 5, Epoch: 1, Timestamp: 5000, Qc: qc}, bytes.Repeat([]byte{1}, 32), nil, nil)
	}
	safety := func(i int) *SafetyModule {
		m := chain.Members[i]
		sm, err := NewSafetyModule(5, m.ID, m.Signer, boltDB(t, "ready-"+m.ID), WithDomainBoundSigning(tbs, func(uint64) (CommittedBlockInfo, error) { return executed, nil }),
			WithUTB(UTBSuccessor{State: committedHandoff{record: record, db: cold[i]}, Previous: previous}.Entry))
		require.NoError(t, err)
		return sm
	}
	info := &drctypes.RoundInfo{Version: 1, RoundNumber: 4, Epoch: 1, ParentRoundNumber: 3, Timestamp: 99, CurrentRootHash: executed.RootHash}
	readyQC, err := newQuorumCertificate(t, info, nil)
	require.NoError(t, err)
	committing := &drctypes.BlockData{Round: 5, Epoch: 1, Timestamp: 5000, Qc: readyQC}
	for i := range cold {
		_, err := vote(i)
		require.ErrorIs(t, err, ErrNotSafeToVote, "a cold root cannot derive the successor entry: no committing vote")
		// what a recovered root checks before it admits the proposal it votes on (voteAfterRecovery), writing nothing
		require.ErrorIs(t, safety(i).CommittingEntryReady(committing), ErrNotSafeToVote)
	}

	x := &ConsensusManager{log: slog.Default()}
	holder := testPeer(t)
	peers := func() []peer.ID { return []peer.ID{holder} }
	reachable := false
	x.witnesses = func(_ context.Context, hash [32]byte, _ []peer.ID, maxBytes int) ([]byte, error) {
		if !reachable {
			return nil, errors.New("no root holding it is reachable")
		}
		require.Equal(t, storage.MaxCandidateBytes, maxBytes)
		raw, err := warm.HandoffBody(hash[:])
		if err != nil || len(raw) == 0 {
			return nil, errors.New("not held")
		}
		return raw, nil
	}
	for _, db := range cold {
		require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()), storage.ErrAssignmentEvidence)
		raw, err := db.HandoffBody(id[:])
		require.NoError(t, err)
		require.Empty(t, raw)
	}
	reachable = true
	var votes []*abdrc.VoteMsg
	for i, db := range cold {
		require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()))
		require.NoError(t, safety(i).CommittingEntryReady(committing), "the holder returned: the committing vote can be made")
		v, err := vote(i)
		require.NoError(t, err, "after the refill the cold root makes the committing vote")
		require.NotNil(t, v.UTB)
		votes = append(votes, v)
	}

	q, err := tbs.GetByEpoch(1)
	require.NoError(t, err)
	reg := NewVoteRegister()
	var qc *drctypes.QuorumCert
	for _, v := range votes {
		qc, err = reg.InsertVote(v, q)
		require.NoError(t, err)
	}
	require.NotNil(t, qc, "the cold quorum alone certifies the committing round")
	require.NotNil(t, qc.UTB)
	require.NoError(t, qc.VerifyWith(tbs))
	binding := storage.NewUTBBinding(tbs.SigningConfig, UTBSuccessor{State: committedHandoff{record: record, db: cold[0]}, Previous: previous}.Entry)
	require.NoError(t, binding(qc), "the certificate carries the entry the cold root's executed state implies")
	require.NoError(t, appendUTB(finalized, qc.UTB))
	require.EqualValues(t, 2, finalized.Tip().Epoch, "the successor entry is finalized")
}

// #1381: fetchHandoffEvidence asks for exactly what the need lacks, checks it against the authenticated body id and digest, and retains
// nothing itself; ensureHandoffEvidence retains what it checked. Bytes of another digest, an unreachable holder or no fetcher leave the need
// open (ErrAssignmentEvidence).
func TestFetchHandoffEvidence(t *testing.T) {
	x, _, author, other := witnessFixture(t)
	peers := func() []peer.ID { return []peer.ID{author, other} }
	members := trust.WeightSet{{StakingID: "s", NodeID: "n", ConsensusKey: bytes.Repeat([]byte{2}, 33), Weight: 1}}
	body := trust.TrustBaseBodyV2{Version: trust.TrustBaseVersion, NetworkID: 5, Epoch: 2, EarliestActivation: 50, Members: members, RootThreshold: 1,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), ChangeRecordHash: bytes.Repeat([]byte{0x33}, 32), PredecessorHash: bytes.Repeat([]byte{5}, 32)}
	id := body.Identity()
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: 3, ActivationRound: 50, PredecessorBodyID: bytes.Repeat([]byte{1}, 32),
		NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: make([]byte, 32), Kind: "freeze"}
	control := &handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", RecordBytes: record.Bytes()}
	db := boltDB(t, "evidence")

	// no fetcher: the need stays open
	require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()), storage.ErrAssignmentEvidence)

	var asked [][32]byte
	serve := func(data []byte) {
		x.witnesses = func(_ context.Context, h [32]byte, p []peer.ID, _ int) ([]byte, error) {
			asked = append(asked, h)
			require.Len(t, p, 1, "one peer at a time")
			require.Contains(t, []peer.ID{author, other}, p[0])
			return data, nil
		}
	}
	serve([]byte("another body"))
	require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()), storage.ErrAssignmentEvidence)
	raw, err := db.HandoffBody(id[:])
	require.NoError(t, err)
	require.Empty(t, raw, "nothing retained")

	need, err := storage.EvidenceNeedIn(db, control)
	require.NoError(t, err)
	serve(body.Encode())
	staged, err := x.fetchHandoffEvidence(context.Background(), need, peers, x.witnessFetchBudget())
	require.NoError(t, err)
	require.Equal(t, body.Encode(), staged.Body)
	raw, err = db.HandoffBody(id[:])
	require.NoError(t, err)
	require.Empty(t, raw, "fetching alone retains nothing")
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()))
	raw, err = db.HandoffBody(id[:])
	require.NoError(t, err)
	require.Equal(t, body.Encode(), raw)
	n := len(asked)
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()))
	require.Len(t, asked, n, "held now: nothing is fetched again")
	require.Equal(t, [32]byte(id), asked[n-1])

	// an assignment-bearing control also needs the candidate of its digest
	digest := sha256.Sum256([]byte("not a candidate"))
	withCandidate := *control
	withCandidate.CandidateDigest = digest[:]
	serve([]byte("other bytes"))
	require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, &withCandidate, peers, x.witnessFetchBudget()), storage.ErrAssignmentEvidence)
	serve([]byte("not a candidate")) // the digest authenticates the bytes; whether they decode is the executor's to judge at H
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, &withCandidate, peers, x.witnessFetchBudget()))
	held, err := db.HandoffCandidate(id[:])
	require.NoError(t, err)
	require.Equal(t, []byte("not a candidate"), held)

	// root-only and non-handoff controls need nothing
	x.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { t.Fatal("fetched"); return nil, nil }
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers, x.witnessFetchBudget()))
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, &handoffstate.ControlState{Phase: "idle"}, peers, x.witnessFetchBudget()))
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, nil, peers, x.witnessFetchBudget()))
}

// #1381 review: a silent first peer spends at most one attempt, and a holder whose transfer needs more than half of the budget (but less than
// all of it) still completes it: the first position rotates per hash, and the first peer may use the whole budget. With equal shares per
// attempt the holder was cut off on every attempt.
func TestEvidenceFetchGivesEveryPeerAFullBudgetTurn(t *testing.T) {
	x, _, silent, holder := witnessFixture(t)
	const budget = 200 * time.Millisecond
	data := []byte("the evidence")
	hash := sha256.Sum256(data)
	var asked []peer.ID
	x.witnesses = func(ctx context.Context, h [32]byte, p []peer.ID, _ int) ([]byte, error) {
		require.Len(t, p, 1)
		asked = append(asked, p[0])
		if p[0] == silent {
			<-ctx.Done() // holds the stream to the deadline
			return nil, ctx.Err()
		}
		select { // the holder's transfer takes 70% of the budget
		case <-time.After(budget * 7 / 10):
			return data, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	// each attempt lists the peers as a voter does for the proposal at hand, its author first, and the author changes between attempts
	// (#1381 review): the rotation runs over a stable order, so the holder is first, with the whole budget, within two attempts whichever
	// peer authored which proposal
	for name, lists := range map[string][][]peer.ID{
		"the silent peer authors the first proposal": {{silent, holder}, {holder, silent}},
		"the holder authors the first proposal":      {{holder, silent}, {silent, holder}},
		"the same author both times":                 {{silent, holder}, {silent, holder}},
	} {
		t.Run(name, func(t *testing.T) {
			x.evidenceTurns, asked = nil, nil
			var got []byte
			attempts := 0
			for attempts < len(lists) && got == nil {
				ctx, cancel := context.WithTimeout(context.Background(), budget)
				got, _ = x.fetchFromPeers(ctx, hash, lists[attempts])
				cancel()
				attempts++
			}
			require.Equal(t, data, got, "the holder completes within as many attempts as there are peers")
			require.Equal(t, holder, asked[len(asked)-1], "the holder was asked first in its attempt, with the whole budget")
			if asked[0] == silent {
				require.Equal(t, 2, attempts, "the silent peer spent one attempt")
			}
		})
	}
	// an attempt with no time left asks nobody and does not advance the rotation
	x.evidenceTurns, asked = nil, nil
	expired, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := x.fetchFromPeers(expired, hash, []peer.ID{silent, holder})
	require.Error(t, err)
	require.Empty(t, asked)
	require.Zero(t, x.evidenceTurns[hash])
}

// #1381 review: a cold root needs the successor body and the candidate, each fitting one budget but not both together. The first attempt gets
// the body only; it is kept in memory by its hash (nothing durable, nothing bound to a body id), so the second attempt asks for the candidate
// alone, with the whole budget, and stages both. The body is fetched once.
func TestEvidenceFetchKeepsWhatAnAttemptGot(t *testing.T) {
	x, _, holder, _ := witnessFixture(t)
	x.params = &Parameters{LocalTimeout: 400 * time.Millisecond} // a budget of 200ms
	body, id := evidenceBody(t)
	candidate := []byte("the bound candidate")
	digest := sha256.Sum256(candidate)
	need := storage.EvidenceNeed{BodyID: id[:], NeedBody: true, Digest: digest[:]}
	fetched := map[[32]byte]int{}
	x.witnesses = func(ctx context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		fetched[h]++
		select { // each transfer takes 60% of the budget
		case <-time.After(120 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		switch h {
		case id:
			return body.Encode(), nil
		case digest:
			return candidate, nil
		}
		return nil, errors.New("not held")
	}
	peers := func() []peer.ID { return []peer.ID{holder} }
	first, err := x.fetchHandoffEvidence(context.Background(), need, peers, x.witnessFetchBudget())
	require.ErrorIs(t, err, storage.ErrAssignmentEvidence, "premise: one budget holds the body only")
	require.Equal(t, body.Encode(), first.Body)
	require.Empty(t, first.Candidate)

	second, err := x.fetchHandoffEvidence(context.Background(), need, peers, x.witnessFetchBudget())
	require.NoError(t, err)
	require.Equal(t, body.Encode(), second.Body)
	require.Equal(t, candidate, second.Candidate)
	require.Equal(t, 1, fetched[id], "the body was not fetched again")
	require.Equal(t, 2, fetched[digest])
}

// #1381 review: a recovery head's evidence is promoted before the head replaces this root's, and only if it can be: a failed write refuses the
// recovery with the old head kept and nothing latched, and the next recovery promotes and installs. Fetched evidence that conflicts with what the
// node database holds is not staged in place of the durable value, and the durable value stays.
func TestRecoveryEvidenceIsPromotedBeforeTheHeadIsReplaced(t *testing.T) {
	cms, _ := createConsensusManagers(t, 2, nil)
	cm, peer := cms[0], cms[1]
	cm.frontier = &frontierSampler{}
	state, err := peer.blockStore().GetState()
	require.NoError(t, err)
	genesisQC := state.CommittedHead.Qc

	id := bytes.Repeat([]byte{0x61}, 32)
	evidence := storage.StagedEvidence{BodyID: id, Body: []byte("the successor body")}
	cm.stageEvidence = func(context.Context, *drctypes.BlockData, *handoffstate.ControlState) storage.StagedEvidence {
		return evidence
	}
	failures := 1
	var promoted []storage.StagedEvidence
	cm.retainEvidence = func(e storage.StagedEvidence) error {
		if failures > 0 {
			failures--
			return errors.New("disk full")
		}
		promoted = append(promoted, e)
		return cm.blockStore().RetainStagedEvidence(e)
	}

	before := cm.blockStore()
	_, err = cm.recovery.Set(genesisQC)
	require.NoError(t, err)
	err = cm.onStateResponse(context.Background(), state)
	require.ErrorContains(t, err, "disk full")
	require.Same(t, before, cm.blockStore(), "the old head is kept: nothing replaced")
	require.True(t, cm.recovery.InRecovery(), "the root stays in recovery and asks again")
	require.False(t, cm.frontier.faulted.Load(), "a failed promotion latches nothing")

	require.NoError(t, cm.onStateResponse(context.Background(), state))
	require.False(t, cm.recovery.InRecovery())
	require.Equal(t, []storage.StagedEvidence{evidence}, promoted)
	raw, err := cm.blockStore().HandoffBody(id)
	require.NoError(t, err)
	require.Equal(t, evidence.Body, raw, "promoted before the head was replaced")

	// a fetched body conflicting with the durable one: dropped, the durable value is what is staged and kept
	conflicting := storage.StagedEvidence{BodyID: id, Body: []byte("another body")}
	cm.stageEvidence = func(context.Context, *drctypes.BlockData, *handoffstate.ControlState) storage.StagedEvidence {
		return conflicting
	}
	require.ErrorIs(t, conflicting.ConflictsWith(cm.blockStore().GetDB()), storage.ErrAssignmentHistory)
	require.True(t, cm.checkedEvidence(context.Background(), cm.stageEvidence(context.Background(), state.CommittedHead.Block, state.CommittedHead.Control)).Empty(), "the conflicting evidence is neither staged nor promoted")
	cm.stageEvidence = func(context.Context, *drctypes.BlockData, *handoffstate.ControlState) storage.StagedEvidence {
		return evidence
	}
	require.Equal(t, evidence, cm.checkedEvidence(context.Background(), cm.stageEvidence(context.Background(), state.CommittedHead.Block, state.CommittedHead.Control)), "evidence equal to the durable value is no conflict")
	raw, err = cm.blockStore().HandoffBody(id)
	require.NoError(t, err)
	require.Equal(t, evidence.Body, raw)
}
