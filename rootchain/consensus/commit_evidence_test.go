package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"path/filepath"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/votesig"
)

// dbEvidence is a root's handoff evidence over its own database, as the block store holds it.
type dbEvidence struct{ db storage.BoltDB }

func (d dbEvidence) HandoffEvidenceNeed(c *evmroot.ControlState) (storage.EvidenceNeed, error) {
	return storage.EvidenceNeedIn(d.db, c)
}
func (d dbEvidence) RetainStagedEvidence(e storage.StagedEvidence) error {
	return storage.RetainEvidenceIn(d.db, e)
}

// committedHandoff is a member's executed state at the committing vote: the committed record, and the successor body from its database.
type committedHandoff struct {
	record evmroot.OrderedHandoffRecord
	db     storage.BoltDB
}

func (c committedHandoff) HandoffCommittedAt(uint64, uint64, []byte) (evmroot.OrderedHandoffRecord, bool, error) {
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
	var members evmroot.WeightSet
	for _, m := range chain.Members {
		nodes = append(nodes, &types.NodeInfo{NodeID: m.ID, SigKey: m.Key, Stake: 1})
		members = append(members, evmroot.Member{StakingID: m.ID, NodeID: m.ID, ConsensusKey: m.Key, Weight: 1})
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

	body := evmroot.TrustBaseBodyV2{Version: evmroot.TrustBaseVersion, NetworkID: 5, Epoch: 2, EarliestActivation: 50, Members: members, RootThreshold: 3,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), ChangeRecordHash: bytes.Repeat([]byte{0x33}, 32), PredecessorHash: bytes.Repeat([]byte{5}, 32)}
	id := body.Identity()
	record := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 4, ActivationRound: 120, PredecessorBodyID: bytes.Repeat([]byte{1}, 32),
		NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: bytes.Repeat([]byte{3}, 32), Kind: "commit"}
	control := &evmroot.ControlState{Network: 5, Epoch: 1, PredecessorBodyID: record.PredecessorBodyID, Attempt: 0, Phase: "committed", OrderedRound: 4,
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
	for i := range cold {
		_, err := vote(i)
		require.ErrorIs(t, err, ErrNotSafeToVote, "a cold root cannot derive the successor entry: no committing vote")
	}

	x := &ConsensusManager{log: slog.Default()}
	peers := func() []peer.ID { return nil }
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
		require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers), storage.ErrAssignmentEvidence)
		raw, err := db.HandoffBody(id[:])
		require.NoError(t, err)
		require.Empty(t, raw)
	}
	reachable = true
	var votes []*abdrc.VoteMsg
	for i, db := range cold {
		require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers))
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
	require.NoError(t, utbRetentionFor(finalized)(qc))
	require.EqualValues(t, 2, finalized.Tip().Epoch, "the successor entry is finalized")
}

// #1381: fetchHandoffEvidence asks for exactly what the need lacks, checks it against the authenticated body id and digest, and retains
// nothing itself; ensureHandoffEvidence retains what it checked. Bytes of another digest, an unreachable holder or no fetcher leave the need
// open (ErrAssignmentEvidence).
func TestFetchHandoffEvidence(t *testing.T) {
	x, _, author, other := witnessFixture(t)
	peers := func() []peer.ID { return []peer.ID{author, other} }
	members := evmroot.WeightSet{{StakingID: "s", NodeID: "n", ConsensusKey: bytes.Repeat([]byte{2}, 33), Weight: 1}}
	body := evmroot.TrustBaseBodyV2{Version: evmroot.TrustBaseVersion, NetworkID: 5, Epoch: 2, EarliestActivation: 50, Members: members, RootThreshold: 1,
		StateSummary: bytes.Repeat([]byte{0x22}, 32), ChangeRecordHash: bytes.Repeat([]byte{0x33}, 32), PredecessorHash: bytes.Repeat([]byte{5}, 32)}
	id := body.Identity()
	record := evmroot.OrderedHandoffRecord{Network: 5, Epoch: 1, OrderedRound: 3, ActivationRound: 50, PredecessorBodyID: bytes.Repeat([]byte{1}, 32),
		NextBodyID: id[:], FrozenID: bytes.Repeat([]byte{2}, 32), SuccessorTRHash: make([]byte, 32), Kind: "freeze"}
	control := &evmroot.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", RecordBytes: record.Bytes()}
	db := boltDB(t, "evidence")

	// no fetcher: the need stays open
	require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers), storage.ErrAssignmentEvidence)

	var asked [][32]byte
	serve := func(data []byte) {
		x.witnesses = func(_ context.Context, h [32]byte, p []peer.ID, _ int) ([]byte, error) {
			asked = append(asked, h)
			require.Equal(t, []peer.ID{author, other}, p)
			return data, nil
		}
	}
	serve([]byte("another body"))
	require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers), storage.ErrAssignmentEvidence)
	raw, err := db.HandoffBody(id[:])
	require.NoError(t, err)
	require.Empty(t, raw, "nothing retained")

	need, err := storage.EvidenceNeedIn(db, control)
	require.NoError(t, err)
	serve(body.Encode())
	staged, err := x.fetchHandoffEvidence(context.Background(), need, peers)
	require.NoError(t, err)
	require.Equal(t, body.Encode(), staged.Body)
	raw, err = db.HandoffBody(id[:])
	require.NoError(t, err)
	require.Empty(t, raw, "fetching alone retains nothing")
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers))
	raw, err = db.HandoffBody(id[:])
	require.NoError(t, err)
	require.Equal(t, body.Encode(), raw)
	n := len(asked)
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers))
	require.Len(t, asked, n, "held now: nothing is fetched again")
	require.Equal(t, [32]byte(id), asked[n-1])

	// an assignment-bearing control also needs the candidate of its digest
	digest := sha256.Sum256([]byte("not a candidate"))
	withCandidate := *control
	withCandidate.CandidateDigest = digest[:]
	serve([]byte("other bytes"))
	require.ErrorIs(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, &withCandidate, peers), storage.ErrAssignmentEvidence)
	serve([]byte("not a candidate")) // the digest authenticates the bytes; whether they decode is the executor's to judge at H
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, &withCandidate, peers))
	held, err := db.HandoffCandidate(id[:])
	require.NoError(t, err)
	require.Equal(t, []byte("not a candidate"), held)

	// root-only and non-handoff controls need nothing
	x.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) { t.Fatal("fetched"); return nil, nil }
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, control, peers))
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, &evmroot.ControlState{Phase: "idle"}, peers))
	require.NoError(t, x.ensureHandoffEvidence(context.Background(), dbEvidence{db}, nil, peers))
}
