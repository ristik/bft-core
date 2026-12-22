package consensus

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// A checkpoint-started root signs through its journal. Every journal write is a durable transaction (an fsync), and a vote's decision, its
// QC round and its lock certificate are written in one of them, after the signatures and before the vote may leave. The tests run on a real
// journal home and a real bolt root store, both closed and reopened for a restart.

// anchoredRoot is a root store with an installed epoch anchor of epoch 1, as a checkpoint-started root store has; crash fails its decision or
// its rounds write once, after the journal's transaction. The root store's half of a decision is one transaction (RecordSignedDecisionWithRounds):
// "root decision" fails before it, so the root store has none of it, and "root rounds" fails after it, so the root store has all of it and the
// caller is not told. The in-turn writes (a decision of another epoch) fail at the same two points around their decision write.
type anchoredRoot struct {
	storage.BoltDB
	crash string
	epoch uint64 // the installed anchor's epoch; zero is epoch 1
}

func (a *anchoredRoot) ReadEpochAnchorSafety() (*drctypes.EpochAnchor, error) {
	return &drctypes.EpochAnchor{Epoch: max(a.epoch, 1)}, nil
}

func (a *anchoredRoot) fail(point string) error {
	if a.crash == point {
		a.crash = ""
		return errCrash
	}
	return nil
}

func (a *anchoredRoot) RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) ([]byte, error) {
	if err := a.fail("root decision"); err != nil {
		return nil, err
	}
	return a.BoltDB.RecordSignedDecision(kind, epoch, round, statement, message)
}

func (a *anchoredRoot) RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) ([]byte, error) {
	if err := a.fail("root decision"); err != nil {
		return nil, err
	}
	recorded, err := a.BoltDB.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound)
	if err != nil {
		return nil, err
	}
	if err := a.fail("root rounds"); err != nil {
		return nil, err
	}
	return recorded, nil
}

func (a *anchoredRoot) SetHighestQcRound(q, v uint64) error {
	if err := a.fail("root rounds"); err != nil {
		return err
	}
	return a.BoltDB.SetHighestQcRound(q, v)
}

func (a *anchoredRoot) SetHighestVotedRound(v uint64) error {
	if err := a.fail("root rounds"); err != nil {
		return err
	}
	return a.BoltDB.SetHighestVotedRound(v)
}

// ungatedCustodySigner signs through the journal as the custody signer does, without the voting gate the safety module requires of one.
type ungatedCustodySigner struct{ *custodySigner }

type custodyRig struct {
	*decisionRig
	home    string
	binding signerjournal.Binding
	journal *signerjournal.Journal
	root    *anchoredRoot
}

func newCustodyRig(t *testing.T) *custodyRig {
	r := &custodyRig{decisionRig: newDecisionRig(t), home: t.TempDir()}
	_, err := signerjournal.InitHome(r.home)
	require.NoError(t, err)
	r.binding = signerjournal.Binding{Network: 3, Generation: [32]byte{1, 2, 3}, NodeID: "node1"}
	r.journal, err = signerjournal.CreateFirstUse(r.home, r.binding, signerjournal.FirstUse{Statement: []byte("fresh key"), Epoch: 1})
	require.NoError(t, err)
	r.binding.Key = r.journal.PublicKey()
	require.NoError(t, r.journal.SetGate(true, r.binding.Generation))
	t.Cleanup(func() { _ = r.journal.Close() })
	return r
}

// open (re)opens the root store and the journal; the module that comes out has only what both persisted. crash is the root store write that
// fails once.
func (r *custodyRig) open(crash string) *SafetyModule {
	r.t.Helper()
	r.closeDB()
	db, err := storage.NewBoltStorage(filepath.Join(filepath.Dir(r.path), "custody-rc.db"), storage.WithNoSync())
	require.NoError(r.t, err)
	r.db = &db
	r.t.Cleanup(r.closeDB)
	r.root = &anchoredRoot{BoltDB: db, crash: crash}
	// the custody signer, through the journal; its voting gate (tested on its own) is not what these tests are about
	admit := func() (uint64, error) { return 1, nil }
	if crash == "before the journal transaction" {
		// the journal refuses inside its decision, before its one transaction: nothing of the decision is signed or written
		admit = func() (uint64, error) { return 0, errCrash }
	}
	signer := ungatedCustodySigner{&custodySigner{journal: r.journal, admit: admit}}
	r.signer = signer
	return r.module(&custodySafetyStore{root: r.root, journal: r.journal}, signer, r.scheme2())
}

// restart is the crash of the process: the journal and the root store are closed and opened again.
func (r *custodyRig) restart() *SafetyModule {
	r.t.Helper()
	r.closeDB()
	require.NoError(r.t, r.journal.Close())
	var err error
	r.journal, err = signerjournal.Open(r.home, r.binding)
	require.NoError(r.t, err)
	require.NoError(r.t, r.journal.SetGate(true, r.binding.Generation))
	return r.open("")
}

func (r *custodyRig) seq() uint64 {
	r.t.Helper()
	h, err := r.journal.Header()
	require.NoError(r.t, err)
	return h.Seq
}

// A vote is one journal transaction: its signatures, its decision and its marks (the voted round, the QC round and the lock certificate) are
// committed together, with no raw-signature record for either signature of a committing vote. It took three (one per signature and one for
// the decision and marks), and five before that. A timeout is one, where it took two.
func TestCustodyVoteWritesItsDecisionAndMarksInOneJournalTransaction(t *testing.T) {
	r := newCustodyRig(t)
	m := r.open("")
	block := r.committingBlock(5)
	before := r.seq()
	v, err := m.MakeVote(block, hash32(1), nil, nil)
	require.NoError(t, err)
	r.verifyVote(v)
	require.Equal(t, uint64(1), r.seq()-before, "journal transactions for one committing vote")
	marks, err := r.journal.Marks(1)
	require.NoError(t, err)
	require.EqualValues(t, 5, marks.Voted)
	require.EqualValues(t, 4, marks.QCRound)
	require.NotEmpty(t, marks.QC, "the lock certificate is kept with its round")

	_, tc := r.nonCommittingBlock(9)
	tmo := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 9, HighQc: tc.Timeout.HighQc}, "node1", tc)
	before = r.seq()
	require.NoError(t, m.SignTimeout(tmo, tc))
	require.Equal(t, uint64(1), r.seq()-before, "journal transactions for one timeout")
	marks, err = r.journal.Marks(1)
	require.NoError(t, err)
	require.EqualValues(t, 9, marks.Voted)
}

// The journal transaction is atomic: before it commits nothing of the decision is durable, after it the decision, the voted round, the QC
// round and the lock certificate all are. A crash at each point of the vote's writes — before the journal transaction commits (a signature
// fails after the first one was recorded), after it and before the root store's decision, after that and before the root store's rounds,
// after everything and before the vote is sent — and a restart never sign a conflicting vote for the round, or a timeout whose high QC is
// below the lock.
func TestCustodyVoteCrashAtEachWriteNeverSignsAgainstTheRecord(t *testing.T) {
	for _, point := range []string{"before the journal transaction", "root decision", "root rounds", "before the vote is sent"} {
		t.Run(point, func(t *testing.T) {
			r := newCustodyRig(t)
			m := r.open(point)
			_, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			if point == "before the vote is sent" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errCrash, "nothing is released")
			}
			restarted := r.restart()
			if point == "before the journal transaction" {
				// no decision is durable and no mark moved: nothing left the node, so the first decision is still free
				statement, _, err := r.journal.SignedDecision(signerjournal.DecisionVote, 1, 5)
				require.NoError(t, err)
				require.Nil(t, statement)
				marks, err := r.journal.Marks(1)
				require.NoError(t, err)
				require.Zero(t, marks.Voted)
				require.Zero(t, marks.QCRound)
				return
			}
			marks, err := r.journal.Marks(1)
			require.NoError(t, err)
			require.EqualValues(t, 5, marks.Voted, "the decision's round is durable with it")
			require.EqualValues(t, 4, marks.QCRound, "and the QC round")
			require.NotEmpty(t, marks.QC, "and the lock certificate")
			_, err = restarted.MakeVote(r.committingBlock(5), hash32(2), nil, nil)
			require.ErrorIs(t, err, storage.ErrDecisionConflict, "a conflicting vote for the round is never signed")
			again, err := restarted.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.NoError(t, err, "the recorded vote is sent again")
			r.verifyVote(again)
			// a timeout whose high QC is below the lock (round 4) is refused
			info := &drctypes.RoundInfo{Version: 1, RoundNumber: 3, Epoch: 1, ParentRoundNumber: 2, Timestamp: 99, CurrentRootHash: hash32(8)}
			qc3, err := newQuorumCertificate(t, info, nil)
			require.NoError(t, err)
			low := &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{Epoch: 1, Round: 5, HighQc: qc3}}
			tmo := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 6, HighQc: qc3}, "node1", low)
			require.ErrorIs(t, restarted.SignTimeout(tmo, low), ErrHighQcRoundTooLow)
			statement, _, err := r.journal.SignedDecision(signerjournal.DecisionTimeout, 1, 6)
			require.NoError(t, err)
			require.Nil(t, statement, "and nothing is recorded for it")
		})
	}
}

// A timeout's decision and voted round are durable together: before the journal transaction commits nothing is, and after a crash at each
// later point the recorded timeout is what a restart sends, and a timeout of an earlier round is refused.
func TestCustodyTimeoutCrashAtEachWriteReplaysTheRecord(t *testing.T) {
	for _, point := range []string{"before the journal transaction", "root decision", "root rounds", "before the timeout is sent"} {
		t.Run(point, func(t *testing.T) {
			r := newCustodyRig(t)
			m := r.open(point)
			_, tc := r.nonCommittingBlock(8)
			tmo := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: tc.Timeout.HighQc}, "node1", tc)
			err := m.SignTimeout(tmo, tc)
			if point == "before the timeout is sent" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errCrash)
				require.Nil(t, tmo.Signature, "nothing is released")
			}
			restarted := r.restart()
			marks, err := r.journal.Marks(1)
			require.NoError(t, err)
			if point == "before the journal transaction" {
				// nothing is durable and no mark moved: the restart signs the round's first timeout
				require.Zero(t, marks.Voted)
				recorded, err := restarted.RecordedTimeout(1, 8)
				require.NoError(t, err)
				require.Nil(t, recorded)
				again := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: tc.Timeout.HighQc}, "node1", tc)
				require.NoError(t, restarted.SignTimeout(again, tc))
				return
			}
			require.EqualValues(t, 8, marks.Voted)
			recorded, err := restarted.RecordedTimeout(1, 8)
			require.NoError(t, err)
			require.NotNil(t, recorded, "the recorded timeout is what the restart sends")
			_, earlier := r.nonCommittingBlock(7)
			old := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 7, HighQc: earlier.Timeout.HighQc}, "node1", earlier)
			require.Error(t, restarted.SignTimeout(old, earlier), "a timeout of an earlier round is refused")
		})
	}
}

// The root store's marks are bound to the epoch of its own safety record: a genesis-epoch mark is never relabelled as a mark of the journal's anchored
// epoch. Two stores of different epochs are a read that is refused -- the caller stays fenced -- and not a contradiction to record (#1611).
func TestCustodyDoesNotRelabelAGenesisMark(t *testing.T) {
	r := newCustodyRig(t)
	r.open("")
	require.NoError(t, r.root.SetHighestVotedRound(41)) // a mark of the root store's genesis epoch
	custody := &custodySafetyStore{root: r.root, journal: r.journal}
	state, err := custody.PeekSigningState()
	require.NoError(t, err)
	require.EqualValues(t, 1, state.Epoch)
	require.EqualValues(t, 41, state.HighestVotedRound)
	for _, audit := range []bool{false, true} {
		summary, err := custody.PeekSigningSummary(audit)
		require.NoError(t, err)
		if audit {
			require.Equal(t, state.HighestVotedRound, summary.CheckedRound)
			summary.CheckedRound = 0
		}
		require.Equal(t, state, summary)
	}

	r.root.epoch = 2 // the journal is anchored in epoch 2, the root store's safety record is still of the genesis epoch
	_, err = custody.PeekSigningState()
	require.Error(t, err)
	require.NotErrorIs(t, err, storage.ErrCorruptSigningState)
	for _, audit := range []bool{false, true} {
		_, err := custody.PeekSigningSummary(audit)
		require.Error(t, err)
		require.NotErrorIs(t, err, storage.ErrCorruptSigningState)
	}
	cm := &ConsensusManager{safety: &SafetyModule{peerID: "node1", storage: custody}}
	require.ErrorIs(t, cm.CheckSigningContinuity(), ErrSigningUnavailable, "the start stays fenced and reads again")
}

func TestCustodyRepairsJournalDecisionAfterRestart(t *testing.T) {
	for _, path := range []string{"marked", "decide"} {
		t.Run(path, func(t *testing.T) {
			r := newCustodyRig(t)
			store := r.open("root decision").storage.(*custodySafetyStore)
			in := r.decisionVote(t, 1, 5)
			decide := func() ([]byte, error) {
				return store.decideVote(func() error { return nil }, func() (uint64, error) { return 1, nil }, in)
			}
			_, err := decide()
			require.ErrorIs(t, err, errCrash)
			require.NoError(t, r.root.SetHighestQcRound(6, 7))
			store = r.restart().storage.(*custodySafetyStore)
			if path == "marked" {
				store.root = &frontierPersistentStore{PersistentStore: r.root, sampler: &frontierSampler{}, reader: r.root}
			}
			statement, message, err := r.journal.SignedDecision(signerjournal.DecisionVote, 1, 5)
			require.NoError(t, err)
			require.NotEmpty(t, message)
			local, err := r.root.Decision(storage.DecisionVote, 1, 5)
			require.NoError(t, err)
			require.Nil(t, local)
			before := lastWriteTx(t, r.root.BoltDB)
			var got []byte
			if path == "marked" {
				got, err = store.RecordSignedDecisionMarked(storage.DecisionVote, 1, 5, statement, []byte("retry"), DecisionMarks{Voted: 5, QCRound: 4})
			} else {
				got, err = decide()
			}
			require.NoError(t, err)
			require.Equal(t, message, got)
			require.Equal(t, before+1, lastWriteTx(t, r.root.BoltDB))
			local, recorded, err := r.root.SignedDecision(storage.DecisionVote, 1, 5)
			require.NoError(t, err)
			require.Equal(t, statement, local)
			require.Equal(t, message, recorded)
			require.EqualValues(t, 7, mustRound(t, r.root.GetHighestVotedRound))
			require.EqualValues(t, 6, mustRound(t, r.root.GetHighestQcRound))
			last, err := r.root.ReadLastVote()
			require.NoError(t, err)
			require.Equal(t, message, mustMarshal(t, last))
		})
	}
}

func TestCustodyMirrorRequiresJournalEntryAndRefusesLocalConflict(t *testing.T) {
	r := newCustodyRig(t)
	store := r.open("").storage.(*custodySafetyStore)
	before := lastWriteTx(t, r.root.BoltDB)
	require.ErrorIs(t, r.root.MirrorJournalDecision(r.journal, storage.DecisionVote, 1, 5, 4, 5), storage.ErrEmptyDecision)
	require.Equal(t, before, lastWriteTx(t, r.root.BoltDB))

	_, err := r.journal.RecordSignedDecision(signerjournal.DecisionVote, 1, 5, []byte("journal"), []byte("recorded"))
	require.NoError(t, err)
	_, err = r.root.RecordSignedDecision(storage.DecisionVote, 1, 5, []byte("local"), []byte("first"))
	require.NoError(t, err)
	before = lastWriteTx(t, r.root.BoltDB)
	got, err := store.RecordSignedDecisionMarked(storage.DecisionVote, 1, 5, []byte("journal"), []byte("retry"), DecisionMarks{Voted: 5, QCRound: 4})
	require.ErrorIs(t, err, storage.ErrDecisionConflict)
	require.Nil(t, got)
	require.Equal(t, before, lastWriteTx(t, r.root.BoltDB))
}
