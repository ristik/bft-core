package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// Two callers that make the same decision with different attachments (a vote's HighQC; a timeout's HighQC certificate and last TC, which the
// statement does not sign) can both pass the safety checks before either records. The record keeps the first message, and the second caller
// must release that one, byte for byte, never its own. The race is made exact: the second caller's record call first runs the whole first
// call, so both have passed their checks and the first is on disk when the second records.

// recordRace runs first once, at the second caller's first record call, before that call reaches the store.
type recordRace struct {
	first func()
	fired bool
}

func (r *recordRace) before() {
	if !r.fired {
		r.fired = true
		r.first()
	}
}

// racedRounds is a store whose decisions take the root store's one write (the frontier proxy, or the bare bolt store).
type racedRounds struct {
	SafetyStorage
	DecisionStorage
	rounds RoundsDecisionStorage
	race   *recordRace
}

func (s *racedRounds) RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) ([]byte, error) {
	s.race.before()
	return s.rounds.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound)
}

// racedInTurn is a store that offers only the decision record: the safety module writes the decision, then the rounds.
type racedInTurn struct {
	SafetyStorage
	DecisionStorage
	race *recordRace
}

func (s *racedInTurn) RecordSignedDecision(kind storage.DecisionKind, epoch, round uint64, statement, message []byte) ([]byte, error) {
	s.race.before()
	return s.DecisionStorage.RecordSignedDecision(kind, epoch, round, statement, message)
}

// racedMarked is the custody store: the journal's one-transaction decision, then the root store's half. The race runs the first call before
// the second takes the store's mutex.
type racedMarked struct {
	*custodySafetyStore
	race *recordRace
}

func (s *racedMarked) decideVote(check func() error, admit signerjournal.Admit, in signerjournal.VoteInput) ([]byte, error) {
	s.race.before()
	return s.custodySafetyStore.decideVote(check, admit, in)
}

func (s *racedMarked) decideTimeout(check func() error, admit signerjournal.Admit, in signerjournal.TimeoutInput) ([]byte, error) {
	s.race.before()
	return s.custodySafetyStore.decideTimeout(check, admit, in)
}

// raceStore is one store kind under test: the store both callers share, the second caller's view of it with the race, and what it recorded.
type raceStore struct {
	shared   SafetyStorage
	raced    func(*recordRace) SafetyStorage
	lastVote func() (any, error)
}

func raceStores(t *testing.T) map[string]func(*decisionRig) raceStore {
	t.Helper()
	return map[string]func(*decisionRig) raceStore{
		"frontier proxy": func(r *decisionRig) raceStore {
			_, db, proxy := r.proxied()
			return raceStore{shared: proxy, raced: func(race *recordRace) SafetyStorage {
				return &racedRounds{SafetyStorage: proxy, DecisionStorage: proxy, rounds: proxy, race: race}
			}, lastVote: db.ReadLastVote}
		},
		"root store": func(r *decisionRig) raceStore {
			_, db := r.open(r.signer, r.scheme2())
			return raceStore{shared: db, raced: func(race *recordRace) SafetyStorage {
				return &racedRounds{SafetyStorage: db, DecisionStorage: db, rounds: db, race: race}
			}, lastVote: db.ReadLastVote}
		},
		"in turn": func(r *decisionRig) raceStore {
			_, db := r.open(r.signer, r.scheme2())
			plain := &struct {
				storage.BoltDB
				RecordSignedDecisionWithRounds struct{}
			}{BoltDB: db}
			return raceStore{shared: plain, raced: func(race *recordRace) SafetyStorage {
				return &racedInTurn{SafetyStorage: plain, DecisionStorage: plain, race: race}
			}}
		},
	}
}

// otherQC is qc with the same vote info and other certificate bytes: what the statement signs is the same, what the message carries is not.
func otherQC(qc *drctypes.QuorumCert) *drctypes.QuorumCert {
	c := *qc
	c.Signatures = map[string]hex.Bytes{"node9": {9, 9, 9}}
	return &c
}

func otherTC(tc *drctypes.TimeoutCert) *drctypes.TimeoutCert {
	c := *tc
	c.Signatures = map[string]*drctypes.TimeoutVote{"node9": {HqcRound: tc.Timeout.GetHqcRound(), Signature: hex.Bytes{9, 9, 9}}}
	return &c
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := types.Cbor.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestTheSecondCallerOfASameStatementVoteReleasesTheRecordedVote(t *testing.T) {
	for name, open := range raceStores(t) {
		t.Run(name, func(t *testing.T) {
			r := newDecisionRig(t)
			s := open(r)
			block := r.committingBlock(5)
			firstModule := r.module(s.shared, r.signer, r.scheme2())
			var first *abdrc.VoteMsg
			race := &recordRace{first: func() {
				var err error
				first, err = firstModule.MakeVote(block, hash32(1), block.Qc, nil)
				require.NoError(t, err)
			}}
			second, err := r.module(s.raced(race), r.signer, r.scheme2()).MakeVote(block, hash32(1), otherQC(block.Qc), nil)
			require.NoError(t, err)
			require.True(t, race.fired)
			require.NotNil(t, first)

			_, recorded, err := s.shared.(DecisionStorage).SignedDecision(storage.DecisionVote, 1, 5)
			require.NoError(t, err)
			require.Equal(t, recorded, mustMarshal(t, first), "the first caller's vote is the recorded one")
			require.Equal(t, recorded, mustMarshal(t, second), "the second caller releases the recorded vote, byte for byte")
			require.Equal(t, block.Qc, second.HighQc, "with the first caller's HighQC, not its own")
			r.verifyVote(second)
			if s.lastVote != nil {
				last, err := s.lastVote()
				require.NoError(t, err)
				require.Equal(t, recorded, mustMarshal(t, last), "the last vote is the recorded vote")
			}
		})
	}
}

func TestTheSecondCallerOfASameStatementTimeoutReleasesTheRecordedTimeout(t *testing.T) {
	for name, open := range raceStores(t) {
		t.Run(name, func(t *testing.T) {
			r := newDecisionRig(t)
			s := open(r)
			_, tc := r.nonCommittingBlock(8)
			firstMsg := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: tc.Timeout.HighQc}, "node1", tc)
			secondTC := otherTC(tc)
			secondMsg := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: otherQC(tc.Timeout.HighQc)}, "node1", secondTC)
			firstModule := r.module(s.shared, r.signer, r.scheme2())
			race := &recordRace{first: func() { require.NoError(t, firstModule.SignTimeout(firstMsg, tc)) }}
			require.NoError(t, r.module(s.raced(race), r.signer, r.scheme2()).SignTimeout(secondMsg, secondTC))
			require.True(t, race.fired)

			_, recorded, err := s.shared.(DecisionStorage).SignedDecision(storage.DecisionTimeout, 1, 8)
			require.NoError(t, err)
			require.Equal(t, recorded, mustMarshal(t, firstMsg), "the first caller's timeout is the recorded one")
			require.Equal(t, recorded, mustMarshal(t, secondMsg), "the second caller's message is replaced whole by the recorded timeout")
			require.Equal(t, tc, secondMsg.LastTC, "its last TC is the first caller's")
			require.Equal(t, tc.Timeout.HighQc, secondMsg.Timeout.HighQc, "and so is its HighQC certificate")
			if s.lastVote != nil {
				last, err := s.lastVote()
				require.NoError(t, err)
				require.Equal(t, recorded, mustMarshal(t, last), "the last vote is the recorded timeout")
			}
		})
	}
}

// The custody store hands the root store the journal's message. The first caller commits the journal's decision and then fails before the
// root store's transaction (the one-shot "root decision" crash): its message is the journal's and nothing of it is in the root store, and it
// released nothing. The second caller, with a different attachment, gets the journal's message back and must give that one to the root store
// and release it. Given its own message, the root store would record the second caller's attachment as the decision. A second vote is
// refused instead: the custody store checks the vote rule under its mutex, after the first call's journal commit.
func TestTheCustodyStoreReleasesTheJournalsRecordedMessage(t *testing.T) {
	t.Run("vote", func(t *testing.T) {
		r := newCustodyRig(t)
		firstModule := r.open("root decision")
		store := firstModule.storage.(*custodySafetyStore)
		block := r.committingBlock(5)
		race := &recordRace{first: func() {
			v, err := firstModule.MakeVote(block, hash32(1), block.Qc, nil)
			require.ErrorIs(t, err, errCrash, "the first caller's root store write fails")
			require.Nil(t, v, "and it releases nothing")
			r.requireOnlyTheJournalHolds(storage.DecisionVote, 1, 5)
		}}
		// The custody store checks the vote rule under its mutex, after the first call's journal commit: the second call sees the round voted
		// and is refused before it signs. Nothing but the journal's vote can leave, and a retry finds that one (the existing-decision path).
		second, err := r.module(&racedMarked{custodySafetyStore: store, race: race}, r.signer, r.scheme2()).MakeVote(block, hash32(1), otherQC(block.Qc), nil)
		require.ErrorIs(t, err, ErrNotSafeToVote)
		require.Nil(t, second)
		require.True(t, race.fired)
		retried, err := r.module(store, r.signer, r.scheme2()).MakeVote(block, hash32(1), otherQC(block.Qc), nil)
		require.NoError(t, err)
		_, journal, err := r.journal.SignedDecision(signerjournal.DecisionVote, 1, 5)
		require.NoError(t, err)
		require.Equal(t, journal, mustMarshal(t, retried), "a retry releases the journal's vote, byte for byte")
		require.Equal(t, block.Qc, retried.HighQc, "the first caller's")
	})
	t.Run("timeout", func(t *testing.T) {
		r := newCustodyRig(t)
		firstModule := r.open("root decision")
		store := firstModule.storage.(*custodySafetyStore)
		_, tc := r.nonCommittingBlock(8)
		firstMsg := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: tc.Timeout.HighQc}, "node1", tc)
		secondTC := otherTC(tc)
		secondMsg := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: otherQC(tc.Timeout.HighQc)}, "node1", secondTC)
		race := &recordRace{first: func() {
			require.ErrorIs(t, firstModule.SignTimeout(firstMsg, tc), errCrash, "the first caller's root store write fails")
			require.Nil(t, firstMsg.Signature, "and it releases nothing")
			r.requireOnlyTheJournalHolds(storage.DecisionTimeout, 1, 8)
		}}
		require.NoError(t, r.module(&racedMarked{custodySafetyStore: store, race: race}, r.signer, r.scheme2()).SignTimeout(secondMsg, secondTC))
		require.True(t, race.fired)
		journal := r.requireRecorded(storage.DecisionTimeout, 1, 8, mustMarshal(t, secondMsg))
		var winner abdrc.TimeoutMsg
		require.NoError(t, types.Cbor.Unmarshal(journal, &winner))
		require.Equal(t, tc, winner.LastTC, "the journal's timeout is the first caller's")
		require.Equal(t, tc, secondMsg.LastTC, "and the second caller's message is replaced whole by it")
	})
}

// requireOnlyTheJournalHolds checks the journal holds the slot's decision and the root store does not.
func (r *custodyRig) requireOnlyTheJournalHolds(kind storage.DecisionKind, epoch, round uint64) {
	r.t.Helper()
	statement, _, err := r.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	require.NoError(r.t, err)
	require.NotNil(r.t, statement, "the journal committed the first caller's decision")
	statement, _, err = r.root.SignedDecision(kind, epoch, round)
	require.NoError(r.t, err)
	require.Nil(r.t, statement, "the root store's slot is empty")
}

// requireRecorded checks the root store recorded the journal's message, as its decision and as its last vote, and that the second caller
// released it byte for byte. It returns the journal's message.
func (r *custodyRig) requireRecorded(kind storage.DecisionKind, epoch, round uint64, second []byte) []byte {
	r.t.Helper()
	_, journal, err := r.journal.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	require.NoError(r.t, err)
	_, root, err := r.root.SignedDecision(kind, epoch, round)
	require.NoError(r.t, err)
	require.Equal(r.t, journal, root, "the root store records the journal's message")
	last, err := r.root.ReadLastVote()
	require.NoError(r.t, err)
	require.Equal(r.t, journal, mustMarshal(r.t, last), "and keeps it as its last vote")
	require.Equal(r.t, journal, second, "the second caller releases it, byte for byte")
	return journal
}
