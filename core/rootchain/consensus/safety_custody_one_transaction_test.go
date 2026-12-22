package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// A signer in custody makes a scheme 2 vote or timeout through the journal's one-transaction decision (signerjournal.DecideVote and
// DecideTimeout), except a vote that endorses a successor trust-base entry, which keeps the verified endorsement path.

// lockAfterCheck is the custody store with a direct journal raise of the QC round between the timeout rule's check and the journal's
// transaction, bypassing the store's mutex: only the journal's in-transaction re-check can refuse the timeout.
type lockAfterCheck struct {
	*custodySafetyStore
	qcRound uint64
}

func (s *lockAfterCheck) decideTimeout(check func() error, admit signerjournal.Admit, in signerjournal.TimeoutInput) ([]byte, error) {
	raised := func() error {
		if err := check(); err != nil {
			return err
		}
		return s.journal.Raise(in.Timeout.Timeout.Epoch, 0, s.qcRound, nil)
	}
	return s.custodySafetyStore.decideTimeout(raised, admit, in)
}

func TestACustodyTimeoutBelowALockRaisedAfterItsCheckIsRefusedInTheJournalTransaction(t *testing.T) {
	r := newCustodyRig(t)
	m := r.open("")
	store := m.storage.(*custodySafetyStore)
	_, tc := r.nonCommittingBlock(8) // the timeout's high QC is of round 6
	tmo := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: tc.Timeout.HighQc}, "node1", tc)
	before := r.seq()
	err := r.module(&lockAfterCheck{custodySafetyStore: store, qcRound: 7}, r.signer, r.scheme2()).SignTimeout(tmo, tc)
	require.ErrorIs(t, err, ErrNotSafeToTimeout)
	require.ErrorIs(t, err, ErrHighQcRoundTooLow)
	require.Nil(t, tmo.Signature, "nothing is released")
	require.Equal(t, before+1, r.seq(), "only the raise was written")
	statement, _, err := r.journal.SignedDecision(signerjournal.DecisionTimeout, 1, 8)
	require.NoError(t, err)
	require.Nil(t, statement)
}

// A custody vote that endorses the successor entry keeps the verified endorsement path (its endorsement bytes come from the module's UTB
// source, never from the journal's input); a vote of the same UTB epoch that endorses nothing is one journal transaction in the epoch's
// envelope.
func TestAnEndorsingCustodyVoteKeepsTheVerifiedEndorsementPath(t *testing.T) {
	r := newCustodyRig(t)
	r.cfg.UTB = true
	plain := r.open("")
	m, err := NewSafetyModule(types.NetworkID(r.cfg.Network), "node1", plain.signer, plain.storage,
		WithDomainBoundSigning(r.scheme2(), func(uint64) (CommittedBlockInfo, error) { return r.executed, nil }),
		WithUTB(func(*drctypes.RoundInfo, uint64) ([]byte, error) { return []byte("the successor entry"), nil }))
	require.NoError(t, err)

	before := r.seq()
	v, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
	require.NoError(t, err)
	require.NotNil(t, v.UTB, "the committing vote endorses the successor entry")
	require.Greater(t, r.seq()-before, uint64(1), "through the endorsement path: a record per signature, then the decision")

	block, tc := r.nonCommittingBlock(8)
	before = r.seq()
	v, err = m.MakeVote(block, hash32(1), nil, tc)
	require.NoError(t, err)
	require.Nil(t, v.UTB)
	require.Equal(t, r.cfg.Envelope(), v.Envelope, "in the epoch's envelope")
	require.Equal(t, uint64(1), r.seq()-before, "one journal transaction")
	statement, message, err := r.journal.SignedDecision(signerjournal.DecisionVote, 1, 8)
	require.NoError(t, err)
	require.NotNil(t, statement)
	require.Equal(t, message, mustMarshal(t, v), "the released vote is the recorded one")
}

// The custody path decides a vote by the same rule as the ordinary path and WouldVote: a block extending a TC whose QC is below the local QC
// round is accepted by all three, and a block at or below the voted round is refused by all three.
func TestTheCustodyVoteRuleIsTheOrdinaryVoteRule(t *testing.T) {
	type root struct {
		name string
		m    *SafetyModule
	}
	roots := func(t *testing.T) []root {
		ordinary := newDecisionRig(t)
		om, _ := ordinary.open(ordinary.signer, ordinary.scheme2())
		custody := newCustodyRig(t)
		return []root{{"ordinary", om}, {"custody", custody.open("")}}
	}
	t.Run("a TC-extended block below the local QC round", func(t *testing.T) {
		for _, rt := range roots(t) {
			r := newDecisionRig(t)
			block, tc := r.nonCommittingBlock(8) // QC of round 6, TC of round 7 whose high QC is of round 6
			require.NoError(t, rt.m.storage.SetHighestQcRound(7, 7), rt.name)
			require.NoError(t, rt.m.WouldVote(block, hash32(1), nil, tc), rt.name)
			v, err := rt.m.MakeVote(block, hash32(1), nil, tc)
			require.NoError(t, err, rt.name)
			require.EqualValues(t, 8, v.VoteInfo.RoundNumber, rt.name)
		}
	})
	t.Run("a block at the voted round", func(t *testing.T) {
		for _, rt := range roots(t) {
			r := newDecisionRig(t)
			require.NoError(t, rt.m.storage.SetHighestVotedRound(5), rt.name)
			require.Error(t, rt.m.WouldVote(r.committingBlock(5), hash32(1), nil, nil), rt.name)
			_, err := rt.m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.ErrorIs(t, err, ErrNotSafeToVote, rt.name)
		}
	})
}

// A custody vote raises the marks of the ordinary vote in both stores: the voted round and the parent round, with the block's QC as the
// journal's lock, whatever high QC the vote carries. The root store's half is its one write: the decision, its rounds and the vote as its
// last vote.
func TestACustodyVoteRaisesTheParentAndItsLockInBothStores(t *testing.T) {
	r := newCustodyRig(t)
	m := r.open("")
	block := r.committingBlock(5)
	info := &drctypes.RoundInfo{Version: 1, RoundNumber: 7, Epoch: 1, ParentRoundNumber: 6, Timestamp: 99, CurrentRootHash: hash32(8)}
	high, err := newQuorumCertificate(t, info, nil)
	require.NoError(t, err)
	v, err := m.MakeVote(block, hash32(1), high, nil)
	require.NoError(t, err)
	marks, err := r.journal.Marks(1)
	require.NoError(t, err)
	require.EqualValues(t, 5, marks.Voted)
	require.EqualValues(t, 4, marks.QCRound, "the parent round, not the high QC's 7")
	require.Equal(t, mustMarshal(t, block.Qc), marks.QC)
	require.EqualValues(t, 5, mustRound(t, r.root.GetHighestVotedRound))
	require.EqualValues(t, 4, mustRound(t, r.root.GetHighestQcRound))
	_, root, err := r.root.SignedDecision(storage.DecisionVote, 1, 5)
	require.NoError(t, err)
	require.Equal(t, mustMarshal(t, v), root)
	last, err := r.root.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, root, mustMarshal(t, last))
}

// decisionVote is an unsigned scheme 2 vote of (epoch, round) extending the QC of round-1, as the module builds it.
func (r *custodyRig) decisionVote(t *testing.T, epoch, round uint64) signerjournal.VoteInput {
	t.Helper()
	info := &drctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: epoch, ParentRoundNumber: round - 1, Timestamp: 99, CurrentRootHash: hash32(1)}
	vi := votesig.VoteInfo{Epoch: epoch, Round: round, Parent: round - 1, Timestamp: 99}
	copy(vi.Exec[:], hash32(1))
	vh, err := r.cfg.VoteInfoHash(vi)
	require.NoError(t, err)
	parent := &drctypes.RoundInfo{Version: 1, RoundNumber: round - 1, Epoch: epoch, ParentRoundNumber: round - 2, Timestamp: 99, CurrentRootHash: hash32(1)}
	lock, err := newQuorumCertificate(t, parent, nil)
	require.NoError(t, err)
	vote := &abdrc.VoteMsg{VoteInfo: info, LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: vh[:]}, HighQc: lock, Author: "node1"}
	return signerjournal.VoteInput{Config: r.cfg, Vote: vote, Lock: lock}
}

// The root store's epoch-less marks are those of its safety epoch. A decision of a later epoch (the root store not switched yet) records the
// journal's decision and marks of that epoch and only the decision in the root store; one of an older epoch is refused before it is signed.
func TestACustodyDecisionOfAnotherEpochThanTheRootStores(t *testing.T) {
	ok := func() error { return nil }
	t.Run("later", func(t *testing.T) {
		r := newCustodyRig(t)
		m := r.open("")
		store := m.storage.(*custodySafetyStore)
		voted, qc := mustRound(t, r.root.GetHighestVotedRound), mustRound(t, r.root.GetHighestQcRound)
		_, err := store.decideVote(ok, func() (uint64, error) { return 2, nil }, r.decisionVote(t, 2, 5))
		require.NoError(t, err)
		marks, err := r.journal.Marks(2)
		require.NoError(t, err)
		require.EqualValues(t, 5, marks.Voted, "the journal holds the marks of the vote's epoch")
		statement, _, err := r.root.SignedDecision(storage.DecisionVote, 2, 5)
		require.NoError(t, err)
		require.NotNil(t, statement, "the root store has the decision")
		require.Equal(t, voted, mustRound(t, r.root.GetHighestVotedRound), "and not the rounds: they are its own epoch's")
		require.Equal(t, qc, mustRound(t, r.root.GetHighestQcRound))
	})
	t.Run("older", func(t *testing.T) {
		r := newCustodyRig(t)
		m := r.open("")
		r.root.epoch = 2
		store := m.storage.(*custodySafetyStore)
		before := r.seq()
		_, err := store.decideVote(ok, func() (uint64, error) { return 1, nil }, r.decisionVote(t, 1, 5))
		require.ErrorIs(t, err, errSlotBelowRootEpoch)
		require.Equal(t, before, r.seq(), "refused before the journal signs anything")
	})
}
