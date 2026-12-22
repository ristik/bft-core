package consensus

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// The tests run the safety module on the store a root runs it on: the frontier proxy over a real bolt file. The proxy forwards the one-write
// decision; without the forward, the decision, its rounds and the last vote would be three transactions again.
func (r *decisionRig) proxied() (*SafetyModule, storage.BoltDB, *frontierPersistentStore) {
	r.closeDB()
	db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
	require.NoError(r.t, err)
	r.db = &db
	r.t.Cleanup(r.closeDB)
	sampler := &frontierSampler{}
	sampler.eligible.Store(true)
	proxy := &frontierPersistentStore{PersistentStore: db, sampler: sampler, reader: db}
	return r.module(proxy, r.signer, r.scheme2()), db, proxy
}

func lastWriteTx(t *testing.T, db storage.BoltDB) uint64 {
	t.Helper()
	id, err := db.LastWriteTx()
	require.NoError(t, err)
	return id
}

// A vote and a timeout each cost one bolt transaction from signing to stored-before-send: the decision, the rounds it raises and the last
// vote are written together, and the root's StoreLastVote of the same message writes nothing again.
func TestAVoteIsOneBoltTransactionThroughTheFrontierProxy(t *testing.T) {
	r := newDecisionRig(t)
	m, db, proxy := r.proxied()

	before := lastWriteTx(t, db)
	v, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
	require.NoError(t, err)
	require.NoError(t, proxy.WriteVote(v), "castVote stores the vote before it sends it")
	require.Equal(t, before+1, lastWriteTx(t, db), "one transaction per vote")
	require.EqualValues(t, 4, mustRound(t, db.GetHighestQcRound))
	require.EqualValues(t, 5, mustRound(t, db.GetHighestVotedRound))
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, v, last)

	_, hqc := r.nonCommittingBlock(8)
	tmo := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: hqc.Timeout.HighQc}, "node1", hqc)
	before = lastWriteTx(t, db)
	require.NoError(t, m.SignTimeout(tmo, hqc))
	require.NoError(t, proxy.WriteVote(tmo), "sendTimeoutVote stores the timeout before it sends it")
	require.Equal(t, before+1, lastWriteTx(t, db), "one transaction per timeout")
	require.EqualValues(t, 8, mustRound(t, db.GetHighestVotedRound))

	// the timeout a restart resends is decoded from the record: stored again, it is still the recorded bytes and writes nothing
	recorded, err := m.RecordedTimeout(1, 8)
	require.NoError(t, err)
	before = lastWriteTx(t, db)
	require.NoError(t, proxy.WriteVote(recorded))
	require.Equal(t, before, lastWriteTx(t, db))
}

// commitCrash is the real one-write decision with a crash on either side of its transaction.
type commitCrash struct {
	storage.BoltDB
	before, after bool
}

func (c *commitCrash) RecordSignedDecisionWithRounds(kind storage.DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) ([]byte, error) {
	if c.before {
		return nil, errCrash
	}
	recorded, err := c.BoltDB.RecordSignedDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound)
	if err != nil {
		return nil, err
	}
	if c.after {
		return nil, errCrash
	}
	return recorded, nil
}

// A crash at each point of a vote: before the transaction nothing is recorded and nothing left; after it, all of it is on disk (decision,
// rounds and last vote) and a restart sends exactly the recorded vote and never another statement; after the vote is returned and before
// the root stores it, the last vote is already the vote.
func TestOneWriteVoteCrashAtEachPoint(t *testing.T) {
	for _, point := range []string{"before the transaction", "after the commit", "before the vote is stored"} {
		t.Run(point, func(t *testing.T) {
			r := newDecisionRig(t)
			r.closeDB()
			db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
			require.NoError(t, err)
			r.db = &db
			genesisVoted := mustRound(t, db.GetHighestVotedRound)
			store := &commitCrash{BoltDB: db, before: point == "before the transaction", after: point == "after the commit"}
			m := r.module(store, r.signer, r.scheme2())
			v, err := m.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			if point == "before the vote is stored" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errCrash)
				require.Nil(t, v, "nothing is returned that is not on disk")
			}
			r.closeDB()

			restarted, db2 := r.open(r.signer, r.scheme2())
			if point == "before the transaction" {
				d, err := db2.Decision(storage.DecisionVote, 1, 5)
				require.NoError(t, err)
				require.Nil(t, d)
				require.Equal(t, genesisVoted, mustRound(t, db2.GetHighestVotedRound), "no round was raised")
				last, err := db2.ReadLastVote()
				require.NoError(t, err)
				require.Nil(t, last)
				_, err = restarted.MakeVote(r.committingBlock(5), hash32(2), nil, nil)
				require.NoError(t, err, "nothing was released, so another statement is still the node's first")
				return
			}
			require.EqualValues(t, 4, mustRound(t, db2.GetHighestQcRound), "the rounds are on disk with the decision")
			require.EqualValues(t, 5, mustRound(t, db2.GetHighestVotedRound))
			_, recorded, err := db2.SignedDecision(storage.DecisionVote, 1, 5)
			require.NoError(t, err)
			last, err := db2.ReadLastVote()
			require.NoError(t, err)
			lastBytes, err := types.Cbor.Marshal(last)
			require.NoError(t, err)
			require.Equal(t, recorded, lastBytes, "the last vote is the recorded vote")

			_, err = restarted.MakeVote(r.committingBlock(5), hash32(2), nil, nil)
			require.ErrorIs(t, err, storage.ErrDecisionConflict, "never a second statement")
			again, err := restarted.MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.NoError(t, err)
			againBytes, err := types.Cbor.Marshal(again)
			require.NoError(t, err)
			require.Equal(t, recorded, againBytes, "the retry is the recorded vote byte for byte")
			before := lastWriteTx(t, db2)
			require.NoError(t, db2.WriteVote(again))
			require.Equal(t, before, lastWriteTx(t, db2), "and is already the stored last vote")
		})
	}
}

// The same points for a timeout: a restart finds the recorded timeout, its voted round and its last vote together.
func TestOneWriteTimeoutCrashAtEachPoint(t *testing.T) {
	for _, point := range []string{"before the transaction", "after the commit", "before the timeout is stored"} {
		t.Run(point, func(t *testing.T) {
			r := newDecisionRig(t)
			r.closeDB()
			db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
			require.NoError(t, err)
			r.db = &db
			genesisVoted := mustRound(t, db.GetHighestVotedRound)
			store := &commitCrash{BoltDB: db, before: point == "before the transaction", after: point == "after the commit"}
			m := r.module(store, r.signer, r.scheme2())
			_, hqc := r.nonCommittingBlock(8)
			msg := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 8, HighQc: hqc.Timeout.HighQc}, "node1", hqc)
			err = m.SignTimeout(msg, hqc)
			if point == "before the timeout is stored" {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, errCrash)
				require.Nil(t, msg.Signature, "nothing signed is returned that is not on disk")
			}
			r.closeDB()

			restarted, db2 := r.open(r.signer, r.scheme2())
			recorded, err := restarted.RecordedTimeout(1, 8)
			require.NoError(t, err)
			last, err := db2.ReadLastVote()
			require.NoError(t, err)
			if point == "before the transaction" {
				require.Nil(t, recorded)
				require.Nil(t, last)
				require.Equal(t, genesisVoted, mustRound(t, db2.GetHighestVotedRound))
				return
			}
			require.NotNil(t, recorded)
			require.EqualValues(t, 8, mustRound(t, db2.GetHighestVotedRound))
			require.Equal(t, recorded, last, "the last vote is the recorded timeout")
		})
	}
}

// A checkpoint-started root's safety store writes the journal first: the safety module must not take the root store's one-write path with
// it, which would leave the journal behind. Its own type has no such method (the root store is a named field, not embedded); it records the
// journal's transaction first and only then uses the root store's one write for the root store's half (RecordSignedDecisionMarked).
func TestTheCustodyStoreDoesNotTakeTheRootStoresOneWrite(t *testing.T) {
	var s SafetyStorage = &custodySafetyStore{}
	_, ok := s.(RoundsDecisionStorage)
	require.False(t, ok)
}
