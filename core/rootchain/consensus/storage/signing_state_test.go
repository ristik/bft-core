package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// PeekSigningState is what a start compares a certificate with: the anchor's epoch and mark, the legacy mark of a store without an anchor, and the
// message the store kept beside them.
func TestPeekSigningStateReadsTheAnchorTheMarkAndTheKeptVote(t *testing.T) {
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	state, err := db.PeekSigningState()
	require.NoError(t, err)
	require.EqualValues(t, 1, state.Epoch, "a store that installed no successor anchor signs in the genesis epoch")
	require.Equal(t, rctypes.GenesisRootRound, state.HighestVotedRound)
	require.Nil(t, state.LastVote)
	require.Equal(t, Unknown, state.LastVoteKind)

	vote := &abdrc.VoteMsg{VoteInfo: &rctypes.RoundInfo{Version: 1, Epoch: 1, RoundNumber: 7}, Author: "node1"}
	require.NoError(t, db.WriteVote(vote))
	state, err = db.PeekSigningState()
	require.NoError(t, err)
	require.Equal(t, VoteMsg, state.LastVoteKind)
	var kept abdrc.VoteMsg
	require.NoError(t, types.Cbor.Unmarshal(state.LastVote, &kept))
	require.Equal(t, "node1", kept.Author)
	require.EqualValues(t, 7, kept.VoteInfo.RoundNumber)
}

// A mark is bound to the epoch of its anchor: a store with an anchor orders certificates of that epoch and of no other.
func TestMarkOfIsBoundToTheEpochOfItsAnchor(t *testing.T) {
	anchored := SigningState{Epoch: 3, HighestVotedRound: 41}
	mark, comparable := anchored.MarkOf(3)
	require.True(t, comparable)
	require.EqualValues(t, 41, mark)
	_, comparable = anchored.MarkOf(2)
	require.False(t, comparable, "a certificate of another epoch is not ordered against this mark")
	_, comparable = anchored.MarkOf(4)
	require.False(t, comparable)

	// a store that installed no anchor is bound to the genesis epoch, and to it alone (#1611)
	genesis := SigningState{Epoch: 1, HighestVotedRound: 41}
	mark, comparable = genesis.MarkOf(1)
	require.True(t, comparable)
	require.EqualValues(t, 41, mark)
	for _, other := range []uint64{2, 9} {
		_, comparable = genesis.MarkOf(other)
		require.False(t, comparable, "the genesis epoch's mark is not ordered against epoch %d", other)
	}
	_, comparable = SigningState{HighestVotedRound: 41}.MarkOf(0)
	require.False(t, comparable, "a state that names no epoch orders nothing")
}

// The signing database is bound to its signing conflict record once, and never to another one.
func TestTheSigningConflictRecordBindingIsWrittenOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	id, err := db.SigningStoreID()
	require.NoError(t, err)
	require.Len(t, id, 32, "a split store names its signing database")
	bound, err := db.SigningFaultBinding()
	require.NoError(t, err)
	require.Nil(t, bound)
	require.NoError(t, db.BindSigningFaults([]byte("first")))
	require.NoError(t, db.BindSigningFaults([]byte("first")), "idempotent")
	require.Error(t, db.BindSigningFaults([]byte("second")), "a record a signing state is bound to is never replaced")
	bound, err = db.SigningFaultBinding()
	require.NoError(t, err)
	require.Equal(t, []byte("first"), bound)
	require.Equal(t, signingPath(path)+"-faults.jsonl", SigningFaultsPath(path), "the record is beside the signing database")
}

// A signing state the store read and refused is corrupt, never absent and never a default: an anchor that does not decode, an anchor with no round,
// and a kept message that is not one.
func TestACorruptSigningStateIsReportedNotSubstituted(t *testing.T) {
	newStore := func(t *testing.T) BoltDB {
		t.Helper()
		db, err := NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	put := func(t *testing.T, db BoltDB, key, value []byte) {
		t.Helper()
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Put(key, value) }))
	}

	t.Run("an anchor that does not decode", func(t *testing.T) {
		db := newStore(t)
		put(t, db, keyEpochAnchor, []byte{0xff})
		_, err := db.PeekSigningState()
		require.ErrorIs(t, err, ErrCorruptSigningState)
	})

	t.Run("a mark that cannot be read", func(t *testing.T) {
		db := newStore(t)
		put(t, db, keyHighestVoted, []byte{0x01})
		_, err := db.PeekSigningState()
		require.Error(t, err, "a mark of the wrong width is not a genesis round")
	})

	t.Run("a kept message of an unknown kind", func(t *testing.T) {
		db := newStore(t)
		raw, err := types.Cbor.Marshal(VoteStore{VoteType: 10})
		require.NoError(t, err)
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketVotes).Put(keyVote, raw) }))
		_, err = db.PeekSigningState()
		require.ErrorIs(t, err, ErrCorruptVote)
	})

	t.Run("a kept message that does not decode", func(t *testing.T) {
		db := newStore(t)
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketVotes).Put(keyVote, []byte("foobar")) }))
		_, err := db.PeekSigningState()
		require.ErrorIs(t, err, ErrCorruptVote)
	})
}
