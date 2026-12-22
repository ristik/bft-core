package storage

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func openRoundsDB(t *testing.T) BoltDB {
	t.Helper()
	db, err := NewBoltStorage(filepath.Join(t.TempDir(), "rc.db"), WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func writeTx(t *testing.T, db BoltDB) uint64 {
	t.Helper()
	id, err := db.LastWriteTx()
	require.NoError(t, err)
	return id
}

func testVote(round uint64, author string) (*abdrc.VoteMsg, []byte) {
	v := &abdrc.VoteMsg{VoteInfo: &rctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: 1, ParentRoundNumber: round - 1}, Author: author}
	b, err := types.Cbor.Marshal(v)
	if err != nil {
		panic(err)
	}
	return v, b
}

// A decision, the voting rounds it raises and its message as the last vote are one transaction; the last-vote write of the same message
// that follows it writes nothing.
func TestDecisionWithRoundsIsOneWrite(t *testing.T) {
	db := openRoundsDB(t)
	vote, msg := testVote(5, "a")

	before := writeTx(t, db)
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("s5"), msg, 4, 5)))
	require.Equal(t, before+1, writeTx(t, db), "one transaction")
	require.EqualValues(t, 4, mustRound(t, db.GetHighestQcRound))
	require.EqualValues(t, 5, mustRound(t, db.GetHighestVotedRound))
	statement, recorded, err := db.SignedDecision(DecisionVote, 1, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("s5"), statement)
	require.Equal(t, msg, recorded)
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, vote, last, "the decision's message is the last vote")

	require.NoError(t, db.WriteVote(vote))
	require.Equal(t, before+1, writeTx(t, db), "the same vote stored again is not written again")

	// a timeout is a timeout last vote, and raises only the voted round
	tmo := abdrc.NewTimeoutMsg(&rctypes.Timeout{Epoch: 1, Round: 6}, "a", nil)
	tmoMsg, err := types.Cbor.Marshal(tmo)
	require.NoError(t, err)
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionTimeout, 1, 6, []byte("t6"), tmoMsg, 0, 6)))
	require.Equal(t, before+2, writeTx(t, db))
	require.EqualValues(t, 4, mustRound(t, db.GetHighestQcRound), "a mark never goes down")
	require.EqualValues(t, 6, mustRound(t, db.GetHighestVotedRound))
	last, err = db.ReadLastVote()
	require.NoError(t, err)
	require.IsType(t, &abdrc.TimeoutMsg{}, last)
	require.NoError(t, db.WriteVote(tmo))
	require.Equal(t, before+2, writeTx(t, db))
}

// The skip compares the vote with the recorded decision's bytes, not with a re-encoding of the stored last vote: a vote that is not its
// round's recorded message is written, as is one whose round has no decision, and one whose recorded message is not the stored last vote.
func TestWriteVoteSkipsOnlyTheRecordedDecisionThatIsTheLastVote(t *testing.T) {
	db := openRoundsDB(t)
	_, msg := testVote(5, "a")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("s5"), msg, 4, 5)))

	other, _ := testVote(5, "b") // the same round, other bytes than the recorded message
	before := writeTx(t, db)
	require.NoError(t, db.WriteVote(other))
	require.Equal(t, before+1, writeTx(t, db), "not the recorded message: written")
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, other, last)

	// the recorded message again: the stored last vote is no longer it, so it is written
	recorded := &abdrc.VoteMsg{}
	require.NoError(t, types.Cbor.Unmarshal(msg, recorded))
	require.NoError(t, db.WriteVote(recorded))
	require.Equal(t, before+2, writeTx(t, db))

	undecided, _ := testVote(9, "a") // no decision of round 9 (a legacy epoch records none)
	require.NoError(t, db.WriteVote(undecided))
	require.Equal(t, before+3, writeTx(t, db))
	require.NoError(t, db.WriteVote(undecided))
	require.Equal(t, before+4, writeTx(t, db), "with no decision every last vote is written, as before")
}

// The same statement again keeps its first message, which becomes the last vote; a different statement writes nothing at all.
func TestDecisionWithRoundsIsIdempotentAndExclusive(t *testing.T) {
	db := openRoundsDB(t)
	_, first := testVote(5, "a")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("s5"), first, 4, 5)))
	_, later := testVote(7, "x")
	require.NoError(t, db.WriteVote(&abdrc.VoteMsg{VoteInfo: &rctypes.RoundInfo{Version: 1, RoundNumber: 7, Epoch: 1}, Author: "x"}))

	_, second := testVote(5, "b")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("s5"), second, 4, 5)))
	_, recorded, err := db.SignedDecision(DecisionVote, 1, 5)
	require.NoError(t, err)
	require.Equal(t, first, recorded, "the message first recorded is kept")
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	lastBytes, err := types.Cbor.Marshal(last)
	require.NoError(t, err)
	require.Equal(t, first, lastBytes, "and is the last vote")
	require.NotEqual(t, later, lastBytes)

	before := writeTx(t, db)
	require.ErrorIs(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("other"), second, 9, 9)), ErrDecisionConflict)
	require.Equal(t, before, writeTx(t, db), "a refused statement writes nothing")
	require.EqualValues(t, 4, mustRound(t, db.GetHighestQcRound))
	require.EqualValues(t, 5, mustRound(t, db.GetHighestVotedRound))

	require.ErrorIs(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, nil, second, 5, 6)), ErrEmptyDecision)
	require.ErrorIs(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("s6"), nil, 5, 6)), ErrEmptyDecision)
	require.Equal(t, before, writeTx(t, db))
}

// A failed mark read or last-vote write must leave the entire decision uncommitted.
func TestDecisionWithRoundsFailsWhole(t *testing.T) {
	for name, drop := range map[string][]byte{
		"reading the rounds":                 bucketSafety,
		"at the last vote, after the rounds": bucketVotes,
	} {
		t.Run(name, func(t *testing.T) {
			db := openRoundsDB(t)
			_, prior := testVote(3, "a")
			require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 3, []byte("s3"), prior, 2, 3)))
			lastBefore, err := db.ReadLastVote()
			require.NoError(t, err)
			hqc, hvr := mustRound(t, db.GetHighestQcRound), mustRound(t, db.GetHighestVotedRound)

			require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.DeleteBucket(drop) }))
			_, msg := testVote(5, "a")
			require.Error(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("s5"), msg, 4, 5)))
			d, err := db.Decision(DecisionVote, 1, 5)
			require.NoError(t, err)
			require.Nil(t, d, "no decision was committed")
			if string(drop) == string(bucketVotes) {
				require.Equal(t, hqc, mustRound(t, db.GetHighestQcRound), "the rounds were rolled back with it")
				require.Equal(t, hvr, mustRound(t, db.GetHighestVotedRound))
			} else {
				last, err := db.ReadLastVote()
				require.NoError(t, err)
				require.Equal(t, lastBefore, last, "the last vote is untouched")
			}
		})
	}
}

// Every record call returns the message recorded for the statement: the given one for a new decision, the first one for a statement
// recorded before, whatever the second message carries; a different statement returns nothing.
func TestTheRecordCallsReturnTheRecordedMessage(t *testing.T) {
	db := openRoundsDB(t)
	got, err := db.RecordSignedDecision(DecisionVote, 1, 5, []byte("s5"), []byte("first"))
	require.NoError(t, err)
	require.Equal(t, []byte("first"), got)
	got, err = db.RecordSignedDecision(DecisionVote, 1, 5, []byte("s5"), []byte("second"))
	require.NoError(t, err)
	require.Equal(t, []byte("first"), got, "the same statement again returns the first message")
	got, err = db.RecordSignedDecision(DecisionVote, 1, 5, []byte("other"), []byte("third"))
	require.ErrorIs(t, err, ErrDecisionConflict)
	require.Nil(t, got)

	_, first := testVote(6, "a")
	_, second := testVote(6, "b")
	got, err = db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("s6"), first, 5, 6)
	require.NoError(t, err)
	require.Equal(t, first, got)
	got, err = db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("s6"), second, 5, 6)
	require.NoError(t, err)
	require.Equal(t, first, got, "the one write returns the first message too")
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, first, mustCbor(t, last), "and keeps it as the last vote")
	got, err = db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("other"), second, 5, 6)
	require.ErrorIs(t, err, ErrDecisionConflict)
	require.Nil(t, got)
}

func mustCbor(t *testing.T, v any) []byte {
	t.Helper()
	b, err := types.Cbor.Marshal(v)
	require.NoError(t, err)
	return b
}

func TestDecisionWithRoundsChecksVotedMarkInTransaction(t *testing.T) {
	db := openRoundsDB(t)
	require.NoError(t, db.SetHighestVotedRound(5))
	before := writeTx(t, db)
	for _, tc := range []struct {
		kind  DecisionKind
		round uint64
	}{{DecisionVote, 4}, {DecisionVote, 5}, {DecisionTimeout, 4}} {
		recorded, err := db.RecordSignedDecisionWithRounds(tc.kind, 1, tc.round, []byte("stale"), []byte("message"), 0, tc.round)
		require.ErrorIs(t, err, ErrBelowMark)
		require.Nil(t, recorded)
		require.Equal(t, before, writeTx(t, db), "no decision, marks or last vote committed")
		statement, err := db.Decision(tc.kind, 1, tc.round)
		require.NoError(t, err)
		require.Nil(t, statement)
	}
	// A timeout may still follow the vote in its round.
	timeout := abdrc.NewTimeoutMsg(&rctypes.Timeout{Epoch: 1, Round: 5}, "a", nil)
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionTimeout, 1, 5, []byte("t5"), mustCbor(t, timeout), 0, 5)))
}

func TestDecisionWithRoundsChecksSigningEpoch(t *testing.T) {
	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 7, StateRoot: bytes.Repeat([]byte{2}, 32)}
	for _, layout := range []string{"legacy", "split"} {
		for _, tc := range []struct {
			name    string
			epoch   uint64
			anchor  *rctypes.EpochAnchor
			corrupt []byte
			accept  bool
		}{
			{"genesis", 1, nil, nil, true},
			{"no successor anchor", 2, nil, nil, false},
			{"installed", 2, anchor, nil, true},
			{"previous epoch", 1, anchor, nil, false},
			{"future epoch", 3, anchor, nil, false},
			{"malformed", 2, anchor, []byte{0xff}, false},
			{"null", 1, anchor, []byte{0xf6}, false},
			{"invalid", 2, anchor, mustCbor(t, &rctypes.EpochAnchor{Epoch: 2}), false},
		} {
			t.Run(layout+"/"+tc.name, func(t *testing.T) {
				var db BoltDB
				if layout == "split" {
					var err error
					db, err = OpenRootBoltStorage(filepath.Join(t.TempDir(), "root.db"))
					require.NoError(t, err)
					t.Cleanup(func() { require.NoError(t, db.Close()) })
				} else {
					db = openRoundsDB(t)
				}
				if tc.anchor != nil {
					require.NoError(t, db.InstallEpochAnchorSafety(tc.anchor))
				}
				if tc.corrupt != nil {
					require.NoError(t, db.updateSigning(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Put(keyEpochAnchor, tc.corrupt) }))
				}
				v, _ := testVote(9, "a")
				v.VoteInfo.Epoch = tc.epoch
				before := writeTx(t, db)
				got, err := db.RecordSignedDecisionWithRounds(DecisionVote, tc.epoch, 9, []byte("vote"), mustCbor(t, v), 8, 9)
				if tc.accept {
					require.NoError(t, err)
					require.Equal(t, before+1, writeTx(t, db))
					return
				}
				require.Error(t, err)
				require.Nil(t, got)
				require.Equal(t, before, writeTx(t, db))
				statement, err := db.Decision(DecisionVote, tc.epoch, 9)
				require.NoError(t, err)
				require.Nil(t, statement)
			})
		}
	}
}
