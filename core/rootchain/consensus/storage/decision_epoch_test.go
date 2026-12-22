package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/internal/testutils/epochclock"
	"go.etcd.io/bbolt"
)

func TestFourWeekSigningDecisionsAccumulateAndReplayAtRound2419200(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	const epoch = 7
	var rounds []uint64
	logicalBytes := 0
	for day := uint64(0); day <= 28; day++ {
		round := max(1, day*epochclock.RoundsPerDay)
		statement, reply := killStatement(round), killMessage(round)
		require.NoError(t, errOf(db.RecordSignedDecision(DecisionVote, epoch, round, statement, reply)))
		require.NoError(t, db.SetHighestQcRound(round-1, round))
		require.NoError(t, errOf(db.RecordSignedDecision(DecisionVote, epoch, round, statement, []byte("recomputed signature"))))
		rounds = append(rounds, round)
		logicalBytes += len(decisionKey(DecisionVote, epoch, round)) + len(decisionValue(statement, reply))
		require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
			var count, size int
			require.NoError(t, tx.Bucket(bucketDecisions).ForEach(func(key, value []byte) error {
				count++
				size += len(key) + len(value)
				return nil
			}))
			require.Equal(t, len(rounds), count, "advancing the safety floor does not remove decisions")
			require.Equal(t, logicalBytes, size, "each new round adds one encoded decision, and replay adds none")
			return nil
		}))
	}
	require.NoError(t, db.Close())
	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	require.EqualValues(t, 2_419_199, mustRound(t, db.GetHighestQcRound))
	require.EqualValues(t, 2_419_200, mustRound(t, db.GetHighestVotedRound))
	for _, round := range rounds {
		statement, reply, err := db.SignedDecision(DecisionVote, epoch, round)
		require.NoError(t, err)
		require.Equal(t, killStatement(round), statement)
		require.Equal(t, killMessage(round), reply)
	}
	require.ErrorIs(t, errOf(db.RecordSignedDecision(DecisionVote, epoch, 1, []byte("conflicting vote"), []byte("reply"))), ErrDecisionConflict)
	require.ErrorIs(t, errOf(db.RecordSignedDecision(DecisionVote, epoch, epochclock.Rounds, []byte("conflicting vote"), []byte("reply"))), ErrDecisionConflict)
	t.Logf("%d daily decisions occupy %d logical bytes with the fixture replies. One vote per round would retain %d decisions in four weeks.", len(rounds), logicalBytes, epochclock.Rounds)
}
