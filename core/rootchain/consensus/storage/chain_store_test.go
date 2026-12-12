package storage

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"go.etcd.io/bbolt"
)

func cacheBlock(round uint64) *ExecutedBlock {
	return &ExecutedBlock{
		BlockData: &rctypes.BlockData{
			Version: 3, Epoch: 1, Round: round, Payload: &rctypes.Payload{Version: 3},
		},
		CommitQc: &rctypes.QuorumCert{},
	}
}

func TestRootChainLossPreservesTheExactLocalDecision(t *testing.T) {
	for _, failure := range []string{"removed", "corrupt file", "corrupt block"} {
		t.Run(failure, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			opts := RootDurability{}
			db, err := OpenRootBoltStorageWithDurability(path, opts)
			require.NoError(t, err)
			require.True(t, db.db.NoSync)
			require.False(t, db.boundary.NoSync)
			require.False(t, db.signing.NoSync)
			require.NoError(t, db.WriteBlock(cacheBlock(4), true))
			require.NoError(t, db.CommitBlock(cacheBlock(5), nil, nil, nil))
			vote, message := testVote(6, "root")
			statement := []byte("the only copy is in this root")
			require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, statement, message, 5, 6)))
			require.NoError(t, db.Close())

			switch failure {
			case "removed":
				require.NoError(t, os.Remove(chainPath(path)))
			case "corrupt file":
				require.NoError(t, os.WriteFile(chainPath(path), []byte("unreadable replica"), 0600))
			case "corrupt block":
				raw, err := bbolt.Open(chainPath(path), 0600, nil)
				require.NoError(t, err)
				require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
					return tx.Bucket(bucketBlocks).Put(binary.BigEndian.AppendUint64(nil, 5), []byte{0xff})
				}))
				require.NoError(t, raw.Close())
			}
			db, err = OpenRootBoltStorageWithDurability(path, opts)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			head, err := db.ReadCommittedRoot(t.Context())
			require.NoError(t, err)
			require.EqualValues(t, 4, head.GetRound(), "the last durable boundary was rebuilt")
			last, err := db.ReadLastVote()
			require.NoError(t, err)
			require.Equal(t, vote, last)
			replay, err := db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, statement, []byte("retry bytes"), 5, 6)
			require.NoError(t, err)
			require.Equal(t, message, replay)
			_, err = db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("different statement"), message, 5, 6)
			require.ErrorIs(t, err, ErrDecisionConflict)
		})
	}
}

func TestRootChainLossRestoresTheHeadAndItsReplayGapTogether(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	opts := RootDurability{}
	db, err := OpenRootBoltStorageWithDurability(path, opts)
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	require.NoError(t, db.WriteRootReplay(cacheBlock(16), 4))
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))

	db, err = OpenRootBoltStorageWithDurability(path, opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	head, err := db.ReadCommittedRoot(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 16, head.GetRound())
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.NotNil(t, gap)
	require.EqualValues(t, 4, gap.Below)
	require.EqualValues(t, 16, gap.Round)
}

func TestRootChainOrderlyCloseFlushesWithDurabilityDisabled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	opts := RootDurability{NoSigningSync: true, NoBoundarySync: true}
	db, err := OpenRootBoltStorageWithDurability(path, opts)
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	require.NoError(t, db.CommitBlock(cacheBlock(5), nil, nil, nil))
	vote, message := testVote(6, "root")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("vote"), message, 5, 6)))
	require.NoError(t, db.Close())

	db, err = OpenRootBoltStorageWithDurability(path, opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	head, err := db.ReadCommittedRoot(t.Context())
	require.NoError(t, err)
	require.EqualValues(t, 5, head.GetRound(), "the flushed ordinary commit did not need reconstruction")
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, vote, last)
}

// TestRootChainSyncTrace puts markers around one ordinary committing round
// and one replay boundary. On Linux, strace can count the synchronous writes
// between these markers without counting database startup or shutdown.
func TestRootChainSyncTrace(t *testing.T) {
	for _, syncWrites := range []bool{true, false} {
		name := "off"
		if syncWrites {
			name = "on"
		}
		t.Run(name, func(t *testing.T) {
			db, err := OpenRootBoltStorageWithDurability(filepath.Join(t.TempDir(), "root.db"), RootDurability{
				NoSigningSync: !syncWrites, NoBoundarySync: !syncWrites,
			})
			require.NoError(t, err)
			require.True(t, db.db.NoSync)
			require.Equal(t, !syncWrites, db.signing.NoSync)
			require.Equal(t, !syncWrites, db.boundary.NoSync)
			require.NoError(t, db.WriteBlock(cacheBlock(4), true))
			_, message := testVote(6, "root")
			fmt.Printf("durability %s ordinary begin\n", name)
			require.NoError(t, db.WriteBlock(cacheBlock(5), false))
			require.NoError(t, db.CommitBlock(cacheBlock(5), nil, nil, nil))
			require.NoError(t, db.WriteBlock(cacheBlock(6), false))
			require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 6, []byte("round six"), message, 5, 6)))
			fmt.Printf("durability %s ordinary end\n", name)
			fmt.Printf("durability %s boundary begin\n", name)
			require.NoError(t, db.WriteRootReplay(cacheBlock(16), 5))
			fmt.Printf("durability %s boundary end\n", name)
			require.NoError(t, db.Close())
		})
	}
}
