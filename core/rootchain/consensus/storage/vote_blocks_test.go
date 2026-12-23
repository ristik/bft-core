package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func openSplitDB(t *testing.T, path string) BoltDB {
	t.Helper()
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func voteBlock(epoch, round, parent uint64) *rctypes.BlockData {
	return &rctypes.BlockData{Version: 3, Epoch: epoch, Round: round, Payload: &rctypes.Payload{Version: 3},
		Qc: &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{Version: 1, Epoch: epoch, RoundNumber: parent}}}
}

// voteFor records the vote for the first block of branch.
func voteFor(db BoltDB, statement string, branch ...*rctypes.BlockData) error {
	db.StageVoteBlocks(branch)
	b := branch[0]
	_, message := testVote(b.Round, "root")
	return errOf(db.RecordSignedDecisionWithRounds(DecisionVote, b.Epoch, b.Round, []byte(statement), message, b.GetParentRound(), b.Round))
}

func keptRounds(t *testing.T, db BoltDB) []uint64 {
	t.Helper()
	blocks, err := db.VoteBlocks()
	require.NoError(t, err)
	var rounds []uint64
	for r := range blocks {
		rounds = append(rounds, r)
	}
	slices.Sort(rounds)
	return rounds
}

// The vote, its marks and its blocks are one write of the signing database, and nothing else is written for them.
func TestVoteKeepsItsBlocksInItsOwnWrite(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	b5, b6, b8 := voteBlock(1, 5, 4), voteBlock(1, 6, 5), voteBlock(1, 8, 6)

	signing := writeTx(t, db)
	require.NoError(t, voteFor(db, "vote 5", b5))
	require.Equal(t, signing+1, writeTx(t, db), "one transaction")
	require.Equal(t, []uint64{5}, keptRounds(t, db))

	// a round this root did not vote in is filled in with the next vote
	require.NoError(t, voteFor(db, "vote 8", b8, b6, b5))
	require.Equal(t, []uint64{5, 6, 8}, keptRounds(t, db))
	blocks, err := db.VoteBlocks()
	require.NoError(t, err)
	require.Equal(t, b6.Qc.GetRound(), blocks[6].Qc.GetRound())

	// a refused vote keeps nothing, and a block staged for another round is not written
	require.ErrorIs(t, voteFor(db, "below the mark", voteBlock(1, 7, 6), b6, b5), ErrBelowMark)
	require.Equal(t, []uint64{5, 6, 8}, keptRounds(t, db))
	db.StageVoteBlocks([]*rctypes.BlockData{voteBlock(1, 10, 8), b8, b6, b5})
	_, message := testVote(9, "root")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 9, []byte("vote 9"), message, 8, 9)))
	require.Equal(t, []uint64{5, 6, 8}, keptRounds(t, db))

	// the synced head passes 6: the next vote drops what is below it
	require.NoError(t, db.WriteBlock(cacheBlock(6), true))
	require.NoError(t, voteFor(db, "vote 10", voteBlock(1, 10, 8), b8, b6, b5))
	require.Equal(t, []uint64{8, 10}, keptRounds(t, db))
}

// A legacy vote raises its marks without a decision record: that write keeps the blocks.
func TestLegacyVoteKeepsItsBlocks(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	db.StageVoteBlocks([]*rctypes.BlockData{voteBlock(1, 5, 4)})
	before := writeTx(t, db)
	require.NoError(t, db.SetHighestQcRound(4, 5))
	require.Equal(t, before+1, writeTx(t, db))
	require.Equal(t, []uint64{5}, keptRounds(t, db))
}

// The committed head never gets further than maxUnsyncedRounds from the synced one, at one more sync per that many rounds, and a head that a
// clean stop left past the synced one is synced at the start.
func TestUnsyncedDistanceIsBounded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db := openSplitDB(t, path)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	boundaries := 0
	last := uint64(4)
	const commits = 2*maxUnsyncedRounds + 10
	for r := uint64(5); r < 5+commits; r++ {
		require.NoError(t, db.CommitBlock(cacheBlock(r), nil, nil, nil))
		synced, err := db.SyncedRound()
		require.NoError(t, err)
		require.Less(t, r-synced, uint64(maxUnsyncedRounds))
		if synced != last {
			boundaries, last = boundaries+1, synced
		}
	}
	require.Equal(t, 2, boundaries)
	require.NoError(t, db.Close())
	db = openSplitDB(t, path)
	synced, err := db.SyncedRound()
	require.NoError(t, err)
	require.EqualValues(t, 4+commits, synced)
}

// The blocks of an epoch end with it, whether the process gets to clear them or stops between the two databases.
func TestEpochChangeDropsTheKeptBlocks(t *testing.T) {
	for _, stopped := range []bool{false, true} {
		t.Run(map[bool]string{false: "running", true: "stopped between the databases"}[stopped], func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "root.db")
			db := openSplitDB(t, path)
			require.NoError(t, db.WriteBlock(cacheBlock(4), true))
			require.NoError(t, voteFor(db, "vote 20", voteBlock(1, 20, 4)))
			before, err := os.ReadFile(path + ".signing")
			require.NoError(t, err)

			anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32)}
			root := cacheBlock(anchor.Slot)
			root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = anchor.Epoch, anchor, nil
			require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, nil))
			if stopped {
				require.NoError(t, db.Close())
				require.NoError(t, os.WriteFile(path+".signing", before, 0600))
				require.NoError(t, os.Remove(chainPath(path)))
				db = openSplitDB(t, path)
			}
			require.Empty(t, keptRounds(t, db), "round 20 of epoch 1 is above the new anchor and is not of its chain")
			require.NoError(t, voteFor(db, "vote 15", voteBlock(2, 15, 14)))
			require.Equal(t, []uint64{15}, keptRounds(t, db))
		})
	}
}
