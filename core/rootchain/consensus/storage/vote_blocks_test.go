package storage

import (
	"bytes"
	"encoding/binary"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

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

func branchOf(blocks ...*rctypes.BlockData) VoteBranch {
	return func(uint64, int) ([]*rctypes.BlockData, error) { return blocks, nil }
}

// voteFor records the vote for the first block of branch.
func voteFor(db BoltDB, statement string, branch ...*rctypes.BlockData) error {
	lock, err := db.GetHighestQcRound()
	if err != nil {
		return err
	}
	if err := db.StageVoteBlocks(branchOf(branch...), lock, slog.Default()); err != nil {
		return err
	}
	b := branch[0]
	_, message := testVote(b.Round, "root")
	return errOf(db.RecordSignedDecisionWithRounds(DecisionVote, b.Epoch, b.Round, []byte(statement), message, b.GetParentRound(), b.Round))
}

func keptBlocks(t *testing.T, db BoltDB) map[uint64]*rctypes.BlockData {
	t.Helper()
	epoch := uint64(1)
	a, err := db.ReadEpochAnchorSafety()
	require.NoError(t, err)
	if a != nil {
		epoch = a.Epoch
	}
	blocks, err := db.VoteBlocks(epoch)
	require.NoError(t, err)
	return blocks
}

func keptRounds(t *testing.T, db BoltDB) []uint64 {
	t.Helper()
	blocks := keptBlocks(t, db)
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
	require.NoError(t, db.signing.View(func(tx *bbolt.Tx) error {
		require.Nil(t, tx.Bucket(bucketVoteWitnesses))
		return nil
	}))

	// a round this root did not vote in is filled in with the next vote
	require.NoError(t, voteFor(db, "vote 8", b8, b6, b5))
	require.Equal(t, []uint64{5, 6, 8}, keptRounds(t, db))
	require.Equal(t, b6.Qc.GetRound(), keptBlocks(t, db)[6].Qc.GetRound())

	// a refused vote keeps nothing, and a block staged for another round is not written
	require.ErrorIs(t, voteFor(db, "below the mark", voteBlock(1, 7, 6), b6, b5), ErrBelowMark)
	require.Equal(t, []uint64{5, 6, 8}, keptRounds(t, db))
	require.NoError(t, db.StageVoteBlocks(branchOf(voteBlock(1, 10, 8), b8, b6, b5), 6, slog.Default()))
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
	require.NoError(t, db.StageVoteBlocks(branchOf(voteBlock(1, 5, 4)), 4, slog.Default()))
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

// At the limit, rows go that neither the vote nor the lock needs. The lock can be on another branch than the block voted for.
func TestVoteRowLimitDropsOtherBranchesFirst(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	db.voteBlocks.maxRows = 6
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	b5, b6 := voteBlock(1, 5, 4), voteBlock(1, 6, 5)
	require.NoError(t, voteFor(db, "vote 5", b5))
	require.NoError(t, voteFor(db, "vote 6", b6, b5))
	for r := uint64(7); r <= 10; r++ {
		require.NoError(t, voteFor(db, "vote", voteBlock(1, r, 6), b6, b5))
	}
	require.Equal(t, []uint64{5, 6, 7, 8, 9, 10}, keptRounds(t, db))
	b11 := voteBlock(1, 11, 6)
	require.NoError(t, voteFor(db, "vote 11", b11, b6, b5))
	require.Equal(t, []uint64{5, 6, 11}, keptRounds(t, db))

	require.NoError(t, voteFor(db, "vote 12, which locks 11", voteBlock(1, 12, 11), b11, b6, b5))
	for r := uint64(13); r <= 15; r++ {
		require.NoError(t, voteFor(db, "vote", voteBlock(1, r, 6), b6, b5))
	}
	require.Equal(t, []uint64{5, 6, 11, 15}, keptRounds(t, db), "11 is the lock")
}

// A path that is itself over the limit stays as it is. Votes go on, one line says so, and the chain is not walked further than the limit, or
// at all once it is reached. The next commit syncs its head, and then the votes keep their blocks again.
func TestVoteRowLimitNeverStopsAVote(t *testing.T) {
	for _, limit := range []string{"rows", "bytes"} {
		t.Run(limit, func(t *testing.T) {
			db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
			row, err := packVoteBlock(voteBlock(1, 10, 9))
			require.NoError(t, err)
			if limit == "rows" {
				db.voteBlocks.maxRows = 6
			} else {
				db.voteBlocks.maxBytes = 6*voteBlockSize(row) + 1
			}
			var log bytes.Buffer
			require.NoError(t, db.WriteBlock(cacheBlock(4), true))
			tree := newBlockTree(cacheBlock(4), db)
			store := withTree(&BlockStore{storage: db, log: slog.New(slog.NewTextHandler(&log, nil))}, tree)
			for r := uint64(5); r <= 14; r++ {
				tree.roundToNode[r] = newNode(&ExecutedBlock{BlockData: voteBlock(1, r, r-1)})
			}
			vote := func(round uint64) {
				t.Helper()
				require.NoError(t, store.StageVote(tree.roundToNode[round].data.BlockData, round-2))
				_, message := testVote(round, "root")
				require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, round, []byte("vote"), message, round-1, round)))
				voted, err := db.GetHighestVotedRound()
				require.NoError(t, err)
				require.Equal(t, round, voted)
				require.Nil(t, db.voteBlocks.branch, "released")
			}
			for r := uint64(5); r <= 10; r++ {
				vote(r)
			}
			without := func(ancestor, round uint64) { // a walk that gets to the ancestor fails
				n := tree.roundToNode[ancestor]
				delete(tree.roundToNode, ancestor)
				vote(round)
				tree.roundToNode[ancestor] = n
			}
			if limit == "rows" {
				require.NoError(t, store.StageVote(tree.roundToNode[12].data.BlockData, 10))
				require.False(t, db.voteBlocks.isFull(4), "a vote that is not cast changes nothing")
				without(5, 12) // 12 to 6 are too many already, and 5 is still needed
			} else {
				vote(12)
			}
			without(12, 13)
			require.Equal(t, []uint64{5, 6, 7, 8, 9, 10}, keptRounds(t, db))
			require.Equal(t, 1, strings.Count(log.String(), "level=WARN"), log.String())

			require.NoError(t, db.CommitBlock(cacheBlock(8), nil, nil, nil))
			synced, err := db.SyncedRound()
			require.NoError(t, err)
			require.EqualValues(t, 8, synced, "the commit syncs its head")
			require.NoError(t, db.CommitBlock(cacheBlock(9), nil, nil, nil))
			synced, err = db.SyncedRound()
			require.NoError(t, err)
			require.EqualValues(t, 8, synced, "only once")
			tree.root = tree.roundToNode[9]
			tree.unsynced = []*rctypes.BlockData{tree.root.data.BlockData}
			vote(14)
			require.Equal(t, []uint64{9, 10, 11, 12, 13, 14}, keptRounds(t, db))
		})
	}
}

// The new epoch's anchor can have the round of the old epoch's synced head. The limit reached above that head ends with its epoch.
func TestVoteRowLimitEndsWithTheEpoch(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	db.voteBlocks.maxRows = 1
	require.NoError(t, db.WriteBlock(cacheBlock(14), true))
	b15 := voteBlock(1, 15, 14)
	require.NoError(t, voteFor(db, "vote 15", b15))
	require.NoError(t, voteFor(db, "vote 16", voteBlock(1, 16, 15), b15))
	require.True(t, db.voteBlocks.isFull(14))

	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32)}
	root := cacheBlock(anchor.Slot)
	root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = anchor.Epoch, anchor, nil
	require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, nil))
	synced, err := db.SyncedRound()
	require.NoError(t, err)
	require.EqualValues(t, 14, synced)
	require.NoError(t, voteFor(db, "vote 15 of epoch 2", voteBlock(2, 15, 14)))
	require.Equal(t, []uint64{15}, keptRounds(t, db))
}

// A large block is kept as any other, and what a damaged table can hold does not get past the limits a root writes within.
func TestVoteRowsAreCheckedWhenRead(t *testing.T) {
	large := voteBlock(1, 5, 4)
	large.Author = strings.Repeat("a", 65<<20)
	row, err := packVoteBlock(large)
	require.NoError(t, err)
	require.Equal(t, large, unpackVoteBlock(voteBlockKey(5), row, 1))
	require.Nil(t, unpackVoteBlock(voteBlockKey(6), row, 1), "another round")
	require.Nil(t, unpackVoteBlock(voteBlockKey(5), row, 2), "another epoch")
	for _, size := range []uint32{0, uint32(voteBlockSize(row)) - 1, uint32(voteBlockSize(row)) + 1, maxVoteBlock + 1} {
		changed := bytes.Clone(row)
		binary.BigEndian.PutUint32(changed, size)
		require.Nil(t, unpackVoteBlock(voteBlockKey(5), changed, 1), "size %d", size)
	}

	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	small, err := packVoteBlock(voteBlock(1, 5, 4))
	require.NoError(t, err)
	fill := func(rows uint64, size uint32) error {
		row := bytes.Clone(small)
		binary.BigEndian.PutUint32(row, size)
		require.NoError(t, db.signing.Update(func(tx *bbolt.Tx) error {
			_ = tx.DeleteBucket(bucketVoteBlocks)
			b, err := tx.CreateBucket(bucketVoteBlocks)
			for r := range rows {
				err = b.Put(voteBlockKey(r), row)
			}
			return err
		}))
		_, err := db.VoteBlocks(1)
		return err
	}
	require.NoError(t, fill(maxVoteRows, 1))
	require.Error(t, fill(maxVoteRows+1, 1))
	require.NoError(t, fill(2, maxVoteBlock))
	require.Error(t, fill(3, maxVoteBlock))
}
