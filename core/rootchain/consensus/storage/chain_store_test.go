package storage

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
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
	for _, failure := range []string{"removed", "corrupt file", "corrupt block", "empty replica", "inconsistent head"} {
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
			case "corrupt block", "empty replica", "inconsistent head":
				raw, err := bbolt.Open(chainPath(path), 0600, nil)
				require.NoError(t, err)
				require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
					key := binary.BigEndian.AppendUint64(nil, 5)
					switch failure {
					case "empty replica":
						require.NoError(t, tx.DeleteBucket(bucketBlocks))
						_, err := tx.CreateBucket(bucketBlocks)
						return err
					case "inconsistent head":
						replacement := cacheBlock(5)
						replacement.RootHash = []byte{9}
						data, err := types.Cbor.Marshal(replacement)
						require.NoError(t, err)
						return tx.Bucket(bucketBlocks).Put(key, data)
					default:
						return tx.Bucket(bucketBlocks).Put(key, []byte{0xff})
					}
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

func TestRootChainAnchorRecoveryRestoresReplayTargetAndClearsMigratedTimeout(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	require.NoError(t, db.WriteTC(&rctypes.TimeoutCert{Timeout: &rctypes.Timeout{Epoch: 1, Round: 5}}))
	require.NoError(t, db.Close())

	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	anchor := &rctypes.EpochAnchor{
		GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32),
	}
	root := cacheBlock(anchor.Slot)
	root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = anchor.Epoch, anchor, nil
	target := ObservationInput{
		RootEpoch: 1, RootRound: 10, ParentRound: 4, RootUCTime: 99,
		BlockHash: [32]byte{3}, StateRoot: [32]byte{4}, ShardRound: 7,
	}
	require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, &AnchorOwed{
		BelowEpoch: 1, Below: 4, Epoch: 1, Sealed: 10, Head: &target,
	}))
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))

	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	got, err := db.ReadReplayGapHead()
	require.NoError(t, err)
	require.Equal(t, &target, got)
	tc, err := db.ReadLastTC()
	require.NoError(t, err)
	require.Nil(t, tc)
	_, err = db.StageSuffixReplay(1, 4, 1, 10, []ObservationInput{target})
	require.NoError(t, err)
	replay, err := db.SuffixReplay()
	require.NoError(t, err)
	gap, err := db.ReadCheckpointReplayGap()
	require.NoError(t, err)
	require.True(t, replayCoversGap(replay, gap))
	observations, _, err := db.PendingObservations(1)
	require.NoError(t, err)
	require.Equal(t, []ObservationInput{target}, observations)
	require.NoError(t, db.AckObservation(target.ID(), [32]byte{}))
	observations, cursor, err := db.PendingObservations(1)
	require.NoError(t, err)
	require.Empty(t, observations)
	require.Equal(t, target.ID(), cursor.ID)
}

func TestRootChainRecordBoundaryProjectsPendingMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	first := ObservationInput{RootEpoch: 1, RootRound: 5, BlockHash: [32]byte{5}}
	require.NoError(t, db.CommitBlock(cacheBlock(5), nil, nil, []ObservationInput{first}))
	require.NoError(t, db.AckObservation(first.ID(), [32]byte{1}))
	require.NoError(t, db.Close())

	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	// A nonprojected local cache key must not reach the durable image.
	volatile := []byte("test/volatile")
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketMetadata).Put(volatile, []byte{1})
	}))
	second := ObservationInput{RootEpoch: 1, RootRound: 6, BlockHash: [32]byte{6}}
	rec := chainTraceRecord(0, [32]byte{})
	require.NoError(t, db.CommitBlock(cacheBlock(6), []rootrecords.Record{rec}, nil, []ObservationInput{second}))
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))

	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		require.Nil(t, tx.Bucket(bucketMetadata).Get(volatile))
		return nil
	}))
	entries, cursor, err := db.PendingObservations(8)
	require.NoError(t, err)
	require.Equal(t, []ObservationInput{second}, entries)
	require.Equal(t, first.ID(), cursor.ID)
	recs, err := db.Records(0, 1)
	require.NoError(t, err)
	require.Equal(t, []rootrecords.Record{rec}, recs)
}

func chainTraceRecord(index uint64, prior [32]byte) rootrecords.Record {
	r := rootrecords.Record{Index: index, Predecessor: prior, Progress: index + 1, UCTime: index + 10, Data: []byte("record")}
	r.ID = rootrecords.RecordID(r.Index, r.Predecessor, r.Kind, r.Progress, r.UCTime, r.Data)
	return r
}

func BenchmarkRecordBearingBoundary(b *testing.B) {
	for _, count := range []int{1, 8192} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			path := filepath.Join(b.TempDir(), "root.db")
			db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
			require.NoError(b, err)
			b.Cleanup(func() { require.NoError(b, db.Close()) })
			recs := make([]rootrecords.Record, count)
			var tip [32]byte
			for i := range recs {
				recs[i] = chainTraceRecord(uint64(i), tip)
				tip = recs[i].ID
			}
			require.NoError(b, db.AppendRecords(recs))
			require.NoError(b, db.WriteBlock(cacheBlock(4), true))
			b.ResetTimer()
			for i := range b.N {
				rec := chainTraceRecord(uint64(count+i), tip)
				require.NoError(b, db.CommitBlock(cacheBlock(uint64(5+i)), []rootrecords.Record{rec}, nil, nil))
				tip = rec.ID
			}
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
	opts := RootDurability{BatchSigningWrites: true}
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
				BatchSigningWrites: !syncWrites,
			})
			require.NoError(t, err)
			require.True(t, db.db.NoSync)
			require.False(t, db.signing.NoSync)
			require.False(t, db.signing.NoGrowSync)
			require.Equal(t, !syncWrites, db.batchSigning)
			require.False(t, db.boundary.NoSync)
			require.False(t, db.boundary.NoGrowSync)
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

func TestRootChainFailedFlushLeavesTheSessionDirty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "node")
	require.NoError(t, os.Mkdir(dir, 0700))
	path := filepath.Join(dir, "root.db")
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	require.NoError(t, db.CommitBlock(cacheBlock(5), nil, nil, nil))

	// Fail the directory flush after syncing the cache file. Only a
	// successful final flush may mark the replica clean.
	moved := dir + "-moved"
	require.NoError(t, os.Rename(dir, moved))
	require.ErrorIs(t, db.Close(), os.ErrNotExist)
	require.NoError(t, os.Rename(moved, dir))
	require.ErrorIs(t, db.CommitBlock(cacheBlock(6), nil, nil, nil), bbolt.ErrDatabaseNotOpen)

	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	blocks, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Len(t, blocks, 1)
	require.EqualValues(t, 4, blocks[0].GetRound(), "the dirty session falls back to the durable boundary")
}

func TestRootChainRetainsAnchorStartupBlocksAcrossCacheLoss(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	anchor := &rctypes.EpochAnchor{
		GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32),
	}
	makeQC := func(round, parent uint64) *rctypes.QuorumCert {
		return &rctypes.QuorumCert{
			VoteInfo:         &rctypes.RoundInfo{Version: 1, Epoch: 2, RoundNumber: round, ParentRoundNumber: parent},
			LedgerCommitInfo: &types.UnicitySeal{Version: 1, Epoch: 2, RootChainRoundNumber: parent},
		}
	}
	makeBlock := func(round uint64, parentQC *rctypes.QuorumCert) *ExecutedBlock {
		b := cacheBlock(round)
		b.BlockData.Epoch, b.BlockData.Qc, b.CommitQc = anchor.Epoch, parentQC, nil
		return b
	}
	require.NoError(t, db.InstallEpochAnchorRoot(
		&ExecutedBlock{BlockData: &rctypes.BlockData{Version: 3, Epoch: anchor.Epoch, Round: anchor.Slot, Anchor: anchor, Payload: &rctypes.Payload{Version: 3}}},
		anchor, nil))
	first, second := makeBlock(15, nil), makeBlock(16, makeQC(15, 14))
	first.BlockData.Anchor = anchor
	second.Qc = makeQC(16, 15)
	data := []byte("closure")
	hash := sha256.Sum256(data)
	first.witnesses = Witnesses{hash: data}
	before := rootBoundarySequence(t, db.boundary)
	require.NoError(t, db.WriteBlock(first, false))
	require.Equal(t, before+1, rootBoundarySequence(t, db.boundary))
	require.NoError(t, db.WriteBlock(second, false))

	rebuild := func(t *testing.T, damage func(*testing.T), want ...uint64) []*ExecutedBlock {
		t.Helper()
		require.NoError(t, db.Close())
		damage(t)
		reopened, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
		require.NoError(t, err)
		db = reopened
		got, err := db.Witness(hash)
		require.NoError(t, err)
		require.Equal(t, data, got)
		blocks, err := db.LoadBlocks()
		require.NoError(t, err)
		require.Len(t, blocks, len(want))
		for i, round := range want {
			require.Equal(t, round, blocks[i].GetRound())
		}
		return blocks
	}
	removeFile := func(t *testing.T) {
		t.Helper()
		require.NoError(t, os.Remove(chainPath(path)))
	}

	childKey := binary.BigEndian.AppendUint64(nil, second.GetRound())
	durableChild, err := types.Cbor.Marshal(second)
	require.NoError(t, err)
	// A clean replica that lost or changed a retained block must not
	// overwrite the durable window when startup projects it back.
	partialLoss := func(t *testing.T, want ...uint64) {
		for _, test := range []struct {
			name string
			edit func(*bbolt.Bucket, []byte) error
		}{
			{"missing child", (*bbolt.Bucket).Delete},
			{"changed child", func(blocks *bbolt.Bucket, key []byte) error {
				changed := *second
				changed.Qc = makeQC(16, 15)
				changed.Qc.VoteInfo.Timestamp++
				raw, err := types.Cbor.Marshal(&changed)
				if err != nil {
					return err
				}
				return blocks.Put(key, raw)
			}},
		} {
			t.Run(test.name, func(t *testing.T) {
				blocks := rebuild(t, func(t *testing.T) {
					replica, err := bbolt.Open(chainPath(path), 0600, nil)
					require.NoError(t, err)
					err = replica.Update(func(tx *bbolt.Tx) error {
						return test.edit(tx.Bucket(bucketBlocks), childKey)
					})
					require.NoError(t, replica.Close())
					require.NoError(t, err)
				}, want...)
				require.Equal(t, second.Qc, blocks[0].Qc, "the independently retained child survives reopening")
				require.NoError(t, db.boundary.View(func(tx *bbolt.Tx) error {
					require.Equal(t, durableChild, tx.Bucket(bucketBlocks).Get(childKey), "the durable window keeps the child")
					return nil
				}))
			})
		}
	}

	blocks := rebuild(t, removeFile, 16, 15, 14)
	require.Equal(t, second.Qc, blocks[0].Qc, "the validator still holds the certified child of its first successor")
	t.Run("anchor head", func(t *testing.T) { partialLoss(t, 16, 15, 14) })
	first.CommitQc = second.Qc
	require.NoError(t, db.CommitBlock(first, nil, nil, nil))
	t.Run("first successor head", func(t *testing.T) { partialLoss(t, 16, 15) })

	third := makeBlock(17, second.Qc)
	third.Qc = makeQC(17, 16)
	require.NoError(t, db.WriteBlock(third, false))
	blocks = rebuild(t, removeFile, 17, 16, 15)
	require.Equal(t, first.CommitQc, blocks[2].CommitQc)
	require.Equal(t, third.Qc, blocks[0].Qc)

	// A later head can be installed from a peer, so its ordinary descendants
	// become disposable again when this boundary is complete.
	second.CommitQc = third.Qc
	require.NoError(t, db.CommitBlock(second, nil, nil, nil))
	require.NoError(t, db.WriteBlock(makeBlock(18, third.Qc), false))
	rebuild(t, removeFile, 16)
}
