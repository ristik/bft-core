package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

func boundaryHandoffStore(t *testing.T, db BoltDB) *BlockStore {
	t.Helper()
	s, err := New(crypto.SHA256, db, emptyOrchestration(), logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	s.handoffAuth = testRecordAuthority{}
	installTestFrozenShard(t, s, bytes.Repeat([]byte{0x42}, 32))
	return s
}

func addBoundaryHandoffBlock(t *testing.T, s *BlockStore, round uint64, kind string) *ExecutedBlock {
	t.Helper()
	zero := make([]byte, 32)
	body, frozen := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	tr := zero
	switch kind {
	case "prepare":
		frozen = zero
	case "commit":
		var err error
		tr, err = s.tree().Root().ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: (types.ShardID{}).Key()}].TR.Hash()
		require.NoError(t, err)
	}
	return addProfileBlock(t, s, round, [][]byte{record(kind, round, profileActivationRound, frozen, body, tr)})
}

func boundaryAnchor() (*ExecutedBlock, *rctypes.EpochAnchor, *AnchorOwed) {
	a := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32)}
	root := cacheBlock(a.Slot)
	root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = a.Epoch, a, nil
	target := ObservationInput{
		RootEpoch: 1, RootRound: 10, ParentRound: 4, RootUCTime: 99,
		BlockHash: [32]byte{3}, StateRoot: [32]byte{4}, ShardRound: 7,
	}
	return root, a, &AnchorOwed{BelowEpoch: 1, Below: 4, Epoch: 1, Sealed: 10, Head: &target}
}

func rootBoundarySequence(t *testing.T, file *bbolt.DB) (seq uint64) {
	t.Helper()
	require.NoError(t, file.View(func(tx *bbolt.Tx) error {
		var err error
		seq, err = readUint64(tx.Bucket(bucketMetadata), keyBoundarySequence)
		return err
	}))
	return seq
}

func seedBoundaryHistory(t *testing.T, db BoltDB, root *ExecutedBlock, count int) {
	t.Helper()
	// Committed record history and content-addressed witness bodies with
	// distinct keys. The larger fixture holds over 32 MiB of retained values
	// in each store before the measured handoff begins.
	recs := make([]rootrecords.Record, count)
	var tip [32]byte
	require.NoError(t, db.updateReplica(func(_ *bbolt.Tx, meta metadataBucket) error {
		for i := range recs {
			recs[i] = chainTraceRecord(uint64(i), tip)
			tip = recs[i].ID
			witness := make([]byte, 8<<10)
			binary.BigEndian.PutUint64(witness, uint64(i))
			if err := meta.Put(witnessKey(sha256.Sum256(witness)), witness); err != nil {
				return err
			}
		}
		return appendRecordsTx(meta, recs)
	}))
	require.NoError(t, db.WriteBlock(root, true))
}

func TestHandoffBoundaryWorkDoesNotGrowWithHistory(t *testing.T) {
	costs := make(map[string]int64)
	for _, count := range []int{32, 4096} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			db, err := OpenRootBoltStorageWithDurability(filepath.Join(t.TempDir(), "root.db"), RootDurability{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			s := boundaryHandoffStore(t, db)
			seedBoundaryHistory(t, db, s.tree().Root(), count)
			measure := func(phase string, update func()) {
				t.Helper()
				before := rootBoundarySequence(t, db.boundary)
				replica, durable := db.db.Stats(), db.boundary.Stats()
				update()
				replicaAfter, durableAfter := db.db.Stats(), db.boundary.Stats()
				replicaWork, durableWork := replicaAfter.Sub(&replica), durableAfter.Sub(&durable)
				work := replicaWork.TxStats.GetCursorCount() + durableWork.TxStats.GetCursorCount()
				t.Logf("%s: %d cursor opens", phase, work)
				// Keyed bbolt reads and writes open cursors. The old projection
				// walked both stores and looked up each retained key.
				require.Less(t, work, int64(256), phase)
				if count == 32 {
					costs[phase] = work
				} else {
					require.Equal(t, costs[phase], work, phase)
				}
				require.Equal(t, before+1, rootBoundarySequence(t, db.boundary), phase)
			}
			for i, phase := range []string{"prepare", "freeze", "commit"} {
				round := uint64(i + 2)
				block := addBoundaryHandoffBlock(t, s, round, phase)
				if phase == "commit" {
					require.NoError(t, db.StageHandoffOutput(2, block.RootHash, bytes.Repeat([]byte{0x16}, 32)))
				}
				measure(phase, func() { commitRound(t, s, round) })
			}
			checkpointBytes(t, s)
			anchorRoot, anchor, owed := boundaryAnchor()
			measure("anchor", func() { require.NoError(t, db.InstallEpochAnchorRoot(anchorRoot, anchor, owed)) })
			replayHead, err := db.ReadReplayGapHead()
			require.NoError(t, err)
			require.Equal(t, owed.Head, replayHead)
		})
	}
}

const boundaryCrashExit = 77

func TestHandoffBoundaryCrashReopen(t *testing.T) {
	if phase := os.Getenv("BFT_TEST_HANDOFF_CRASH_PHASE"); phase != "" {
		crashHandoffBoundary(t, os.Getenv("BFT_TEST_HANDOFF_CRASH_PATH"), phase, os.Getenv("BFT_TEST_HANDOFF_CRASH_SIDE"))
		t.Fatal("the target boundary was not reached")
	}

	for _, phase := range []string{"commit", "anchor"} {
		for _, side := range []string{"before", "after"} {
			t.Run(phase+"/"+side, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "root.db")
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestHandoffBoundaryCrashReopen$")
				cmd.Env = append(os.Environ(), "BFT_TEST_HANDOFF_CRASH_PHASE="+phase, "BFT_TEST_HANDOFF_CRASH_SIDE="+side,
					"BFT_TEST_HANDOFF_CRASH_PATH="+path)
				out, err := cmd.CombinedOutput()
				var exit *exec.ExitError
				require.ErrorAs(t, err, &exit, "%s", out)
				require.Equal(t, boundaryCrashExit, exit.ExitCode(), "%s", out)

				db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, db.Close()) })
				root, err := db.ReadCommittedRoot(t.Context())
				require.NoError(t, err)
				checkpoint, err := db.HandoffCheckpoint(2)
				require.NoError(t, err)
				promoted, output, err := db.HandoffOutput(2)
				require.NoError(t, err)
				other := bytes.Repeat([]byte{0x17}, 32)
				staged, err := db.StagedHandoffOutput(2, other)
				require.NoError(t, err)
				hidden, err := db.Witness(sha256.Sum256([]byte("pending witness")))
				require.NoError(t, err)

				if phase == "commit" && side == "before" {
					require.EqualValues(t, 3, root.GetRound())
					require.Equal(t, "endorsed", root.ShardState.Control.Phase)
					require.Empty(t, checkpoint)
					require.Nil(t, promoted)
					require.Nil(t, output)
					require.Equal(t, other, staged)
				} else {
					var captured canonicalCheckpoint
					require.NoError(t, types.Cbor.Unmarshal(checkpoint, &captured))
					require.EqualValues(t, 4, captured.Block.Block.Round)
					require.Equal(t, []byte(captured.Block.CommitQc.LedgerCommitInfo.Hash), promoted)
					require.Equal(t, bytes.Repeat([]byte{0x16}, 32), output)
					require.Nil(t, staged)
					require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
						require.Nil(t, tx.Bucket(bucketMetadata).Get(outputKey(keyHandoffOutputStaged, 2, promoted)))
						return nil
					}))
				}
				if side == "before" {
					require.Nil(t, hidden)
				} else {
					require.Equal(t, []byte("pending witness"), hidden)
				}

				anchor, err := db.ReadEpochAnchorSafety()
				require.NoError(t, err)
				gap, err := db.ReadReplayGapHead()
				require.NoError(t, err)
				if phase == "anchor" && side == "after" {
					_, want, owed := boundaryAnchor()
					require.Equal(t, want, anchor)
					require.Equal(t, owed.Head, gap)
					require.Equal(t, want.Slot, root.GetRound())
					require.Equal(t, want.Slot, mustRound(t, db.GetHighestVotedRound))
					require.NoError(t, db.signing.View(func(tx *bbolt.Tx) error {
						got, err := readEpochAnchorTx(tx)
						require.Equal(t, want, got, "reopen completes the signing barrier before returning the store")
						return err
					}))
				} else {
					require.Nil(t, anchor)
					require.Nil(t, gap)
					require.EqualValues(t, 4, mustRound(t, db.GetHighestVotedRound))
					if phase == "anchor" || side == "after" {
						require.EqualValues(t, 4, root.GetRound())
					}
				}
			})
		}
	}
}

func crashHandoffBoundary(t *testing.T, path, phase, side string) {
	t.Helper()
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	var armed bool
	db.boundaryPrepared = func(tx *bbolt.Tx) {
		if !armed {
			return
		}
		if side == "before" {
			os.Exit(boundaryCrashExit)
		}
		tx.OnCommit(func() { os.Exit(boundaryCrashExit) })
	}
	s := boundaryHandoffStore(t, db)
	addBoundaryHandoffBlock(t, s, 2, "prepare")
	commitRound(t, s, 2)
	addBoundaryHandoffBlock(t, s, 3, "freeze")
	commitRound(t, s, 3)
	h := addBoundaryHandoffBlock(t, s, 4, "commit")
	other := bytes.Repeat([]byte{0x17}, 32)
	require.NoError(t, db.StageHandoffOutput(2, h.RootHash, bytes.Repeat([]byte{0x16}, 32)))
	require.NoError(t, db.StageHandoffOutput(2, other, other))
	require.NoError(t, db.SetHighestQcRound(4, 4))

	if phase == "anchor" {
		commitRound(t, s, 4)
	}
	witness := []byte("pending witness")
	require.NoError(t, db.StoreWitness(sha256.Sum256(witness), witness))
	armed = true
	if phase == "commit" {
		commitRound(t, s, 4)
	} else {
		root, anchor, owed := boundaryAnchor()
		require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, owed))
	}
}
