package storage

import (
	"encoding/binary"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

// These fixtures exercise failure classification, not certificate authentication.
// The distinction matters to the sampler: missing history may recover, but
// an uncertain persistent write must close admission for the process.
func TestFrontierPartialCommitClassification(t *testing.T) {
	fixture := func(link bool) (*BlockTree, *node, *rctypes.QuorumCert) {
		rootBlock, childBlock := mockExecutedBlock(1, 0), mockExecutedBlock(2, 1)
		rootBlock.ShardState.Changed = ShardSet{}
		childBlock.ShardState.Changed = ShardSet{}
		root, child := newNode(&rootBlock), newNode(&childBlock)
		if link {
			root.addChild(child)
		}
		bt := &BlockTree{root: root, roundToNode: map[uint64]*node{1: root, 2: child}}
		qc := &rctypes.QuorumCert{
			VoteInfo:         &rctypes.RoundInfo{RoundNumber: 3, ParentRoundNumber: 2},
			LedgerCommitInfo: &types.UnicitySeal{RootChainRoundNumber: 2},
		}
		return bt, child, qc
	}

	t.Run("missing history is not partial mutation", func(t *testing.T) {
		bt, _, qc := fixture(true)
		qc.VoteInfo.ParentRoundNumber = 4
		_, err := commitChildless(bt, qc)
		require.ErrorIs(t, err, ErrCommitFailed)
		require.NotErrorIs(t, err, ErrPersistenceUncertain)
		require.Len(t, bt.roundToNode, 2)
		require.Equal(t, uint64(1), bt.root.data.GetRound())
	})

	t.Run("prune failure leaves the existing LastCR", func(t *testing.T) {
		bt, child, qc := fixture(false)
		key := types.PartitionShardID{PartitionID: 1, ShardID: types.ShardID{}.Key()}
		previous := &certification.CertificationResponse{Message: "previous"}
		bt.root.data.ShardState.States[key] = &ShardInfo{LastCR: previous}
		existing := &certification.CertificationResponse{Message: "child"}
		child.data.ShardState.States[key] = &ShardInfo{LastCR: existing}
		_, err := commitChildless(bt, qc)
		require.ErrorContains(t, err, "finding blocks to prune")
		require.ErrorIs(t, err, ErrPersistenceUncertain)
		require.Same(t, existing, child.data.ShardState.States[key].LastCR)
	})

	t.Run("certificate generation failure leaves the tree intact", func(t *testing.T) {
		bt, child, qc := fixture(true)
		child.data.RootHash = []byte{1}
		_, err := commitChildless(bt, qc)
		require.ErrorContains(t, err, "generating certificates")
		require.ErrorIs(t, err, ErrPersistenceUncertain)
		require.Contains(t, bt.roundToNode, uint64(1))
		require.Equal(t, uint64(1), bt.root.data.GetRound(), "root pointer has not advanced")
	})

	t.Run("write failure keeps original cause and marks uncertainty", func(t *testing.T) {
		bt, child, qc := fixture(true)
		ut, _, err := child.data.ShardState.UnicityTree(child.data.HashAlgo)
		require.NoError(t, err)
		child.data.RootHash = ut.RootHash()
		qc.LedgerCommitInfo.Hash = ut.RootHash()
		writeErr := errors.New("injected committed-root write failure")
		called := false
		bt.blocksDB = mockPersistentStore{writeBlock: func(block *ExecutedBlock, root bool) error {
			called = true
			require.True(t, root)
			require.Equal(t, child.data.GetRound(), block.GetRound())
			return writeErr
		}}
		_, err = commitChildless(bt, qc)
		require.True(t, called)
		require.ErrorIs(t, err, writeErr)
		require.Equal(t, writeErr.Error(), err.Error(), "existing error text remains unchanged")
		require.ErrorIs(t, err, ErrPersistenceUncertain)
		require.Contains(t, bt.roundToNode, uint64(1))
		require.Equal(t, uint64(1), bt.root.data.GetRound())
	})

	t.Run("a record boundary leaves readers on the old root until it persists", func(t *testing.T) {
		bt, child, qc := fixture(true)
		ut, _, err := child.data.ShardState.UnicityTree(child.data.HashAlgo)
		require.NoError(t, err)
		child.data.RootHash = ut.RootHash()
		qc.LedgerCommitInfo.Hash = ut.RootHash()
		child.data.ShardState.Records = []rootrecords.Record{chainTraceRecord(0, [32]byte{})}
		db, err := OpenRootBoltStorageWithDurability(filepath.Join(t.TempDir(), "root.db"), RootDurability{})
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, db.Close()) })
		bt.Root().CommitQc = &rctypes.QuorumCert{
			VoteInfo:         &rctypes.RoundInfo{RoundNumber: 2, ParentRoundNumber: 1},
			LedgerCommitInfo: &types.UnicitySeal{RootChainRoundNumber: 1},
		}
		require.NoError(t, db.WriteBlock(bt.Root(), true))
		bt.publishCommitted()
		candidate := child.data
		qc.VoteInfo.Version = 1
		qc.LedgerCommitInfo.Version = 1
		store := &pausedTreePersistence{BoltDB: db, entered: make(chan struct{}), release: make(chan struct{})}
		bt.blocksDB = store
		release := sync.OnceFunc(func() { close(store.release) })
		done := make(chan error, 1)
		go func() { _, err := commitChildless(bt, qc); done <- err }()
		t.Cleanup(func() {
			release()
			select {
			case err := <-done:
				require.NoError(t, err)
			case <-time.After(5 * time.Second):
				t.Error("commit did not exit after releasing persistence")
			}
		})
		select {
		case <-store.entered:
		case <-time.After(5 * time.Second):
			t.Fatal("commit did not enter persistence")
		}
		read := make(chan *ExecutedBlock, 1)
		go func() { read <- bt.Root() }()
		select {
		case root := <-read:
			require.EqualValues(t, 1, root.GetRound())
		case <-time.After(5 * time.Second):
			t.Fatal("record persistence blocked a tree reader")
		}
		require.Nil(t, candidate.CommitQc, "the live candidate is unchanged while the write is pending")
		state, err := bt.CurrentState()
		require.NoError(t, err)
		require.EqualValues(t, 1, state.CommittedHead.GetRound())

		release()
		require.Eventually(t, func() bool { return bt.Root().GetRound() == 2 }, 5*time.Second, 5*time.Millisecond)
		require.Same(t, candidate, bt.Root(), "the previously executed block becomes the committed root")
		require.Same(t, qc, candidate.CommitQc)
		state, err = bt.CurrentState()
		require.NoError(t, err)
		require.Same(t, qc, state.CommittedHead.CommitQc)
		blocks, err := db.LoadBlocks()
		require.NoError(t, err)
		require.Len(t, blocks, 1)
		require.Equal(t, qc, blocks[0].CommitQc)
	})
}

func TestAnchorWindowBlockWritesLeaveReadersOnPublishedState(t *testing.T) {
	for _, operation := range []string{"Add", "InsertQc"} {
		t.Run(operation, func(t *testing.T) {
			db, err := OpenRootBoltStorageWithDurability(filepath.Join(t.TempDir(), "root.db"), RootDurability{})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, db.Close()) })
			genesisID, stateRoot := [32]byte{1}, [32]byte{2}
			anchor := &rctypes.EpochAnchor{GenesisID: genesisID[:], StateRoot: stateRoot[:], Epoch: 2, Slot: 14}
			root := cacheBlock(anchor.Slot)
			root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = anchor.Epoch, anchor, nil
			require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, nil))
			bt := newBlockTree(root, db)

			child := cacheBlock(15)
			child.BlockData.Epoch, child.BlockData.Anchor, child.CommitQc = anchor.Epoch, anchor, nil
			qc := &rctypes.QuorumCert{
				VoteInfo:         &rctypes.RoundInfo{Version: 1, Epoch: anchor.Epoch, RoundNumber: 15, ParentRoundNumber: anchor.Slot},
				LedgerCommitInfo: &types.UnicitySeal{Version: 1, Epoch: anchor.Epoch},
			}
			write := func() error { return bt.Add(child) }
			if operation == "InsertQc" {
				require.NoError(t, bt.Add(child))
				write = func() error { return bt.InsertQc(qc) }
			}

			store := &pausedTreePersistence{BoltDB: db, entered: make(chan struct{}), release: make(chan struct{})}
			bt.blocksDB = store
			release := sync.OnceFunc(func() { close(store.release) })
			done := make(chan struct{})
			var writeErr error
			go func() {
				defer close(done)
				writeErr = write()
			}()
			wait := func() {
				t.Helper()
				select {
				case <-done:
				case <-time.After(10 * time.Second):
					t.Fatal("tree write did not exit after releasing persistence")
				}
			}
			t.Cleanup(func() {
				release()
				wait()
			})
			select {
			case <-store.entered:
			case <-time.After(10 * time.Second):
				t.Fatal("tree write did not enter persistence")
			}

			type treeRead struct {
				block *ExecutedBlock
				qcs   []*rctypes.QuorumCert
			}
			read := make(chan treeRead, 1)
			go func() {
				block, _ := bt.FindBlock(child.GetRound())
				read <- treeRead{block, bt.RetainedQCs()}
			}()
			select {
			case got := <-read:
				if operation == "InsertQc" {
					require.Same(t, child, got.block)
				} else {
					require.Nil(t, got.block, "a pending proposal is not yet visible")
				}
				require.Empty(t, got.qcs, "a pending QC is not yet visible")
			case <-time.After(10 * time.Second):
				t.Fatal("boundary persistence blocked a tree reader")
			}

			release()
			wait()
			require.NoError(t, writeErr)
			got, err := bt.FindBlock(child.GetRound())
			require.NoError(t, err)
			require.Same(t, child, got)
			if operation == "InsertQc" {
				require.Same(t, qc, got.Qc)
				require.Same(t, qc, bt.HighQc())
			}
			require.NoError(t, db.boundary.View(func(tx *bbolt.Tx) error {
				var durable ExecutedBlock
				key := binary.BigEndian.AppendUint64(nil, child.GetRound())
				if err := types.Cbor.Unmarshal(tx.Bucket(bucketBlocks).Get(key), &durable); err != nil {
					return err
				}
				require.Equal(t, child.GetRound(), durable.GetRound())
				require.Equal(t, child.Qc, durable.Qc)
				return nil
			}))
		})
	}
}

type pausedTreePersistence struct {
	BoltDB
	entered, release chan struct{}
}

func (s *pausedTreePersistence) pause() {
	close(s.entered)
	<-s.release
}

func (s *pausedTreePersistence) CommitBlock(block *ExecutedBlock, records []rootrecords.Record, cut *CutEntry, obs []ObservationInput) error {
	s.pause()
	return s.BoltDB.CommitBlock(block, records, cut, obs)
}

func (s *pausedTreePersistence) WriteBlock(block *ExecutedBlock, root bool) error {
	s.pause()
	return s.BoltDB.WriteBlock(block, root)
}
