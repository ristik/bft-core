package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

func TestVoteKeepsItsWitnessesWithTheBranch(t *testing.T) {
	for _, mode := range []string{"vote", "child", "mirror"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			db := openSplitDB(t, path)
			require.NoError(t, db.WriteBlock(cacheBlock(49), true))
			f := newEVMFx(t, rctypes.OpRetirement)
			parent := voteBlock(1, 50, 49)
			parent.Payload.PosControls = []rctypes.PosControl{f.ctl}
			hash := f.ctl.WitnessHash
			raw, err := f.svc.Witnesses.Witness(hash)
			require.NoError(t, err)
			require.NoError(t, db.WriteBlock(&ExecutedBlock{BlockData: parent, witnesses: Witnesses{hash: raw}}, false))
			before := writeTx(t, db)
			switch mode {
			case "vote":
				require.NoError(t, voteFor(db, "vote", parent))
			case "child":
				require.NoError(t, voteFor(db, "child", voteBlock(1, 51, 50), parent))
			case "mirror":
				dir := t.TempDir()
				_, err := signerjournal.InitHome(dir)
				require.NoError(t, err)
				binding := signerjournal.Binding{Network: 5, Generation: [32]byte{7}, NodeID: "root"}
				j, err := signerjournal.CreateFirstUse(dir, binding, signerjournal.FirstUse{Statement: []byte("fresh"), Epoch: 1})
				require.NoError(t, err)
				t.Cleanup(func() { _ = j.Close() })
				require.NoError(t, j.SetGate(true, binding.Generation))
				_, message := testVote(50, "root")
				_, err = j.RecordSignedDecision(signerjournal.DecisionVote, 1, 50, []byte("vote"), message)
				require.NoError(t, err)
				require.NoError(t, db.StageVoteBlocks(branchOf(parent), 49, slog.Default()))
				require.NoError(t, db.MirrorJournalDecision(j, DecisionVote, 1, 50, 49, 50))
			}
			require.Equal(t, before+1, writeTx(t, db))
			require.NoError(t, db.Close())
			require.NoError(t, os.Remove(chainPath(path)))
			restored := openSplitDB(t, path)
			require.Equal(t, hash, keptBlocks(t, restored)[50].Payload.PosControls[0].WitnessHash)
			have, err := restored.HasWitness(hash)
			require.NoError(t, err)
			require.True(t, have)
			got, err := restored.Witness(hash)
			require.NoError(t, err)
			require.Equal(t, raw, got)
			store := &BlockStore{storage: restored, pos: f.svc}
			require.False(t, store.HasCheckpointWitness(hash))
			_, selected := store.blockServices(keptBlocks(t, restored)[50], nil)
			require.Equal(t, raw, selected[hash])
			require.NoError(t, restored.signing.Update(func(tx *bbolt.Tx) error {
				return tx.Bucket(bucketVoteWitnesses).Put(hash[:], []byte("other"))
			}))
			_, err = restored.Witness(hash)
			require.ErrorIs(t, err, ErrWitnessStore)
		})
	}
}

func TestVoteWitnessLivesUntilItsLastRow(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.WriteBlock(cacheBlock(49), true))
	f := newEVMFx(t, rctypes.OpRetirement)
	raw, err := f.svc.Witnesses.Witness(f.ctl.WitnessHash)
	require.NoError(t, err)
	require.NoError(t, db.StoreWitness(f.ctl.WitnessHash, raw))
	parent, child := voteBlock(1, 50, 49), voteBlock(1, 51, 50)
	parent.Payload.PosControls = []rctypes.PosControl{f.ctl}
	f.ctl.OrderingRound = 51
	child.Payload.PosControls = []rctypes.PosControl{f.ctl}
	require.NoError(t, voteFor(db, "first", parent))
	require.NoError(t, voteFor(db, "second", child, parent))
	check := func() {
		require.NoError(t, db.signing.View(func(tx *bbolt.Tx) error {
			b := tx.Bucket(bucketVoteWitnesses)
			require.Equal(t, 1, b.Stats().KeyN)
			require.Equal(t, raw, b.Get(f.ctl.WitnessHash[:]))
			return nil
		}))
	}
	check()
	require.NoError(t, db.WriteBlock(cacheBlock(50), true))
	next := voteBlock(1, 52, 51)
	require.NoError(t, voteFor(db, "third", next, child))
	check()
	require.NoError(t, db.WriteBlock(cacheBlock(51), true))
	require.NoError(t, voteFor(db, "fourth", voteBlock(1, 53, 52), next))
	require.NoError(t, db.signing.View(func(tx *bbolt.Tx) error {
		require.Nil(t, tx.Bucket(bucketVoteWitnesses))
		return nil
	}))
}

func TestVoteWitnessWriteFailureRefusesTheVote(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.WriteBlock(cacheBlock(49), true))
	f := newEVMFx(t, rctypes.OpRetirement)
	block := voteBlock(1, 50, 49)
	block.Payload.PosControls = []rctypes.PosControl{f.ctl}
	before := writeTx(t, db)
	mark := mustRound(t, db.GetHighestVotedRound)
	require.ErrorIs(t, voteFor(db, "vote", block), ErrWitnessStore)
	require.Equal(t, before, writeTx(t, db))
	require.Empty(t, keptBlocks(t, db))
	require.Equal(t, mark, mustRound(t, db.GetHighestVotedRound))
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Nil(t, last)
}

func BenchmarkVoteWitness(b *testing.B) {
	for _, size := range []int{0, 4096, MaxEVMWitnessBytes, MaxWitnessBytes} {
		b.Run(fmt.Sprint(size), func(b *testing.B) {
			db, err := OpenRootBoltStorageWithDurability(filepath.Join(b.TempDir(), "root.db"), RootDurability{})
			require.NoError(b, err)
			b.Cleanup(func() { _ = db.Close() })
			require.NoError(b, db.WriteBlock(cacheBlock(49), true))
			fixture := newEVMFx(b, rctypes.OpRetirement)
			if size > MaxEVMWitnessBytes {
				fixture.ctl = newCloseFx(b).ctl
			}
			b.SetBytes(int64(size))
			for i := range b.N {
				b.StopTimer()
				round := uint64(50 + i)
				block := voteBlock(1, round, round-1)
				if size > 0 {
					raw := make([]byte, size)
					binary.BigEndian.PutUint64(raw, round)
					control := fixture.ctl
					control.OrderingEpoch, control.OrderingRound = 1, round
					control.WitnessHash = sha256.Sum256(raw)
					block.Payload.PosControls = []rctypes.PosControl{control}
					require.NoError(b, db.StoreWitness(control.WitnessHash, raw))
				}
				require.NoError(b, db.StageVoteBlocks(branchOf(block), round-1, slog.Default()))
				_, message := testVote(round, "root")
				b.StartTimer()
				_, err = db.RecordSignedDecisionWithRounds(DecisionVote, 1, round, []byte("vote"), message, round-1, round)
				b.StopTimer()
				require.NoError(b, err)
			}
		})
	}
}
