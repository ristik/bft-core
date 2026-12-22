package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"go.etcd.io/bbolt"
)

func TestRootSigningStoreResumesPendingMigration(t *testing.T) {
	for _, stage := range []string{"before create", "empty installed file", "partial installed file", "initialized installed file", "empty temp", "partial temp", "initialized temp", "copied temp", "after copy"} {
		t.Run(stage, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			db, err := NewBoltStorage(path)
			require.NoError(t, err)
			_, message := testVote(8, "root")
			statement := []byte("vote eight")
			require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 8, statement, message, 7, 8)))
			marker := append([]byte{signingMigrationPending}, bytes.Repeat([]byte{9}, 32)...)
			require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return setSigningMigration(tx, marker) }))
			// These are the on-disk interruptions of first-use creation:
			// before metadata, partial metadata, an initialized Bolt, a
			// committed copy awaiting rename, and the final installed copy
			// awaiting the source's binding-done commit.
			sidecar := signingPath(path)
			if stage == "empty temp" || stage == "partial temp" || stage == "initialized temp" || stage == "copied temp" {
				sidecar += ".init"
			}
			switch stage {
			case "empty installed file", "empty temp":
				require.NoError(t, os.WriteFile(sidecar, nil, 0600))
			case "partial installed file", "partial temp":
				// Creation can stop with only part of the first metapage.
				require.NoError(t, os.WriteFile(sidecar, bytes.Repeat([]byte{0}, 80), 0600))
			case "initialized installed file", "initialized temp", "copied temp", "after copy":
				signing, err := bbolt.Open(sidecar, 0600, nil)
				require.NoError(t, err)
				if stage == "after copy" || stage == "copied temp" {
					require.NoError(t, db.db.View(func(src *bbolt.Tx) error {
						return signing.Update(func(dst *bbolt.Tx) error { return copySigningStore(src, dst, marker[1:]) })
					}))
				}
				require.NoError(t, signing.Close())
			}
			require.NoError(t, db.Close())

			restored, err := OpenRootBoltStorage(path)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, restored.Close()) })
			got, recorded, err := restored.SignedDecision(DecisionVote, 1, 8)
			require.NoError(t, err)
			require.Equal(t, statement, got)
			require.Equal(t, message, recorded)
			require.EqualValues(t, 8, mustRound(t, restored.GetHighestVotedRound))
			_, err = os.Stat(signingPath(path) + ".init")
			require.ErrorIs(t, err, os.ErrNotExist)
			require.NoError(t, restored.db.View(func(tx *bbolt.Tx) error {
				require.Equal(t, signingMigrationDone, tx.Bucket(bucketMetadata).Get(keySigningStore)[0])
				return nil
			}))
		})
	}
}

func TestRootSigningStoreMigrationPreservesTheLastDecision(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	rule := []byte("pinned protocol")
	require.NoError(t, db.BindSigningRule(rule))
	p := ProposalRecord{Epoch: 1, Round: 5, Hash: [32]byte{1}}
	require.NoError(t, db.ReserveProposal(p))
	vote, message := testVote(5, "root")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("vote five"), message, 4, 5)))
	require.NoError(t, db.Close())

	db, err = OpenRootBoltStorage(path)
	require.NoError(t, err)
	require.NotSame(t, db.db, db.signingDB())
	require.NoError(t, db.BindSigningRule(rule))
	require.ErrorIs(t, db.BindSigningRule([]byte("different protocol")), ErrSigningRule)
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, vote, last)
	got, err := db.ReadProposalRecord()
	require.NoError(t, err)
	require.Equal(t, p, got)
	_, err = db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("another decision"), message, 4, 5)
	require.ErrorIs(t, err, ErrDecisionConflict)
	before, err := db.getVersion()
	require.NoError(t, err)
	require.NotZero(t, before&splitSigningVersionBit)
	require.NoError(t, db.ReserveProposal(ProposalRecord{Epoch: 1, Round: 6, Hash: [32]byte{2}}))
	require.NoError(t, db.Close())

	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	got, err = db.ReadProposalRecord()
	require.NoError(t, err)
	require.EqualValues(t, 6, got.Round)
	require.EqualValues(t, 5, mustRound(t, db.GetHighestVotedRound))
}

func TestRootSigningStoreRefusesAMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.SetHighestVotedRound(8))
	require.NoError(t, db.Close())
	sidecar := signingPath(path)
	require.NoError(t, os.Rename(sidecar, sidecar+".saved"))
	_, err = OpenRootBoltStorage(path)
	require.ErrorIs(t, err, os.ErrNotExist)
	require.NoFileExists(t, sidecar)
	require.NoError(t, os.Rename(sidecar+".saved", sidecar))

	require.NoError(t, os.Rename(path, path+".saved"))
	_, err = OpenRootBoltStorage(path)
	require.ErrorContains(t, err, "no binding")
	require.NoFileExists(t, path)
}

func TestRetainedRootStoreCannotInitializeReplacementSigningHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	id, err := db.SigningStoreID()
	require.NoError(t, err)
	require.Len(t, id, 32)
	require.NoError(t, db.SetHighestVotedRound(8))
	require.NoError(t, db.Close())

	wrong := bytes.Repeat([]byte{9}, 32)
	_, err = OpenRootBoltStorageWithDurability(path, RootDurability{RetainedSigningID: wrong})
	require.ErrorContains(t, err, "original completed signing-store binding")
	db, err = OpenRootBoltStorageWithDurability(path, RootDurability{RetainedSigningID: id})
	require.NoError(t, err)
	require.NoError(t, db.Close())

	for _, pathToRemove := range []string{path, signingPath(path)} {
		require.NoError(t, os.Rename(pathToRemove, pathToRemove+".saved"))
		_, err := OpenRootBoltStorageWithDurability(path, RootDurability{RetainedSigningID: id})
		require.ErrorIs(t, err, os.ErrNotExist)
		require.NoFileExists(t, pathToRemove)
		require.NoError(t, os.Rename(pathToRemove+".saved", pathToRemove))
	}

	uninitialized := filepath.Join(t.TempDir(), "zero-length.db")
	require.NoError(t, os.WriteFile(uninitialized, nil, 0600))
	_, err = OpenRootBoltStorageWithDurability(uninitialized, RootDurability{RetainedSigningID: id})
	require.ErrorContains(t, err, "existing nonempty regular file")
	info, err := os.Stat(uninitialized)
	require.NoError(t, err)
	require.Zero(t, info.Size())
}

func TestRootSigningStoreResumesAnIncompleteAnchorTransition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorage(path)
	require.NoError(t, err)
	vote, message := testVote(5, "root")
	require.NoError(t, errOf(db.RecordSignedDecisionWithRounds(DecisionVote, 1, 5, []byte("first epoch"), message, 4, 5)))
	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 7, StateRoot: bytes.Repeat([]byte{2}, 32)}
	root := &ExecutedBlock{BlockData: &rctypes.BlockData{Version: 3, Epoch: 2, Round: 7, Payload: &rctypes.Payload{Version: 3}, Anchor: anchor}}
	require.NoError(t, db.installEpochAnchorRootWithFault(root, anchor, nil, nil))
	last, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, vote, last, "the process stopped before updating the signing epoch")
	require.NoError(t, db.Close())

	db, err = OpenRootBoltStorage(path)
	require.NoError(t, err)
	last, err = db.ReadLastVote()
	require.NoError(t, err)
	require.Nil(t, last)
	require.Equal(t, anchor.Slot, mustRound(t, db.GetHighestVotedRound))
	statement, recorded, err := db.SignedDecision(DecisionVote, 1, 5)
	require.NoError(t, err)
	require.Equal(t, []byte("first epoch"), statement)
	require.Equal(t, message, recorded)
	// An older chain boundary cannot move the authoritative epoch back.
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Delete(keyEpochAnchor) }))
	require.NoError(t, db.Close())
	_, err = OpenRootBoltStorage(path)
	require.ErrorContains(t, err, "different epoch anchors")
}

func TestRootSigningStoreTransferLeavesAuthorityIntactOnUnreadableLock(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := OpenRootBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketBlocks).Put([]byte("block"), []byte{0xff})
	}))
	_, err = db.FenceSignerTransfer([32]byte{1})
	require.Error(t, err)
	destination, err := db.SignerTransferred()
	require.NoError(t, err)
	require.Empty(t, destination)
}
