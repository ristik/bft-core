package storage

import (
	"crypto/sha256"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func TestFreezeFinalityRetainsTheSelectedSubsetAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	makeEvidence := func(block, receipts, support string) FreezeEvidence {
		companion := []byte("companion for " + receipts)
		return FreezeEvidence{Ref: FreezeEvidenceRef{
			Block: sha256.Sum256([]byte(block)), Companion: sha256.Sum256(companion), Body: sha256.Sum256([]byte("same body")),
			Support: sha256.Sum256([]byte(support)), Epoch: 1, Attempt: 2,
		}, Companion: companion, Receipts: []byte(receipts), VR: []byte(support)}
	}
	a := makeEvidence("first proposal", "A B C", "support from A B C")
	b := makeEvidence("second proposal", "B C D", "support from B C D")
	require.NoError(t, db.StageFreezeEvidence(a))
	require.NoError(t, db.StageFreezeEvidence(b))
	conflict := b
	conflict.Receipts = a.Receipts
	require.ErrorIs(t, db.StageFreezeEvidence(conflict), ErrHandoffRecord)
	premature, err := db.HandoffReceipts(a.Ref.Body[:])
	require.NoError(t, err)
	require.Empty(t, premature, "a proposal must not become exportable before finality")
	require.NoError(t, db.Close())

	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	block := &ExecutedBlock{BlockData: &rctypes.BlockData{Round: 11}}
	require.ErrorContains(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{b.Ref}), "root block must have commit QC")
	final, err := db.FinalizedFreeze(a.Ref.Body[:])
	require.NoError(t, err)
	require.Nil(t, final, "the index and root block commit atomically")
	block.CommitQc = &rctypes.QuorumCert{}
	require.NoError(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{b.Ref}))
	require.NoError(t, db.Close())

	db, err = NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	final, err = db.FinalizedFreeze(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, &b, final)
	got, err := db.HandoffReceipts(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, b.Receipts, got)
	require.NoError(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{b.Ref}))
	require.ErrorIs(t, db.CommitBlockWithFreezes(block, nil, nil, nil, []FreezeEvidenceRef{a.Ref}), ErrHandoffRecord)
	got, err = db.HandoffReceipts(a.Ref.Body[:])
	require.NoError(t, err)
	require.Equal(t, b.Receipts, got)
}
