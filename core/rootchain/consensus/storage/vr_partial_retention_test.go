package storage_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// The block that orders a handoff retains the candidate in two encodings, one write after the other. A root that stopped between them reads the
// view from the bytes it has, and retains the rest when it executes the block again. The committed control asks other roots for the body only.
func TestPartialVRRetentionIsCompleted(t *testing.T) {
	f := newVXPartitions(t, nil, false)
	g := f.genesis()
	h := f.must(g, f.handoff(g, 11, 1_010, f.freezeV5(0)))
	body, _, v5, v6, ok := storage.VRRetainedForTest(h)
	require.True(t, ok)
	id := f.q3.Identity()

	db, store := boltStore(t)
	need, err := storage.EvidenceNeedIn(db, h.ShardState.Control)
	require.NoError(t, err)
	require.True(t, need.NeedBody)
	require.Empty(t, need.Digest, "a committed control names no candidate to fetch")

	require.NoError(t, db.StoreHandoffBody(id[:], body))
	require.NoError(t, db.StoreHandoffVRCandidate(id[:], v6))
	view, err := storage.RetainedCandidateViewForTest(db, id[:])
	require.NoError(t, err)
	require.Equal(t, v5, view, "an acknowledgement reads the view of the v6 bytes")

	staged := storage.StagedEvidence{BodyID: id[:], Body: []byte("another body")}
	require.ErrorIs(t, staged.ConflictsWith(db), storage.ErrAssignmentHistory)
	got, err := staged.Overlay(db).(interface{ HandoffBody([]byte) ([]byte, error) }).HandoffBody(id[:])
	require.NoError(t, err)
	require.Equal(t, body, got, "the overlay reads the durable value first")

	require.NoError(t, storage.RetainVRFreezeForTest(store, h.BlockData, h))
	got, err = db.HandoffCandidate(id[:])
	require.NoError(t, err)
	require.Equal(t, v5, got)
}
