package storage_test

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
)

// The VR retention of a candidate v6 is two writes (the v6 bytes, then the v5 view). An interrupted retention is completed from either partial
// state (#1381 review): with the v6 bytes only, the view is derived from them and checked; with the v5 view only, the v6 bytes are reported
// missing and their retention completes it. An acknowledgement reads the view of retained v6 bytes as well. The control is the endorsed state
// of an admitted Freeze v5, which binds the digest of the canonical v6 bytes.
func TestPartialVRRetentionIsCompleted(t *testing.T) {
	f := newVXPartitions(t, nil, false)
	g := f.genesis()
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	fz := f.must(prep, f.block(prep, 12, 1_020, [][]byte{f.record("freeze", 0, 12).Bytes(), f.freezeV5(0)}))
	body, _, v5, v6, ok := storage.VRRetainedForTest(fz)
	require.True(t, ok)
	control := fz.ShardState.Control
	digest := sha256.Sum256(v6)
	require.Equal(t, digest[:], control.CandidateDigest)
	id := f.q3.Identity()

	t.Run("v6 only", func(t *testing.T) {
		db, _ := boltStore(t)
		require.NoError(t, db.StoreHandoffBody(id[:], body))
		require.NoError(t, db.StoreHandoffVRCandidate(id[:], v6))
		view, err := storage.RetainedCandidateViewForTest(db, id[:])
		require.NoError(t, err)
		require.Equal(t, v5, view, "an acknowledgement reads the view of the v6 bytes")
		need, err := storage.EvidenceNeedIn(db, control)
		require.NoError(t, err)
		require.False(t, need.Missing(), "the candidate is held")
		got, err := db.HandoffCandidate(id[:])
		require.NoError(t, err)
		require.Equal(t, v5, got, "and the view is retained, derived from the v6 bytes")
	})
	t.Run("v5 only", func(t *testing.T) {
		db, _ := boltStore(t)
		require.NoError(t, db.StoreHandoffBody(id[:], body))
		require.NoError(t, db.StoreHandoffCandidate(id[:], v5))
		need, err := storage.EvidenceNeedIn(db, control)
		require.NoError(t, err)
		require.Equal(t, digest[:], need.Digest, "the v6 bytes are fetched")
		staged, err := storage.CheckStagedEvidence(need, nil, v6)
		require.NoError(t, err)
		require.NoError(t, storage.RetainEvidenceIn(db, staged), "the retry completes the retention")
		need, err = storage.EvidenceNeedIn(db, control)
		require.NoError(t, err)
		require.False(t, need.Missing())
		got, err := db.HandoffVRCandidate(id[:])
		require.NoError(t, err)
		require.Equal(t, v6, got)
	})
	t.Run("nothing", func(t *testing.T) {
		db, _ := boltStore(t)
		need, err := storage.EvidenceNeedIn(db, control)
		require.NoError(t, err)
		require.True(t, need.NeedBody)
		require.Equal(t, digest[:], need.Digest)
		staged, err := storage.CheckStagedEvidence(need, body, v6)
		require.NoError(t, err)
		require.NoError(t, storage.RetainEvidenceIn(db, staged))
		need, err = storage.EvidenceNeedIn(db, control)
		require.NoError(t, err)
		require.False(t, need.Missing())
	})
}
