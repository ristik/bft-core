package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

func TestCheckpointFollowerStoreRejectsAMissingMarker(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
	require.NoError(t, db.BindSigningRule(make([]byte, 32)))
	version, err := db.getVersion()
	require.NoError(t, err)
	require.EqualValues(t, checkpointFollowerDBVersion, version)
	require.NotEqual(t, currentDBVersion, version)
	require.NotEqual(t, boundDBVersion, version)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketMetadata).Delete(checkpointEntryKey) }))
	require.NoError(t, db.Close())
	_, err = NewBoltStorage(path)
	require.ErrorContains(t, err, "invalid checkpoint follower entry ID")
}
