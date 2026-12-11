package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"
)

// A store that bound its signing rule is exactly the store of a checkpoint-voting generation, and an offline tool must still read it: the
// read-only opener accepts every version the writable one does, and still refuses one written by a newer executable.
func TestOpenBoltStorageReadOnlyReadsEverySupportedVersion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(*testing.T, BoltDB)
		version uint64
	}{
		{"plain", func(*testing.T, BoltDB) {}, currentDBVersion},
		{"bound signing rule", func(t *testing.T, db BoltDB) {
			require.NoError(t, db.BindSigningRule(make([]byte, 32)))
		}, boundDBVersion},
		{"checkpoint follower", func(t *testing.T, db BoltDB) {
			require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
		}, checkpointFollowerDBVersion},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "rootchain.db")
			db, err := NewBoltStorage(path)
			require.NoError(t, err)
			tc.prepare(t, db)
			require.NoError(t, db.Close())

			ro, err := OpenBoltStorageReadOnly(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, ro.Close()) }()
			version, err := ro.getVersion()
			require.NoError(t, err)
			require.Equal(t, tc.version, version)
			count, err := ro.RecordCount()
			require.NoError(t, err)
			require.Zero(t, count)
		})
	}
}

func TestOpenBoltStorageReadOnlyRefusesANewerVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return setVersion(tx, signerTransferredDBVersion+1) }))
	require.NoError(t, db.Close())

	_, err = OpenBoltStorageReadOnly(path)
	require.ErrorContains(t, err, "unsupported root database version")
}
