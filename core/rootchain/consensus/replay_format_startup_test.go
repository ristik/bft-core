package consensus

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

// A home an older binary imported is refused when the root starts, before anything reads its store: the store is written here as that binary
// left it (a follower entry and no replay format mark), and the manager is never built over it. A store this binary marked builds.
func TestTheManagerRefusesAStoreAnOlderBinaryImported(t *testing.T) {
	obs := testobservability.Default(t)
	trust, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	build := func(db storage.BoltDB) error {
		_, err := NewConsensusManager("root", trust, nil, testnetwork.NewRootMockNetwork(), nil, db, obs, storage.GenesisPins{})
		return err
	}

	// the follower an older binary imported: its entry and store version, and no replay format mark
	path := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.MarkCheckpointImport([32]byte{1}, 3))
	require.NoError(t, db.FinishCheckpointImport())
	require.NoError(t, db.Close())
	raw, err := bbolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket([]byte("metadata"))
		require.NotNil(t, meta.Get([]byte("vr/replay-format")), "this binary marks the follower it imports")
		return meta.Delete([]byte("vr/replay-format"))
	}))
	require.NoError(t, raw.Close())
	db, err = storage.NewBoltStorage(path)
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	err = build(db)
	require.ErrorIs(t, err, storage.ErrLegacyReplay)
	require.Contains(t, err.Error(), "re-import into a fresh store")

	marked, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "marked.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = marked.Close() })
	require.NoError(t, marked.MarkCheckpointImport([32]byte{1}, 3))
	require.NoError(t, marked.FinishCheckpointImport())
	require.NoError(t, marked.CheckReplayFormat())
	if err := build(marked); err != nil {
		require.NotErrorIs(t, err, storage.ErrLegacyReplay, "a store this binary marked passes the format check")
	}
}
