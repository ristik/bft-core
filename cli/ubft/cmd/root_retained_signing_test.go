package cmd

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

func TestCheckRetainedRootSigningRefusesMissingBoundFaultRecord(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, rootDBFileName)
	db, err := storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
	require.NoError(t, err)
	id, err := db.SigningStoreID()
	require.NoError(t, err)
	require.NoError(t, db.Close())

	check := func() error {
		cmd := checkRetainedRootSigningCmd(&baseFlags{HomeDir: home})
		cmd.SetArgs([]string{"--signing-store-id", hex.EncodeToString(id)})
		return cmd.Execute()
	}
	require.ErrorIs(t, check(), ErrSigningFaultRecord)
	db, err = storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
	require.NoError(t, err)
	faultPath := storage.SigningFaultsPath(path)
	faults, err := openSigningFaultLog(faultPath, db)
	require.NoError(t, err)
	require.NoError(t, faults.initializeCheckpointFaults())
	require.NoError(t, db.Close())
	require.NoError(t, check())
	require.NoError(t, os.Remove(faultPath))
	require.ErrorIs(t, check(), ErrSigningFaultRecord)
	require.NoFileExists(t, faultPath, "read-only admission cannot replace the fault record")
}
