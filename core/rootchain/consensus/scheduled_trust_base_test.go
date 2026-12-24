package consensus

import (
	"crypto"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Without the handoff profile a root has one committee: a trust base of a later epoch refuses the start, instead of being ignored.
func TestScheduledTrustBaseNeedsTheHandoffProfile(t *testing.T) {
	node := testutils.NewTestNode(t)
	id := node.PeerConf.ID.String()
	first := testtrustbase.NewTrustBaseFromSigners(t, map[string]abcrypto.Signer{id: node.Signer}).(*types.RootTrustBaseV1)
	obs := testobservability.Default(t)
	dir := t.TempDir()
	orchestration, err := partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, orchestration.Close()) })
	db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	store, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
	require.NoError(t, err)
	require.NoError(t, store.Store(first))
	start := func() error {
		_, err := NewConsensusManager(node.PeerConf.ID, store, orchestration, testnetwork.NewRootMockNetwork(), node.Signer, db, obs, storage.GenesisPins{})
		return err
	}
	require.NoError(t, start())

	previous, err := first.Hash(crypto.SHA256)
	require.NoError(t, err)
	verifier, err := node.Signer.Verifier()
	require.NoError(t, err)
	second, err := types.NewTrustBase(5, []*types.NodeInfo{testtrustbase.NewNodeInfoFromVerifier(t, id, verifier)},
		types.WithEpoch(2), types.WithEpochStart(10), types.WithPreviousTrustBaseHash(previous))
	require.NoError(t, err)
	require.NoError(t, second.Sign(id, node.Signer))
	require.NoError(t, store.Store(second))
	require.ErrorIs(t, start(), ErrScheduledTrustBase)
}
