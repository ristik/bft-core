package consensus

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

// storedCheckpoint is the store's canonical checkpoint encoding (storage.canonicalCheckpoint).
type storedCheckpoint struct {
	_     struct{} `cbor:",toarray"`
	Block *abdrc.CommittedBlock
	Path  *types.UnicityTreeCertificate
}

// #1511, ruling 5: the output the final check derived for H is staged by branch and promoted when H's checkpoint is captured, which happens
// only once H is final. The installation must derive it again. A promoted output that differs (the configurations changed after the vote,
// or a derivation is not deterministic) refuses the install; an output staged on a branch that did not commit is dropped and checks
// nothing.
func TestInstallRequiresTheOutputThisRootVotedForAtH(t *testing.T) {
	w := newGuardWorld(t)
	// the replica holds H's checkpoint already, as a root of the old epoch does once H is final; storing it again only promotes
	root := w.f.Snapshot.CommitQc.LedgerCommitInfo.Hash
	require.Len(t, root, 32)
	checkpoint, err := types.Cbor.Marshal(storedCheckpoint{Block: w.f.Snapshot})
	require.NoError(t, err)
	other := bytes.Repeat([]byte{7}, 32)
	wrong := bytes.Repeat([]byte{9}, 32)

	t.Run("staged on another branch", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, other, wrong))
		require.NoError(t, r.db.StoreHandoffCheckpoint(2, checkpoint))
		promoted, err := r.db.HandoffOutput(2)
		require.NoError(t, err)
		require.Nil(t, promoted, "the branch that did not commit promotes nothing")
		_, err = r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.NoError(t, err)
	})

	t.Run("promoted and different", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, root, wrong))
		require.ErrorIs(t, r.db.StageHandoffOutput(2, root, other), storage.ErrHandoffRecord, "one state, two outputs")
		require.NoError(t, r.db.StageHandoffOutput(2, other, other))
		require.NoError(t, r.db.StoreHandoffCheckpoint(2, checkpoint))
		promoted, err := r.db.HandoffOutput(2)
		require.NoError(t, err)
		require.Equal(t, wrong, promoted)
		require.NoError(t, r.db.StageHandoffOutput(2, other, wrong), "after the promotion nothing more is staged")
		promoted, err = r.db.HandoffOutput(2)
		require.NoError(t, err)
		require.Equal(t, wrong, promoted)

		_, err = r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.ErrorIs(t, err, storage.ErrHandoffRecord)
		require.Nil(t, r.manager.epochAnchor, "the root stops before the anchor: no successor block is built on it")
		require.Nil(t, r.manager.blockStore().RootAnchor())
	})
}
