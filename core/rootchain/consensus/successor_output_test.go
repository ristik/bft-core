package consensus

import (
	"bytes"
	"crypto"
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
// only once H is final. The installation must derive it again and compare it with what this root derived for the H state root it installs,
// which the old committee's commit authenticates: the promoted output, or the one staged for that root when this root never captured H. A
// difference (the configurations changed after the vote, or a derivation is not deterministic) refuses the install; an output staged on a
// branch that did not commit checks nothing, and a root that derived nothing for that H (a fresh joiner) installs as before.
func TestInstallRequiresTheOutputThisRootVotedForAtH(t *testing.T) {
	w := newGuardWorld(t)
	// the replica holds H's checkpoint already, as a root of the old epoch does once H is final; storing it again only promotes
	root := w.f.Snapshot.CommitQc.LedgerCommitInfo.Hash
	require.Len(t, root, 32)
	checkpoint, err := types.Cbor.Marshal(storedCheckpoint{Block: w.f.Snapshot})
	require.NoError(t, err)
	other := bytes.Repeat([]byte{7}, 32)
	wrong := bytes.Repeat([]byte{9}, 32)
	refused := func(t *testing.T, r *q3Replica) {
		t.Helper()
		_, err := r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.ErrorIs(t, err, storage.ErrHandoffRecord)
		require.Nil(t, r.manager.epochAnchor, "the root stops before the anchor: no successor block is built on it")
		require.Nil(t, r.manager.blockStore().RootAnchor())
	}
	// restart is the crash of a root that staged its output at H and missed H's finality: it captured no checkpoint
	restart := func(t *testing.T, r *q3Replica) {
		t.Helper()
		r.close()
		r.mustOpen(false)
		require.NoError(t, r.trust.BindSigningAuthority(w.verifiedBoth))
	}

	// a fresh joiner derived nothing for H: its installation is the reference output
	fresh := w.replica(t)
	_, err = fresh.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
	require.NoError(t, err)
	anchor := fresh.manager.blockStore().RootAnchor()
	require.NotNil(t, anchor)
	configs, err := fresh.orchestration.ShardConfigs(anchor.Slot + 1)
	require.NoError(t, err)
	output, err := storage.SuccessorOutput(anchor.GenesisID, configs, crypto.SHA256)
	require.NoError(t, err)
	require.NotEqual(t, wrong, output)

	t.Run("staged on another branch", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, other, wrong))
		require.NoError(t, r.db.StoreHandoffCheckpoint(2, checkpoint))
		_, promoted, err := r.db.HandoffOutput(2)
		require.NoError(t, err)
		require.Nil(t, promoted, "the branch that did not commit promotes nothing")
		staged, err := r.db.StagedHandoffOutput(2, other)
		require.NoError(t, err)
		require.Nil(t, staged, "and its staged output is gone")
		_, err = r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.NoError(t, err)
	})

	t.Run("promoted and different", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, root, wrong))
		require.ErrorIs(t, r.db.StageHandoffOutput(2, root, other), storage.ErrHandoffRecord, "one state, two outputs")
		require.NoError(t, r.db.StageHandoffOutput(2, other, other))
		require.NoError(t, r.db.StoreHandoffCheckpoint(2, checkpoint))
		promotedRoot, promoted, err := r.db.HandoffOutput(2)
		require.NoError(t, err)
		require.Equal(t, wrong, promoted)
		require.Equal(t, []byte(root), promotedRoot)
		require.NoError(t, r.db.StageHandoffOutput(2, other, wrong), "after the promotion nothing more is staged")
		_, promoted, err = r.db.HandoffOutput(2)
		require.NoError(t, err)
		require.Equal(t, wrong, promoted)
		refused(t, r)
	})

	t.Run("promoted and equal", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, root, output))
		require.NoError(t, r.db.StoreHandoffCheckpoint(2, checkpoint))
		_, err := r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.NoError(t, err)
	})

	// a peer's package after a restart, without local capture: the output staged for the authenticated H root is the one compared
	t.Run("not captured, staged and different", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, root, wrong))
		require.NoError(t, r.db.StageHandoffOutput(2, other, output))
		restart(t, r)
		refused(t, r)
	})
	t.Run("not captured, staged and equal", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, root, output))
		require.NoError(t, r.db.StageHandoffOutput(2, other, wrong))
		restart(t, r)
		_, err := r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.NoError(t, err)
	})
	t.Run("not captured, staged only for another branch", func(t *testing.T) {
		r := w.replica(t)
		require.NoError(t, r.db.StageHandoffOutput(2, other, wrong))
		restart(t, r)
		_, err := r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
		require.NoError(t, err)
	})
}
