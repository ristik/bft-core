package consensus

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3process"
)

// malformedResponses are copies of a checkpoint in which the last response of the shard at index i is malformed. The committed state root does not
// cover the responses, so everything else about the checkpoint still verifies.
func malformedResponses(head *abdrc.CommittedBlock, i int) map[string]*abdrc.CommittedBlock {
	changed := func(edit func(si *abdrc.ShardInfo)) *abdrc.CommittedBlock {
		out := *head
		out.ShardInfo = append([]abdrc.ShardInfo(nil), head.ShardInfo...)
		edit(&out.ShardInfo[i])
		return &out
	}
	return map[string]*abdrc.CommittedBlock{
		"a certificate without its technical record": changed(func(si *abdrc.ShardInfo) { si.TR = nil }),
		"a technical record without its certificate": changed(func(si *abdrc.ShardInfo) { si.UC = nil }),
		"no response": changed(func(si *abdrc.ShardInfo) { si.UC, si.TR = nil, nil }),
		"a certificate without its seal": changed(func(si *abdrc.ShardInfo) {
			uc := *si.UC
			uc.UnicitySeal = nil
			si.UC = &uc
		}),
		"an empty technical record": changed(func(si *abdrc.ShardInfo) {
			tr := *si.TR
			tr.Leader = ""
			si.TR = &tr
		}),
	}
}

// A root takes the shards' last responses over with the checkpoint. A package with a malformed one is refused before anything is stored, for a root-only
// and for an assignment-bearing activation, and the same root then installs the honest package.
func TestActivationRefusesACheckpointWithAMalformedResponse(t *testing.T) {
	ctx := context.Background()
	for kind, o := range map[string]q3fixture.Options{"root-only": {}, "coupled": {Assignment: true}} {
		f := q3fixture.New(t, o)
		r := newQ3Replica(t, f, f.NewNodes[0])
		r.mustOpen(true)
		t.Cleanup(r.close)
		require.NoError(t, r.rt.Recover(ctx))
		honest := r.bundle()
		for name, head := range malformedResponses(honest.Snapshot, 0) {
			b := honest
			b.Snapshot = head
			require.ErrorIs(t, r.rt.Authenticate(b), handoffdelivery.ErrBundle, "%s: %s", kind, name)
			require.ErrorIs(t, r.rt.Activate(ctx, b), handoffdelivery.ErrBundle, "%s: %s", kind, name)
			_, staged, err := r.rt.StagedBundleAt(ctx, f.Claim.Epoch)
			require.NoError(t, err)
			require.False(t, staged, "%s: %s", kind, name)
			_, err = r.trust.GetByEpoch(f.Claim.Epoch)
			require.ErrorIs(t, err, tbstore.ErrNotFound, "%s: %s", kind, name)
			require.Nil(t, r.manager.epochAnchor, "%s: %s", kind, name)
		}
		require.NoError(t, r.rt.Activate(ctx, honest), kind)
		require.EqualValues(t, f.Claim.Epoch, r.rt.ActiveEpoch(), kind)
	}
}

// The profile-2 install, which reads a V2 bundle, has the same rule.
func TestInstallEpochBundleRefusesACheckpointWithAMalformedResponse(t *testing.T) {
	replicas, _, _ := newAnchorReplicas(t, 4)
	var source *anchorReplica
	for id, replica := range replicas {
		if replica.oldSigners[id.String()] != nil {
			source = replica
			break
		}
	}
	require.NotNil(t, source)
	honest := laterSuffixBundle(t, source)
	cm := stoppedHandoffReplica(t, source)
	for name, head := range malformedResponses(honest.Snapshot, 0) {
		b := honest
		b.Snapshot = head
		require.ErrorIs(t, cm.CheckEpochBundle(b), handoffdelivery.ErrBundle, name)
		_, err := cm.InstallEpochBundle(b)
		require.ErrorIs(t, err, handoffdelivery.ErrBundle, name)
		require.Nil(t, cm.epochAnchor, name)
	}
	_, err := cm.InstallEpochBundle(honest)
	require.NoError(t, err)
}

// A root whose journal holds such a package, stored by a version that did not check it, starts. That version stored the successor's trust base too before
// it stopped in the middle of the installation, so the root has it in the one case and not in the other. It runs in the old epoch, does not serve the
// package, installs an honest one, and later starts find only that one.
func TestARootReplacesAStoredActivationWithAMalformedResponse(t *testing.T) {
	ctx := context.Background()
	f := q3fixture.New(t, q3fixture.Options{})
	for name, head := range malformedResponses(f.Snapshot, 0) {
		for _, partlyInstalled := range []bool{false, true} {
			r := newQ3Replica(t, f, f.NewNodes[0])
			r.mustOpen(true)
			t.Cleanup(r.close)
			require.NoError(t, r.rt.Recover(ctx))
			bad := r.bundle()
			bad.Snapshot = head
			q3process.StoreStage(t, r.journalDB, f.Claim, bad)
			r.close()

			r.mustOpen(true)
			if partlyInstalled {
				e, ok := r.rt.Activated(f.Claim.Epoch)
				require.True(t, ok)
				cfg, _ := e.Config()
				projected := e.Projection()
				oldID, err := f.Old.Hash(r.manager.params.HashAlgorithm)
				require.NoError(t, err)
				projected.PreviousEntryHash = oldID
				_, err = r.trust.InstallVerified(projected, votesig.Config{Scheme: cfg.SigningScheme, Network: cfg.Network, Genesis: cfg.Genesis, UTB: cfg.UTB()})
				require.NoError(t, err)
				r.close()
				r.mustOpen(true)
			}
			for range 2 { // a restart before an honest package arrived changes nothing
				require.NoError(t, r.rt.Recover(ctx), name)
				epoch, cause := r.rt.SetAside()
				require.Equal(t, f.Claim.Epoch, epoch, name)
				require.ErrorIs(t, cause, handoffdelivery.ErrBundle, name)
				require.Zero(t, r.rt.ActiveEpoch(), name)
				require.Nil(t, r.manager.epochAnchor, name)
				require.EqualValues(t, 1, r.manager.InstalledRootEpoch(), name)
				_, staged, err := r.rt.StagedBundleAt(ctx, f.Claim.Epoch)
				require.NoError(t, err)
				require.False(t, staged, name)
				require.ErrorIs(t, r.rt.Activate(ctx, bad), handoffdelivery.ErrBundle, name)
				r.close()
				r.mustOpen(true)
			}
			require.NoError(t, r.rt.Recover(ctx), name)
			require.NoError(t, r.rt.Activate(ctx, r.bundle()), name)
			require.Equal(t, f.Claim.Epoch, r.rt.ActiveEpoch(), name)
			r.startConsensus()
			r.close()

			r.mustOpen(true)
			require.NoError(t, r.rt.Recover(ctx), name)
			require.Equal(t, f.Claim.Epoch, r.rt.ActiveEpoch(), name)
			epoch, _ := r.rt.SetAside()
			require.Zero(t, epoch, name)
			r.close()
		}
	}
}
