package consensus

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// checkpointAt is the checkpoint with another block time. The committed state root does not cover the block's time, so everything else about
// the checkpoint still verifies.
func checkpointAt(head *abdrc.CommittedBlock, timestamp uint64) *abdrc.CommittedBlock {
	changed, block := *head, *head.Block
	block.Timestamp = timestamp
	changed.Block = &block
	return &changed
}

// checkpointSealedAt is the checkpoint with another block time and a commit certificate whose seal carries the same time. The certificate
// travels beside the commit proof and nothing verifies it, so only the verified proof's seal can tell (#1511, ruling 1).
func checkpointSealedAt(head *abdrc.CommittedBlock, timestamp uint64) *abdrc.CommittedBlock {
	changed := checkpointAt(head, timestamp)
	qc := *head.CommitQc
	seal := *qc.LedgerCommitInfo
	seal.Timestamp = timestamp
	qc.LedgerCommitInfo = &seal
	changed.CommitQc = &qc
	return changed
}

// otherCheckpointTimes are block times that differ from the time the commit certificate's seal carries.
func otherCheckpointTimes(head *abdrc.CommittedBlock) map[string]uint64 {
	sealed := head.CommitQc.LedgerCommitInfo.Timestamp
	return map[string]uint64{"ten years ahead": sealed + 10*365*86400, "a second ahead": sealed + 1, "a second behind": sealed - 1, "none": 0}
}

// The successor's first block is measured against the time of the checkpoint's block, so a root takes it only as the commit certificate's
// seal carries it. A package with another time is refused before anything is staged; the same root then installs the honest package and votes
// on the first proposal of the new epoch.
func TestActivationRequiresTheCheckpointTimeTheCertificateSeals(t *testing.T) {
	ctx := context.Background()
	c := newQ3Cluster(t, q3fixture.Options{})
	c.replicas[0].activate()
	anchor := c.replicas[0].manager.epochAnchor
	lead, err := c.replicas[0].manager.leaderSelector.GetLeaderForRound(anchor.Slot + 1)
	require.NoError(t, err)
	var receiver *q3Replica
	for _, r := range c.replicas[1:] {
		if receiver == nil && r.id() != lead {
			receiver = r
			continue
		}
		r.activate()
	}
	require.NotNil(t, receiver)
	require.NoError(t, receiver.rt.Recover(ctx))

	honest := receiver.bundle()
	for name, timestamp := range otherCheckpointTimes(honest.Snapshot) {
		b := honest
		b.Snapshot = checkpointAt(honest.Snapshot, timestamp)
		require.ErrorIs(t, receiver.rt.Authenticate(b), handoffdelivery.ErrBundle, name)
		sealed := honest
		sealed.Snapshot = checkpointSealedAt(honest.Snapshot, timestamp)
		require.ErrorIs(t, receiver.rt.Authenticate(sealed), handoffdelivery.ErrBundle, name+", with a certificate of the same time")
		require.ErrorIs(t, receiver.rt.Activate(ctx, sealed), handoffdelivery.ErrBundle, name+", with a certificate of the same time")
		require.ErrorIs(t, receiver.rt.Activate(ctx, b), handoffdelivery.ErrBundle, name)
		_, staged, err := receiver.rt.StagedBundleAt(ctx, 2)
		require.NoError(t, err)
		require.False(t, staged, name)
		require.Nil(t, receiver.manager.epochAnchor, name)
	}

	require.NoError(t, receiver.rt.Activate(ctx, honest))
	receiver.startConsensus()
	require.Equal(t, anchor, receiver.manager.epochAnchor)
	leader := c.byID(lead)
	leader.manager.processNewRoundEvent(ctx)
	require.NoError(t, receiver.manager.onProposalMsg(ctx, leader.net.WaitRootProposal(t)))
	require.Len(t, receiver.net.SentMessages(network.ProtocolRootVote), 1, "the root votes on the first block of the new epoch")
}

// The install itself refuses the same packages: it is what a startup calls to finish an activation its journal had staged.
func TestInstallVerifiedEpochRequiresTheCheckpointTimeTheCertificateSeals(t *testing.T) {
	w := newGuardWorld(t)
	r := w.replica(t)
	for name, timestamp := range otherCheckpointTimes(w.f.Snapshot) {
		head := checkpointAt(w.f.Snapshot, timestamp)
		require.ErrorIs(t, r.manager.CheckVerifiedEpoch(w.activated, w.f.Proof, head, nil), handoffdelivery.ErrBundle, name)
		sealed := checkpointSealedAt(w.f.Snapshot, timestamp)
		require.ErrorIs(t, r.manager.CheckVerifiedEpoch(w.activated, w.f.Proof, sealed, nil), handoffdelivery.ErrBundle, name+", with a certificate of the same time")
		_, err := r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, head, nil)
		require.ErrorIs(t, err, handoffdelivery.ErrBundle, name)
		_, err = r.trust.GetByEpoch(2)
		require.ErrorIs(t, err, tbstore.ErrNotFound, name)
		require.Nil(t, r.manager.epochAnchor, name)
	}
	_, err := r.manager.InstallVerifiedEpoch(w.activated, w.f.Proof, w.f.Snapshot, nil)
	require.NoError(t, err)
}

// The profile-2 install, which reads a V2 bundle, has the same rule.
func TestInstallEpochBundleRequiresTheCheckpointTimeTheCertificateSeals(t *testing.T) {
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
	for name, timestamp := range otherCheckpointTimes(honest.Snapshot) {
		b := honest
		b.Snapshot = checkpointAt(honest.Snapshot, timestamp)
		require.ErrorIs(t, cm.CheckEpochBundle(b), handoffdelivery.ErrBundle, name)
		_, err := cm.InstallEpochBundle(b)
		require.ErrorIs(t, err, handoffdelivery.ErrBundle, name)
		require.Nil(t, cm.epochAnchor, name)
	}
	_, err := cm.InstallEpochBundle(honest)
	require.NoError(t, err)
}
