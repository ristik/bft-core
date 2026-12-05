package consensus

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	handoffdelivery "github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// withShardInfo is the checkpoint with its first shard's entry changed. The committed state root covers neither the certificate nor the
// technical record of a shard's last response, so the rest of the checkpoint still verifies.
func withShardInfo(head *abdrc.CommittedBlock, change func(*abdrc.ShardInfo)) *abdrc.CommittedBlock {
	changed := *head
	changed.ShardInfo = slices.Clone(head.ShardInfo)
	d := changed.ShardInfo[0]
	uc, tr := *d.UC, *d.TR
	seal := *uc.UnicitySeal
	seal.Signatures = cloneSignatures(seal.Signatures)
	uc.UnicitySeal = &seal
	d.UC, d.TR = &uc, &tr
	change(&d)
	changed.ShardInfo[0] = d
	return &changed
}

func cloneSignatures(m types.SignatureMap) types.SignatureMap {
	out := make(types.SignatureMap, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}

// #1511, astra's rulings 2 and 3: a shard's last certificate in a checkpoint is authenticated with the trust base of its own epoch and bound to
// the checkpoint's state before anything of the package is staged. A package with a forged or mismatched pair is refused; the same root then
// installs the honest package and votes on the first block of the new epoch.
func TestActivationAuthenticatesTheCheckpointCertificates(t *testing.T) {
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
	require.NotEmpty(t, honest.Snapshot.ShardInfo)
	for name, change := range map[string]func(*abdrc.ShardInfo){
		"a forged seal signature": func(d *abdrc.ShardInfo) {
			for k, sig := range d.UC.UnicitySeal.Signatures {
				sig[len(sig)/2] ^= 1
				d.UC.UnicitySeal.Signatures[k] = sig
				break
			}
		},
		"no seal signatures": func(d *abdrc.ShardInfo) { d.UC.UnicitySeal.Signatures = nil },
		"a technical record the certificate doesn't name": func(d *abdrc.ShardInfo) {
			d.TR.Round++
		},
		"a certificate of another input record": func(d *abdrc.ShardInfo) {
			ir := *d.UC.InputRecord
			ir.RoundNumber++
			d.UC.InputRecord = &ir
		},
		"a certificate from a later epoch": func(d *abdrc.ShardInfo) {
			d.UC.UnicitySeal.Epoch += 5
		},
	} {
		b := honest
		b.Snapshot = withShardInfo(honest.Snapshot, change)
		require.ErrorIs(t, receiver.rt.Authenticate(b), handoffdelivery.ErrBundle, name)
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
