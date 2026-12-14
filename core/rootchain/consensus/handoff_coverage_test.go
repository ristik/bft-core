package consensus

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHandoffDoesNotMixReadinessForDifferentCandidates(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	good := c.plan(nil)
	other := c.plan(func(body *q3format.BodyV3) { body.EarliestActivation++ })
	goodReceipts, err := q3format.DecodeReceipts(good.Receipts)
	require.NoError(t, err)
	otherReceipts, err := q3format.DecodeReceipts(other.Receipts)
	require.NoError(t, err)
	require.Equal(t, goodReceipts[0].NodeID, otherReceipts[0].NodeID)
	require.NotEqual(t, goodReceipts[0].Signature, otherReceipts[0].Signature)
	mixed := good
	badReceipts := slices.Clone(goodReceipts)
	badReceipts[0] = otherReceipts[0]
	mixed.Receipts, err = q3format.EncodeReceipts(badReceipts)
	require.NoError(t, err)
	quorumOnly := func(p abdrc.HandoffApprovalMsg) abdrc.HandoffApprovalMsg {
		receipts, err := q3format.DecodeReceipts(p.Receipts)
		require.NoError(t, err)
		p.Receipts, err = q3format.EncodeReceipts(receipts[:3])
		require.NoError(t, err)
		return p
	}
	for _, r := range c.roots {
		require.ErrorIs(t, c.verifyFreeze(r, mixed), storage.ErrHandoffRecord)
		require.NoError(t, c.verifyFreeze(r, quorumOnly(good)))
		require.EqualValues(t, 1, r.cm.InstalledRootEpoch())
	}
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return quorumOnly(c.plan(nil)) }))
	c.all(30*time.Second, "each replica installs the successor", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second))
	requireSuccessorEntries(t, c, true)
	for _, r := range c.roots {
		entry, err := r.cm.utbStore.Entry(2)
		require.NoError(t, err)
		require.Len(t, entry.RootNodes, 4, "the readiness subset does not change the elected roster")
	}
}

// The certified fixture has a readiness receipt from each seat, including the joiner whose services stay offline.
// The running successor must be able to certify both root and shard work with the remaining seats.
func TestHandoffProgressWithAReadySeatOffline(t *testing.T) {
	for name, weights := range map[string][]uint64{"equal": {1, 1, 1, 1}, "weighted": {2, 1, 1, 1}} {
		t.Run(name, func(t *testing.T) {
			c := switchCluster(t, q3fixture.Options{Checkpoint: true, Assignment: true, Weights: weights, EVMT2: time.Minute}, func(p *Parameters) {
				// The leader schedule still gives turns to the absent seat. Keep those real timeouts in the test.
				p.LocalTimeout = 2 * time.Second
			})
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			offline := c.replicas[joinerIndex].id().String()
			receipts := c.f.Receipts
			require.True(t, slices.ContainsFunc(receipts, func(r q3format.Receipt) bool { return r.NodeID == offline }))
			for i, r := range c.replicas {
				if i != joinerIndex {
					selectRuntimeRequestHistory(t, r)
					c.start(i)
				}
			}
			honest := c.replicas[:joinerIndex]
			require.Eventually(t, func() bool {
				for _, r := range honest {
					e, round := committedEpoch(r)
					if e != 2 || round <= anchorSlot(r) {
						return false
					}
				}
				return true
			}, 30*time.Second, 20*time.Millisecond, "every running seat commits past the activation anchor")
			for _, r := range honest {
				tb, err := r.trust.GetByEpoch(2)
				require.NoError(t, err)
				require.Len(t, tb.RootNodes, len(weights), "the offline seat keeps its installed weight")
				state, err := r.manager.blockStore().GetState()
				require.NoError(t, err)
				qc := state.CommittedHead.CommitQc
				require.NotNil(t, qc)
				require.EqualValues(t, 2, qc.VoteInfo.Epoch)
				require.NoError(t, qc.VerifyWith(r.trust))
				var offlineWeight uint64
				var signed uint64
				for _, n := range tb.RootNodes {
					if n.NodeID == offline {
						offlineWeight = n.Stake
					}
					if _, signedBy := qc.Signatures[n.NodeID]; signedBy {
						require.NotEqual(t, offline, n.NodeID)
						signed += n.Stake
					}
				}
				require.EqualValues(t, 1, offlineWeight)
				require.Equal(t, tb.QuorumThreshold, signed)
			}
			certifyReadySuccessorShard(t, ctx, c, offline)
		})
	}
}

func certifyReadySuccessorShard(t *testing.T, ctx context.Context, c *q3Live, offline string) {
	t.Helper()
	partition, shard := q3fixture.PartitionID, types.ShardID{}
	offlineShard := ""
	for _, identity := range c.f.Identities {
		if identity.RootNodeID == offline {
			offlineShard = identity.EVMNodeID
		}
	}
	require.NotEmpty(t, offlineShard)
	var view *storage.RequestRoundView
	require.Eventually(t, func() bool {
		var enabled bool
		var err error
		view, enabled, err = c.replicas[0].manager.RequestView(partition, shard)
		if err != nil || !enabled || view == nil {
			return false
		}
		uc, err := view.PreviousUC()
		return err == nil && uc.GetRootEpoch() == 2 && view.ExpectedTR().Epoch == 1
	}, 15*time.Second, 20*time.Millisecond, "the installed context recertifies the shard")
	uc, err := view.PreviousUC()
	require.NoError(t, err)
	tr := view.ExpectedTR()
	input := &types.InputRecord{Version: 1, Epoch: tr.Epoch, RoundNumber: tr.Round,
		PreviousHash: view.PreviousStateHash(), Hash: bytes.Repeat([]byte{0x81}, 32), BlockHash: bytes.Repeat([]byte{0x82}, 32),
		SummaryValue: []byte{3}, Timestamp: uc.UnicitySeal.Timestamp}
	request := IRChangeRequest{Partition: partition, Shard: shard, Reason: Quorum, RootEpoch: 2}
	for _, id := range view.Context().NodeIDs() {
		if id == offlineShard {
			continue
		}
		bcr := &certification.BlockCertificationRequest{PartitionID: partition, ShardID: shard, NodeID: id, InputRecord: input}
		require.NoError(t, bcr.Sign(c.f.EVMSigners[id]))
		request.Requests = append(request.Requests, bcr)
	}
	require.Len(t, request.Requests, 3)
	for _, r := range c.replicas[:joinerIndex] {
		require.NoError(t, r.manager.RequestCertification(ctx, request))
	}
	require.Eventually(t, func() bool {
		for _, r := range c.replicas[:joinerIndex] {
			response, err := r.manager.blockStore().GetCertificate(partition, shard)
			if err != nil || response.UC.GetRootEpoch() != 2 || !bytes.Equal(response.UC.InputRecord.BlockHash, input.BlockHash) {
				return false
			}
		}
		return true
	}, 20*time.Second, 20*time.Millisecond, "the honest shard requests produce a fresh successor certificate")
}

func TestHandoffAcquiresCompleteEvidenceAfterARequiredPartIsOmitted(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Checkpoint: true, Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	holder := f.OldNodes[1].PeerConf.ID
	fetch := &peerFetch{serve: func(from peer.ID, _ uint64) (q3active.Bundle, error) {
		if from != holder {
			return q3active.Bundle{}, errors.New("the peer has no complete package")
		}
		return q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}, nil
	}}
	r := openAlone(t, f, joinerIndex, func(r *q3Replica) { r.noCheckpoint, r.switchFor = true, acquiringSwitch(fetch) })
	incomplete := r.bundle()
	incomplete.Candidate = nil
	ctx := t.Context()
	_, err := r.manager.acquirer().AdoptActivation(ctx, mustEncodeBundle(t, incomplete), 2)
	require.ErrorIs(t, err, ErrNoPeerActivation)
	_, staged, err := r.rt.StagedBundleAt(ctx, 2)
	require.NoError(t, err)
	require.False(t, staged)
	require.EqualValues(t, 1, r.manager.InstalledRootEpoch())
	require.Nil(t, r.manager.switchCtx.Load())
	require.NoError(t, r.manager.signingFence(1))

	r.manager.AwaitEpoch(2)
	runAlone(t, r)
	require.Eventually(t, func() bool { return r.manager.SwitchState().Epoch == 2 }, testSwitchWait, 10*time.Millisecond)
	require.NoError(t, r.rt.Gate(ctx, f.Claim))
	complete, staged, err := r.rt.StagedBundleAt(ctx, 2)
	require.NoError(t, err)
	require.True(t, staged)
	require.Equal(t, f.Candidate, complete.Candidate)
}
