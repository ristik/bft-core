package consensus

import (
	"bytes"
	"context"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHandoffDoesNotMixReadinessForDifferentCandidates(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	good := c.plan(nil)
	fifth := c.fifthMember()
	other := c.planWith(fifth, fifth.PeerConf.ID.String(), nil)
	require.NotEqual(t, good.Candidate, other.Candidate)
	goodReceipts, err := q3format.DecodeReceipts(good.Receipts)
	require.NoError(t, err)
	otherReceipts, err := q3format.DecodeReceipts(other.Receipts)
	require.NoError(t, err)
	otherByID := make(map[string]q3format.Receipt, len(otherReceipts))
	for _, receipt := range otherReceipts {
		otherByID[receipt.NodeID] = receipt
	}
	swappedReceipt, shared := otherByID[goodReceipts[0].NodeID]
	require.True(t, shared)
	require.NotEqual(t, goodReceipts[0].Signature, swappedReceipt.Signature)
	withReceipts := func(p abdrc.HandoffApprovalMsg, receipts []q3format.Receipt) abdrc.HandoffApprovalMsg {
		var err error
		p.Receipts, err = q3format.EncodeReceipts(receipts)
		require.NoError(t, err)
		return p
	}
	swapped := slices.Clone(goodReceipts)
	swapped[0] = swappedReceipt
	var otherHalf []q3format.Receipt
	for _, receipt := range goodReceipts[2:] {
		second, shared := otherByID[receipt.NodeID]
		require.True(t, shared)
		otherHalf = append(otherHalf, second)
	}
	goodHalf := goodReceipts[:2]
	split := append(slices.Clone(goodHalf), otherHalf...)
	_, err = q3format.EncodeReceipts(append(slices.Clone(split), swappedReceipt))
	require.ErrorIs(t, err, q3format.ErrReceiptDuplicate)
	quorumOnly := func(p abdrc.HandoffApprovalMsg) abdrc.HandoffApprovalMsg {
		receipts, err := q3format.DecodeReceipts(p.Receipts)
		require.NoError(t, err)
		return withReceipts(p, receipts[:3])
	}
	for _, r := range c.roots {
		require.NoError(t, c.verifyFreeze(r, quorumOnly(good)))
		require.NoError(t, c.verifyFreeze(r, other))
		for _, plan := range []abdrc.HandoffApprovalMsg{withReceipts(good, swapped), withReceipts(good, split), withReceipts(other, split)} {
			err := c.verifyFreeze(r, plan)
			require.ErrorIs(t, err, storage.ErrFreezeV3Receipts)
			require.ErrorIs(t, err, q3format.ErrReceiptSignature)
		}
		require.ErrorIs(t, c.verifyFreeze(r, withReceipts(good, goodHalf)), q3format.ErrReadinessQuorum)
		require.ErrorIs(t, c.verifyFreeze(r, withReceipts(other, otherHalf)), q3format.ErrReadinessQuorum)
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
	for name, tc := range map[string]struct {
		weights       []uint64
		total, quorum uint64
	}{"equal": {[]uint64{1, 1, 1, 1}, 4, 3}, "weighted": {[]uint64{2, 1, 1, 1}, 5, 4}} {
		t.Run(name, func(t *testing.T) {
			c := switchCluster(t, q3fixture.Options{Checkpoint: true, Assignment: true, Weights: tc.weights, EVMT2: time.Minute}, func(p *Parameters) {
				// The leader schedule still gives turns to the absent seat. Keep those real timeouts in the test.
				p.LocalTimeout = 2 * time.Second
			})
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			offline := c.replicas[joinerIndex].id().String()
			wantRoots := make(map[string]uint64, len(tc.weights))
			for i, n := range c.f.NewNodes {
				wantRoots[n.PeerConf.ID.String()] = tc.weights[i]
			}
			candidate, shardConf, err := assignment.ActivatedFromPreimage(c.f.Candidate, c.f.Proof.Record.ActivationRound)
			require.NoError(t, err)
			certifiedRoots := make(map[string]uint64, len(candidate.RootMembers))
			for _, n := range candidate.RootMembers {
				certifiedRoots[n.NodeID] = n.Weight
			}
			require.Len(t, candidate.RootMembers, len(wantRoots))
			require.Equal(t, wantRoots, certifiedRoots)
			wantShard := make(map[string]uint64, len(candidate.Bindings))
			var offlineShard string
			for _, binding := range candidate.Bindings {
				weight, ok := wantRoots[binding.RootNodeID]
				require.True(t, ok)
				wantShard[binding.EVMNodeID] = weight
				if binding.RootNodeID == offline {
					offlineShard = binding.EVMNodeID
				}
			}
			require.NotEmpty(t, offlineShard)
			require.EqualValues(t, 1, wantRoots[offline])
			require.Len(t, wantShard, len(wantRoots))
			require.Equal(t, wantShard, stakesByID(shardConf.Validators))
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
				require.Len(t, tb.RootNodes, len(wantRoots))
				require.Equal(t, certifiedRoots, stakesByID(tb.RootNodes))
				require.Equal(t, tc.quorum, tb.QuorumThreshold)
				var total uint64
				for _, n := range tb.RootNodes {
					total += n.Stake
				}
				require.Equal(t, tc.total, total)
				state, err := r.manager.blockStore().GetState()
				require.NoError(t, err)
				qc := state.CommittedHead.CommitQc
				require.NotNil(t, qc)
				require.EqualValues(t, 2, qc.VoteInfo.Epoch)
				require.NoError(t, qc.VerifyWith(r.trust))
				var signed uint64
				require.Len(t, qc.Signatures, len(honest))
				for id := range qc.Signatures {
					require.NotEqual(t, offline, id)
					weight, ok := certifiedRoots[id]
					require.True(t, ok)
					signed += weight
				}
				require.Equal(t, tc.quorum, signed, "distinct online signers supply %d of %d root weight", tc.quorum, tc.total)
			}
			certifyReadySuccessorShard(t, ctx, c, offlineShard, wantShard, tc.total)
		})
	}
}

func stakesByID(nodes []*types.NodeInfo) map[string]uint64 {
	stakes := make(map[string]uint64, len(nodes))
	for _, n := range nodes {
		stakes[n.NodeID] = n.Stake
	}
	return stakes
}

func certifyReadySuccessorShard(t *testing.T, ctx context.Context, c *q3Live, offline string, want map[string]uint64, total uint64) {
	t.Helper()
	partition, shard := q3fixture.PartitionID, types.ShardID{}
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
	for _, r := range c.replicas[:joinerIndex] {
		installed, enabled, err := r.manager.RequestView(partition, shard)
		require.NoError(t, err)
		require.True(t, enabled)
		require.NotNil(t, installed)
		require.Equal(t, total, installed.TotalWeight())
		require.Equal(t, total/2+1, installed.Threshold())
		got := make(map[string]uint64, installed.MemberCount())
		for _, id := range installed.Context().NodeIDs() {
			got[id], err = installed.SignerWeight(id)
			require.NoError(t, err)
		}
		require.True(t, maps.Equal(want, got), "installed shard weights %v differ from certified assignment %v", got, want)
	}
	uc, err := view.PreviousUC()
	require.NoError(t, err)
	tr := view.ExpectedTR()
	input := &types.InputRecord{Version: 1, Epoch: tr.Epoch, RoundNumber: tr.Round,
		PreviousHash: view.PreviousStateHash(), Hash: bytes.Repeat([]byte{0x81}, 32), BlockHash: bytes.Repeat([]byte{0x82}, 32),
		SummaryValue: []byte{3}, Timestamp: uc.UnicitySeal.Timestamp}
	request := IRChangeRequest{Partition: partition, Shard: shard, Reason: Quorum, RootEpoch: 2}
	for _, id := range view.Context().NodeIDs() {
		if id == offline {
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
