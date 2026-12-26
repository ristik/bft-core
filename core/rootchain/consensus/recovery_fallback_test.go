package consensus

import (
	"context"
	"crypto"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

func expireRecoveryTimer(t *testing.T, rs *recoveryState) <-chan time.Time {
	t.Helper()
	tick := rs.tick()
	require.NotNil(t, tick)
	rs.timer.Reset(0)
	select {
	case <-tick:
	case <-time.After(time.Second):
		t.Fatal("recovery timer did not fire")
	}
	return tick
}

func TestRecoveryFallbackTimerRotation(t *testing.T) {
	cm, _, _ := initConsensusManager(t, testnetwork.NewRootMockNetwork())
	ctx := context.Background()
	var peers []peer.ID
	for range 5 {
		id, _, _, _ := generatePeerData(t)
		peers = append(peers, id)
	}
	outsider := peers[4]
	peers = peers[:4]
	slices.Sort(peers)

	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 4}, Signatures: map[string]hex.Bytes{
		cm.id.String(): nil, outsider.String(): nil, peers[0].String(): nil, peers[2].String(): nil, peers[3].String(): nil,
	}}
	r := cm.recovery
	require.True(t, r.setTarget(recoveryTarget{qc: qc, trigger: qc}))
	initial := r.startRequests(append(slices.Clone(peers), "", cm.id, peers[0]), cm.id)
	require.Equal(t, []peer.ID{peers[0], peers[2]}, initial)
	tick := r.tick()
	require.NotNil(t, tick)

	newQC := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 5}}
	newTrigger := &abdrc.VoteMsg{HighQc: newQC}
	require.False(t, r.setTarget(recoveryTarget{qc: newQC, trigger: newTrigger}))
	require.False(t, r.setTarget(recoveryTarget{qc: qc, trigger: qc}))
	require.Same(t, newTrigger, r.currentTarget().trigger)
	require.Equal(t, tick, r.tick())

	down := errors.New("send failed")
	cm.net = &recoveryRequestNet{RootNet: cm.net, send: func(*abdrc.StateRequestMsg, []peer.ID) error { return down }}
	firstRetry := r.retry(expireRecoveryTimer(t, r))
	require.Equal(t, []peer.ID{peers[1], peers[3]}, firstRetry)
	require.ErrorIs(t, cm.sendRecoveryBatch(ctx, firstRetry), down)
	require.Equal(t, initial, r.retry(expireRecoveryTimer(t, r)), "the failed send advances rotation")
	require.Equal(t, firstRetry, r.retry(expireRecoveryTimer(t, r)), "a full cycle wraps")

	require.Same(t, newTrigger, r.Clear())
	require.Nil(t, r.tick())
	require.True(t, r.setTarget(recoveryTarget{qc: newQC, trigger: newTrigger}))
	require.Empty(t, r.startRequests(peers, cm.id), "the initial signer intersection is empty")
	require.NotNil(t, r.tick(), "an empty initial send still arms the timer")
	require.Empty(t, r.retry(tick), "the old tick cannot act on the new recovery")
	require.Equal(t, peers[:2], r.retry(expireRecoveryTimer(t, r)))
	r.Clear()
}

type recoveryRequestNet struct {
	RootNet
	send func(*abdrc.StateRequestMsg, []peer.ID) error
}

func (n *recoveryRequestNet) Send(ctx context.Context, msg any, peers ...peer.ID) error {
	if req, ok := msg.(*abdrc.StateRequestMsg); ok {
		return n.send(req, peers)
	}
	return n.RootNet.Send(ctx, msg, peers...)
}

// This legacy epoch fixture lets three members certify the same tuple without
// the fourth member that serves its state. The snapshot QCs keep their original signatures.
func qcWithoutRecoveryHolder(t *testing.T, c *anchorCluster, qc *rctypes.QuorumCert, holder peer.ID) *rctypes.QuorumCert {
	t.Helper()
	copy := clone(t, qc)
	copy.Signatures = make(map[string]hex.Bytes)
	statement, err := copy.LedgerCommitInfo.SigBytes()
	require.NoError(t, err)
	for id, replica := range c.replicas {
		if id != holder {
			signature, err := replica.manager.safety.signer.SignBytes(statement)
			require.NoError(t, err)
			copy.Signatures[id.String()] = signature
		}
	}
	require.NoError(t, copy.VerifyWith(firstReplica(c.replicas).store))
	return copy
}

func recoveryTimeout(t *testing.T, holder *anchorReplica, qc *rctypes.QuorumCert) *abdrc.TimeoutMsg {
	t.Helper()
	msg := abdrc.NewTimeoutMsg(rctypes.NewTimeout(qc.GetRound()+1, qc.VoteInfo.Epoch, qc), holder.manager.id.String(), nil)
	require.NoError(t, msg.Sign(holder.manager.safety.signer))
	return msg
}

func recoveryTimeoutAfterTC(t *testing.T, c *anchorCluster, holder *anchorReplica, qc *rctypes.QuorumCert) *abdrc.TimeoutMsg {
	t.Helper()
	timeout := rctypes.NewTimeout(qc.GetRound()+1, qc.VoteInfo.Epoch, qc)
	cert := &rctypes.TimeoutCert{Timeout: timeout, Signatures: make(map[string]*rctypes.TimeoutVote)}
	for id, replica := range c.replicas {
		if _, signer := qc.Signatures[id.String()]; !signer {
			continue
		}
		vote := abdrc.NewTimeoutMsg(timeout, id.String(), nil)
		require.NoError(t, vote.Sign(replica.manager.safety.signer))
		cert.Signatures[id.String()] = &rctypes.TimeoutVote{HqcRound: qc.GetRound(), Signature: vote.Signature}
	}
	msg := abdrc.NewTimeoutMsg(rctypes.NewTimeout(timeout.Round+1, timeout.Epoch, qc), holder.manager.id.String(), cert)
	require.NoError(t, msg.Sign(holder.manager.safety.signer))
	return msg
}

func TestRecoveryFallbackFromOnlyReachableNonSigner(t *testing.T) {
	for _, retarget := range []bool{false, true} {
		name := "one trigger"
		if retarget {
			name = "fresh QC while reply is in flight"
		}
		t.Run(name, func(t *testing.T) {
			c := newAnchorCluster(t)
			first := clone(t, c.pastTheFirstSuccessor())
			// The next leader has the newer snapshot and acts as the state server.
			last := c.advance()
			holderID, err := peer.Decode(last.Block.Author)
			require.NoError(t, err)
			holder := c.replicas[holderID]
			latest, err := holder.manager.blockStore().GetState()
			require.NoError(t, err)
			var source *anchorReplica
			for id, replica := range c.replicas {
				if id != holderID {
					source = replica
					break
				}
			}
			root := restartedRoot(t, source)
			firstQC := qcWithoutRecoveryHolder(t, c, first.CommittedHead.CommitQc, holderID)
			nextQC := qcWithoutRecoveryHolder(t, c, latest.CommittedHead.CommitQc, holderID)
			require.Greater(t, nextQC.GetRound(), firstQC.GetRound())
			require.Error(t, first.CanRecoverToRound(nextQC.GetRound()))
			require.NoError(t, latest.CanRecoverToRound(nextQC.GetRound()))

			in := root.net.(*testnetwork.MockNet)
			requested := make(chan *abdrc.StateRequestMsg, 16)
			attempts := make(chan []peer.ID, 16)
			root.net = &recoveryRequestNet{RootNet: root.net, send: func(req *abdrc.StateRequestMsg, peers []peer.ID) error {
				attempts <- slices.Clone(peers)
				if slices.Contains(peers, holderID) {
					requested <- clone(t, req)
				}
				return nil
			}}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan error, 1)
			firstTrigger := recoveryTimeout(t, holder, firstQC)
			require.ErrorContains(t, root.onTimeoutMsg(ctx, firstTrigger), "timeout vote triggers recovery")
			go func() { done <- root.loop(ctx) }()
			t.Cleanup(func() {
				cancel()
				require.ErrorIs(t, <-done, context.Canceled)
			})
			require.NotContains(t, <-attempts, holderID, "signers are tried first")
			waitForRequest := func() *abdrc.StateRequestMsg {
				t.Helper()
				select {
				case req := <-requested:
					require.Equal(t, root.id.String(), req.NodeId)
					return req
				case <-time.After(5 * time.Second):
					t.Fatal("fallback did not contact the holder")
					return nil
				}
			}
			_ = waitForRequest() // drop the first reply
			if retarget {
				nextTrigger := recoveryTimeoutAfterTC(t, c, holder, nextQC)
				in.Receive(nextTrigger)
				require.Eventually(t, func() bool { return root.recovery.ToRound() == nextQC.GetRound() }, time.Second, time.Millisecond)
				// The first snapshot covered the old target when requested.
				in.Receive(clone(t, first))
			}
			req := waitForRequest()
			var response *abdrc.StateMsg
			if retarget {
				holder.net.ResetSentMessages(network.ProtocolRootStateResp)
				require.NoError(t, holder.manager.onStateReq(ctx, req))
				replies := holder.net.SentMessages(network.ProtocolRootStateResp)
				require.Len(t, replies, 1)
				require.Equal(t, root.id, replies[0].ID)
				response = replies[0].Message.(*abdrc.StateMsg)
			} else {
				response = first
			}
			in.Receive(clone(t, response))
			require.Eventually(t, func() bool { return !root.recovery.InRecovery() }, 2*time.Second, time.Millisecond)
			require.Equal(t, response.CommittedHead.Block.Round, root.blockStore().CommittedRound())
			expectedQC := firstQC
			if retarget {
				expectedQC = nextQC
				require.Eventually(t, func() bool { return root.pacemaker.GetCurrentRound() == nextQC.GetRound()+2 },
					time.Second, time.Millisecond, "the new trigger's timeout certificate was replayed")
			}
			require.GreaterOrEqual(t, root.blockStore().GetHighQc().GetRound(), expectedQC.GetRound())
		})
	}
}

func TestRecoveryRefusesOlderCertifiedHeadWithTargetPresent(t *testing.T) {
	c := newAnchorCluster(t)
	older := clone(t, c.pastTheFirstSuccessor())
	c.advance()
	newer := c.state()
	root := restartedRoot(t, firstReplica(c.replicas))
	require.NoError(t, recoverTo(t, root, newer))
	target := older.CommittedHead.CommitQc
	require.Equal(t, root.blockStore().CommittedRound(), target.GetRound())
	require.NoError(t, older.CanRecoverToRound(target.GetRound()))
	ctx := context.Background()
	require.NoError(t, root.sendRecoveryRequests(ctx, target))
	t.Cleanup(func() { root.recovery.Clear() })
	db := root.blockStore().GetDB()
	blocks, err := db.LoadBlocks()
	require.NoError(t, err)
	voteRound := mustRound(t, root.safety.storage.GetHighestVotedRound)
	vote, err := db.ReadLastVote()
	require.NoError(t, err)

	require.ErrorContains(t, root.onStateResponse(ctx, older), "below the local commit")
	require.True(t, root.recovery.InRecovery())
	stored, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Equal(t, blocks, stored)
	storedVote, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, vote, storedVote)
	require.Equal(t, voteRound, mustRound(t, root.safety.storage.GetHighestVotedRound))
}

func TestRecoveryFallbackRetargetPreservesRequestDeadline(t *testing.T) {
	c := newAnchorCluster(t)
	olderState := clone(t, c.pastTheFirstSuccessor())
	older := c.proposals[len(c.proposals)-1].Block.Qc
	newer := c.advance().Block.Qc
	source := firstReplica(c.replicas)
	root := restartedRoot(t, source)
	defer root.recovery.Clear()
	ctx := context.Background()
	var sent [][]peer.ID
	down := errors.New("send failed")
	root.net = &recoveryRequestNet{RootNet: root.net, send: func(_ *abdrc.StateRequestMsg, peers []peer.ID) error {
		sent = append(sent, slices.Clone(peers))
		return down
	}}
	first := recoveryTimeout(t, source, older)
	require.ErrorIs(t, root.sendRecoveryRequests(ctx, first), down)
	require.Len(t, sent, 1)
	tick := root.recovery.tick()
	require.NotNil(t, tick, "a failed first send still arms the timer")
	require.ErrorIs(t, root.sendRecoveryBatch(ctx, root.recovery.retry(expireRecoveryTimer(t, root.recovery))), down)
	next := root.recovery.next
	// Give the timer a distinguishable deadline. Resetting the same timer on
	// retarget would preserve its channel but move the deadline out to 800 ms.
	const delay = 50 * time.Millisecond
	earliest := time.Now().Add(delay)
	root.recovery.timer.Reset(delay)
	latest := time.Now().Add(delay)

	fresh := recoveryTimeout(t, source, newer)
	require.NoError(t, root.sendRecoveryRequests(ctx, fresh))
	require.Same(t, fresh, root.recovery.currentTarget().trigger)
	require.Same(t, newer, root.recovery.currentTarget().qc)
	require.Zero(t, root.recovery.requested)
	for _, batch := range sent {
		for _, id := range batch {
			require.False(t, root.AwaitsState(id))
		}
	}
	local := root.blockStore()
	require.ErrorContains(t, root.onStateResponse(ctx, olderState), "state message not suitable for recovery")
	require.Same(t, local, root.blockStore())
	require.NoError(t, root.sendRecoveryRequests(ctx, first))
	require.NoError(t, root.sendRecoveryRequests(ctx, fresh))
	require.NoError(t, root.sendRecoveryRequests(ctx, newer))
	wrongEpoch := clone(t, newer)
	wrongEpoch.VoteInfo.Epoch++
	wrongEpoch.VoteInfo.RoundNumber++
	require.ErrorIs(t, root.sendRecoveryRequests(ctx, wrongEpoch), ErrVoteEpoch)
	badSig := clone(t, newer)
	badSig.VoteInfo.RoundNumber++
	require.ErrorContains(t, root.sendRecoveryRequests(ctx, badSig), "verifying recovery QC")
	require.ErrorContains(t, root.sendRecoveryRequests(ctx, &abdrc.VoteMsg{Anchor: c.anchor}), "has no QC")
	require.Same(t, fresh, root.recovery.currentTarget().trigger)
	require.Equal(t, next, root.recovery.next)
	require.Equal(t, tick, root.recovery.tick())
	select {
	case fired := <-tick:
		require.WithinRange(t, fired, earliest, latest.Add(20*time.Millisecond))
	case <-time.After(2 * recoveryRequestInterval):
		t.Fatal("recovery timer did not fire")
	}
	require.Len(t, sent, 2, "retargeting and rejected triggers do not send")
}

func TestRecoveryFallbackGuardsBufferedAnchorOnlyVotes(t *testing.T) {
	c := newAnchorCluster(t)
	source := firstReplica(c.replicas)
	root := restartedRoot(t, source)
	ctx := context.Background()
	root.pacemaker.Reset(ctx, c.anchor.Slot-1, nil, nil)
	proposal := c.proposals[0]
	require.Greater(t, proposal.Block.Round, root.pacemaker.GetCurrentRound())
	for _, replica := range c.replicas {
		replica.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, replica.manager.onProposalMsg(ctx, proposal))
		votes := replica.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		vote := votes[0].Message.(*abdrc.VoteMsg)
		require.Nil(t, vote.HighQc)
		require.NotNil(t, vote.Anchor)
		require.NoError(t, root.onVoteMsg(ctx, vote))
	}
	require.Len(t, root.voteBuffer, len(c.replicas), "enough valid future votes to reach quorum")
	require.False(t, root.recovery.InRecovery())
	require.Nil(t, root.recovery.tick())
	require.Empty(t, root.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootStateReq))
}

func TestRecoveryRefusesDifferentCertifiedIdentityAtLocalCommit(t *testing.T) {
	c := newAnchorCluster(t)
	state := c.pastTheFirstSuccessor()
	root := restartedRoot(t, firstReplica(c.replicas))
	require.NoError(t, recoverTo(t, root, state))
	ctx := context.Background()
	require.NoError(t, root.sendRecoveryRequests(ctx, state.CommittedHead.Qc))
	defer root.recovery.Clear()

	other := clone(t, state)
	other.Pending = nil
	head := other.CommittedHead
	head.Block.Timestamp++
	head.Qc.VoteInfo.Timestamp = head.Block.Timestamp
	hash, err := head.Qc.VoteInfo.Hash(crypto.SHA256)
	require.NoError(t, err)
	head.Qc.LedgerCommitInfo.PreviousHash = hash
	head.CommitQc.LedgerCommitInfo.Timestamp = head.Block.Timestamp
	// Each certificate is valid in isolation. Admission compares the certified
	// head with the already installed identity before considering replacement.
	head.Qc = qcWithoutRecoveryHolder(t, c, head.Qc, root.id)
	head.CommitQc = qcWithoutRecoveryHolder(t, c, head.CommitQc, root.id)
	require.NoError(t, other.VerifyWithAnchorSigning(crypto.SHA256, root.trustBase.Load(),
		root.stateHistory(), root.blockStore(), root.trustBaseStore, root.trustBaseStore.GenesisPin()))
	db := root.blockStore().GetDB()
	stored, err := db.LoadBlocks()
	require.NoError(t, err)
	voteRound := mustRound(t, root.safety.storage.GetHighestVotedRound)
	require.ErrorContains(t, root.onStateResponse(ctx, other), "committed identity differs")
	after, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Equal(t, stored, after)
	require.Equal(t, voteRound, mustRound(t, root.safety.storage.GetHighestVotedRound))
}

func TestRecoveryFallbackStagesCertifiedTargetOverVerifiedAnchor(t *testing.T) {
	c := newAnchorCluster(t)
	trigger := c.advance()
	state := c.state()
	require.Equal(t, c.anchor, state.CommittedHead.Anchor)
	require.NoError(t, state.CanRecoverToRound(trigger.Block.Qc.GetRound()))
	root := restartedRoot(t, firstReplica(c.replicas))
	ctx := context.Background()
	require.NoError(t, root.sendRecoveryRequests(ctx, trigger.Block.Qc))
	defer root.recovery.Clear()

	bad := clone(t, state)
	bad.Pending[0].Timestamp++
	before := root.blockStore()
	require.ErrorIs(t, root.onStateResponse(ctx, bad), rctypes.ErrTimestampProof)
	require.Same(t, before, root.blockStore())
	require.True(t, root.recovery.InRecovery())
	require.NoError(t, root.onStateResponse(ctx, state))
	require.False(t, root.recovery.InRecovery())
	require.Equal(t, trigger.Block.Qc.GetRound(), root.blockStore().GetHighQc().GetRound())
}

func TestRecoveryPreservesInstalledAnchorShardResponse(t *testing.T) {
	c := newAnchorCluster(t)
	target := c.advance().Block.Qc
	state := clone(t, c.state())
	require.Equal(t, c.anchor, state.CommittedHead.Anchor)
	require.Len(t, state.CommittedHead.ShardInfo, 1)
	info := &state.CommittedHead.ShardInfo[0]
	require.NotNil(t, info.UC)
	info.UC, info.TR = nil, nil // A state reply may omit the last certification response.
	key := types.PartitionShardID{PartitionID: info.Partition, ShardID: info.Shard.Key()}

	root := restartedRoot(t, firstReplica(c.replicas))
	ctx := context.Background()
	installed, err := root.blockStore().Block(c.anchor.Slot)
	require.NoError(t, err)
	want := installed.ShardState.States[key].LastCR
	require.NotNil(t, want)
	require.NoError(t, root.sendRecoveryRequests(ctx, target))
	t.Cleanup(func() { root.recovery.Clear() })
	require.NoError(t, root.onStateResponse(ctx, state))
	require.Equal(t, c.anchor.Slot, root.blockStore().CommittedRound(), "the first successor is still uncommitted")

	blocks, err := root.blockStore().GetDB().LoadBlocks()
	require.NoError(t, err)
	for _, round := range []uint64{c.anchor.Slot, target.GetRound()} {
		i := slices.IndexFunc(blocks, func(b *storage.ExecutedBlock) bool { return b.GetRound() == round })
		require.NotEqual(t, -1, i, "round %d is durable", round)
		require.Equal(t, want, blocks[i].ShardState.States[key].LastCR)
	}
}

func TestRecoveryRefusesAnchorShardFieldsOutsideCertifiedState(t *testing.T) {
	c := newAnchorCluster(t)
	target := c.advance().Block.Qc
	state := c.state()
	require.Equal(t, c.anchor, state.CommittedHead.Anchor)
	require.NoError(t, state.CanRecoverToRound(target.GetRound()))
	require.Len(t, state.CommittedHead.ShardInfo, 1)
	want := state.CommittedHead.ShardInfo[0]
	root := restartedRoot(t, firstReplica(c.replicas))
	ctx := context.Background()
	require.NoError(t, root.sendRecoveryRequests(ctx, target))
	defer root.recovery.Clear()
	local := root.blockStore()
	db := local.GetDB()
	before, err := db.LoadBlocks()
	require.NoError(t, err)

	for _, tc := range []struct {
		message string
		mutate  func(*abdrc.ShardInfo)
	}{
		{"last certified root hash differs", func(s *abdrc.ShardInfo) { s.RootHash = []byte{0x42} }},
		{"T2 timeout", func(s *abdrc.ShardInfo) { s.T2Timeout += time.Second }},
	} {
		t.Run(tc.message, func(t *testing.T) {
			bad := clone(t, state)
			tc.mutate(&bad.CommittedHead.ShardInfo[0])
			require.ErrorContains(t, root.onStateResponse(ctx, bad), tc.message)
			_, err := local.NewFromAnchorState(bad.CommittedHead)
			require.ErrorContains(t, err, tc.message)
			require.Same(t, local, root.blockStore())
			require.True(t, root.recovery.InRecovery())
			after, err := db.LoadBlocks()
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}

	require.NoError(t, root.onStateResponse(ctx, state))
	after, err := db.LoadBlocks()
	require.NoError(t, err)
	found := false
	for _, b := range after {
		if b.GetRound() == target.GetRound() {
			found = true
			require.Equal(t, target.VoteInfo.CurrentRootHash, b.RootHash)
			require.Len(t, b.ShardState.States, 1)
			for _, shard := range b.ShardState.States {
				require.Equal(t, want.RootHash, shard.RootHash)
				require.Equal(t, want.T2Timeout, shard.T2Timeout)
			}
		}
	}
	require.True(t, found, "the certified target is durable")
}

func TestRecoveryRefusesHeadAheadOfTargetWithoutWriting(t *testing.T) {
	c := newAnchorCluster(t)
	target := c.advance().Block.Qc
	state := c.pastTheFirstSuccessor()
	require.Greater(t, state.CommittedHead.GetRound(), target.GetRound())
	root := restartedRoot(t, firstReplica(c.replicas))
	ctx := context.Background()
	root.pacemaker.Reset(ctx, c.anchor.Slot, nil, nil)
	require.NoError(t, root.onProposalMsg(ctx, c.proposals[0]))
	require.NoError(t, root.sendRecoveryRequests(ctx, target))
	defer root.recovery.Clear()
	local := root.blockStore()
	db := local.GetDB()
	blocks, err := db.LoadBlocks()
	require.NoError(t, err)
	vote, err := db.ReadLastVote()
	require.NoError(t, err)
	require.NotNil(t, vote, "the requester already cast an anchor vote")
	voteRound := mustRound(t, root.safety.storage.GetHighestVotedRound)

	require.ErrorContains(t, root.onStateResponse(ctx, state), "state message not suitable for recovery")
	require.True(t, root.recovery.InRecovery())
	require.Same(t, local, root.blockStore())
	stored, err := db.LoadBlocks()
	require.NoError(t, err)
	require.Equal(t, blocks, stored)
	storedVote, err := db.ReadLastVote()
	require.NoError(t, err)
	require.Equal(t, vote, storedVote)
	require.Equal(t, voteRound, mustRound(t, root.safety.storage.GetHighestVotedRound))
}

// While an answer arrives the root does not ask for more. A root that never finishes does not stop the others from being asked.
func TestRecoveryPausesWhileAnAnswerArrives(t *testing.T) {
	var s stateRequests
	now := time.Now()
	require.False(t, s.arrives("a", now), "not asked")
	require.False(t, s.arriving(now))
	s.ask([]peer.ID{"a", "b"}, now)
	require.True(t, s.arrives("a", now))
	require.True(t, s.arriving(now))
	require.False(t, s.arrives("a", now), "one answer for one request")
	s.ask([]peer.ID{"a"}, now)
	require.True(t, s.answered("a", now))
	require.False(t, s.arriving(now), "it is here")
	require.True(t, s.arrives("a", now), "it was asked again meanwhile")
	require.True(t, s.answered("a", now))
	require.False(t, s.answered("a", now))
	require.False(t, s.answered("c", now), "not asked")
	require.True(t, s.answered("b", now), "a network that does not ask")
	require.False(t, s.arrives("b", now))

	paused, asked := 0, 0
	for i := range 1000 { // b opens one stream after the other
		at := now.Add(time.Duration(i) * 100 * time.Millisecond)
		s.ask([]peer.ID{"b"}, at)
		require.True(t, s.arrives("b", at))
		if s.arriving(at) {
			paused++
		} else {
			asked++
		}
	}
	require.Equal(t, 4*asked, paused)
	s.ask([]peer.ID{"b"}, now)
	require.False(t, s.arrives("b", now.Add(time.Hour)))

	rs := &recoveryState{}
	rs.setTarget(recoveryTarget{qc: &rctypes.QuorumCert{}, lock: true})
	first := rs.startRequests([]peer.ID{"a", "b", "c", "d"}, "d")
	tick := rs.tick()
	for range 5 {
		rs.postpone(tick)
	}
	require.Equal(t, len(first), rs.tried, "a pause is not a request")
	require.Equal(t, tick, rs.tick())
	rs.Clear()
	rs.postpone(tick)
	require.Nil(t, rs.tick())
}

// The loop does not ask for more while an answer arrives, and goes on asking once it is here and did not help.
func TestLoopPausesTheRecoveryWhileAnAnswerArrives(t *testing.T) {
	c := newAnchorCluster(t)
	target := c.advance().Block.Qc
	source := firstReplica(c.replicas)
	root := restartedRoot(t, source)
	mock := root.net.(*testnetwork.MockNet)
	asked := make(chan struct{}, 64)
	root.net = &recoveryRequestNet{RootNet: mock, send: func(*abdrc.StateRequestMsg, []peer.ID) error { asked <- struct{}{}; return nil }}
	require.NoError(t, root.sendRecoveryRequests(t.Context(), target))
	<-asked
	sender := source.manager.id
	root.origins = originOf(sender)
	root.states.ask([]peer.ID{sender}, time.Now())
	require.True(t, root.AwaitsState(sender))
	require.False(t, root.AwaitsState(sender))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- root.loop(ctx) }()
	defer func() { cancel(); <-done }()
	select {
	case <-asked:
		t.Fatal("asked while an answer arrives")
	case <-time.After(3 * recoveryRequestInterval):
	}
	mock.Receive(&abdrc.StateMsg{}) // an answer of no use
	select {
	case <-asked:
	case <-time.After(3 * recoveryRequestInterval):
		t.Fatal("the answer is here, and nobody else is asked")
	}
}

type originOf peer.ID

func (originOf) TrackOrigins()                            {}
func (o originOf) TakeOrigin(any) (peer.ID, uint64, bool) { return peer.ID(o), 1, true }

// An answer goes only to the root that sent the request.
func TestStateRequestInTheNameOfAnotherRoot(t *testing.T) {
	c := newAnchorCluster(t)
	c.advance()
	root := firstReplica(c.replicas)
	m := root.manager
	var others []peer.ID
	for id := range c.replicas {
		if id != m.id {
			others = append(others, id)
		}
	}
	m.origins = originOf(others[0])
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- m.loop(ctx) }()
	defer func() { cancel(); <-done }()
	root.net.ResetSentMessages(network.ProtocolRootStateResp)
	root.net.ResetSentMessages(network.ProtocolRootCommitCertResp)
	for _, id := range []peer.ID{others[1], others[0]} { // the second one in its own name
		root.net.Receive(&abdrc.StateRequestMsg{NodeId: id.String()})
		root.net.Receive(&abdrc.CommitCertRequestMsg{NodeId: id.String()})
	}
	for _, protocol := range []string{network.ProtocolRootStateResp, network.ProtocolRootCommitCertResp} {
		require.Eventually(t, func() bool { return len(root.net.SentMessages(protocol)) > 0 }, 5*time.Second, time.Millisecond)
		sent := root.net.SentMessages(protocol)
		require.Len(t, sent, 1)
		require.Equal(t, others[0], sent[0].ID)
	}
}
