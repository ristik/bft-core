package consensus

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// retentionFixture is an ingress root, not running: its methods are driven directly, and what it sends to the other root is recorded.
type retentionFixture struct {
	cm    *ConsensusManager
	other peer.ID
	nodes []*testutils.TestNode
	mu    sync.Mutex
	sent  []*abdrc.IrChangeReqMsg
	ctx   context.Context
	shard types.PartitionShardID
}

func newRetentionFixture(t *testing.T) *retentionFixture {
	t.Helper()
	nodes, infos := testutils.CreateTestNodes(t, 2)
	cms, net := createConsensusManagers(t, 2, infos)
	f := &retentionFixture{cm: cms[1], other: cms[0].id, nodes: nodes, ctx: context.Background(),
		shard: types.PartitionShardID{PartitionID: partitionID, ShardID: types.ShardID{}.Key()}}
	f.cm.leaderSelector = constLeader{leader: f.other, nodes: f.cm.Validators()}
	net.SetFirewall(func(from, to peer.ID, msg any) bool {
		if m, ok := msg.(*abdrc.IrChangeReqMsg); ok && from == f.cm.id && to == f.other {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.sent = append(f.sent, m)
		}
		return true
	})
	f.nextRound() // a running manager is always in a round
	return f
}

func (f *retentionFixture) request(t *testing.T) *drctypes.IRChangeReq {
	t.Helper()
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	return &drctypes.IRChangeReq{Partition: partitionID, CertReason: drctypes.Quorum, Requests: buildBlockCertificationRequest(t, f.nodes, si.LastCR)}
}

func (f *retentionFixture) nextRound() {
	f.cm.pacemaker.startNewRound(f.ctx, f.cm.pacemaker.GetCurrentRound()+1)
	f.cm.forwardOnRoundEntry(f.ctx)
}

// requireSends waits for exactly n sends: the mock network delivers from a goroutine, so a count read at once can lag, and it waits a little
// longer so that one send too many still fails.
func (f *retentionFixture) requireSends(t *testing.T, n int) {
	t.Helper()
	require.Eventually(t, func() bool { return len(f.sends()) >= n }, 5*time.Second, 2*time.Millisecond, "fewer than %d sends", n)
	time.Sleep(50 * time.Millisecond)
	require.Len(t, f.sends(), n)
}

func (f *retentionFixture) sends() []*abdrc.IrChangeReqMsg {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*abdrc.IrChangeReqMsg(nil), f.sent...)
}

func TestRetainedRequestNeedsVerifiedProofWhileApplicationIsPending(t *testing.T) {
	k := newCustodyKey(t, nil)
	permitCheckpointVoting(t, k.binding.Generation)
	tb, err := k.x.trustBaseStore.GetByEpoch(3)
	require.NoError(t, err)
	g := &votingGate{journal: k.j, binding: k.binding, trust: k.x.trustBaseStore,
		installed: func() uint64 { return 3 }, committed: func() (uint64, uint64) { return 3, 10 },
		duties: dutiesFunc(func(uint64, uint64) error { return pendingApplication{storage.DutyRange{From: 1, To: 2}} })}
	gate := &scriptedGate{}
	cm := newRetentionFixture(t).cm
	cm.id, cm.leaderSelector = k.x.id, unknownLeader{}
	cm.trustBase.Store(tb)
	cm.safety = &SafetyModule{voting: g, signer: g.signer(requireApplied), gate: gate}
	shard := newFixture(t)
	view := viewOf(t, shard.infos, viewOpts{})
	for _, proof := range []*drctypes.IRChangeReq{shard.proof(t, view, 1), shard.notPossible(t, view)} {
		t.Run(proof.CertReason.String(), func(t *testing.T) {
			cm.SetViewResolver(failingResolver{ErrRequestStateUnavailable})
			require.ErrorIs(t, cm.retainRequest(t.Context(), proof), ErrCheckpointVotingClosed)
			cm.SetViewResolver(&fixedResolver{view: view})
			incomplete := *proof
			incomplete.Requests = proof.Requests[:1]
			require.ErrorIs(t, cm.retainRequest(t.Context(), &incomplete), drctypes.ErrInvalidRequest)
			gate.refuse(3, errNotAdmitted)
			require.ErrorIs(t, cm.retainRequest(t.Context(), proof), errNotAdmitted)
			require.Empty(t, cm.retained)
			gate.refuse(3, nil)
			require.NoError(t, cm.retainRequest(t.Context(), proof))
			key := types.PartitionShardID{PartitionID: proof.Partition, ShardID: proof.Shard.Key()}
			require.Contains(t, cm.retained, key)
			require.NoError(t, cm.retained[key].msg.Verify(tb))
			// Even a journal hit for the same bytes needs the verifier's verdict.
			delete(cm.retained, key)
			msg := &abdrc.IrChangeReqMsg{Author: k.id, IrChangeReq: proof}
			require.ErrorIs(t, cm.safety.Sign(3, msg), ErrCheckpointVotingClosed)
			require.Empty(t, msg.Signature)
		})
	}
}

// A lost forward needs no shard retry: the same signed request goes out once per round, byte for byte, whatever else happens to it.
func TestRetainedRequestIsSentOncePerRoundUnchanged(t *testing.T) {
	f := newRetentionFixture(t)
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	f.requireSends(t, 1)
	f.cm.forwardRetained(f.ctx)
	f.cm.forwardRetained(f.ctx)
	f.requireSends(t, 1)
	for i := 2; i <= 4; i++ {
		f.nextRound()
		f.cm.forwardRetained(f.ctx)
		f.requireSends(t, i)
	}
	first, err := types.Cbor.Marshal(f.sends()[0])
	require.NoError(t, err)
	last, err := types.Cbor.Marshal(f.sends()[3])
	require.NoError(t, err)
	require.Equal(t, first, last, "the shard's proof and the signature are byte-identical")
}

// slowNet takes the sends and leaves them under way until the test ends them.
type slowNet struct {
	RootNet
	sent []context.Context
	to   []peer.ID
	done []func(bool)
}

func (n *slowNet) Send(ctx context.Context, _ any, to ...peer.ID) error {
	n.sent = append(n.sent, ctx)
	n.to = append(n.to, to...)
	n.done = append(n.done, network.WatchSend(ctx))
	return nil
}

// A forward that takes longer than a round goes on. No second copy goes to the same leader beside it, and one to a different leader does.
// Once one has ended, the request goes to the next leader again. A stale request is sent no further.
func TestForwardMayTakeLongerThanARound(t *testing.T) {
	f := newRetentionFixture(t)
	net := &slowNet{RootNet: f.cm.net}
	f.cm.net = net
	nextLeader := func(id peer.ID) {
		f.cm.leaderSelector = constLeader{leader: id, nodes: f.cm.Validators()}
		f.nextRound()
	}
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	nextLeader(f.other)
	require.Equal(t, []peer.ID{f.other}, net.to)
	nextLeader("b")
	require.Equal(t, []peer.ID{f.other, "b"}, net.to)
	nextLeader("c")
	nextLeader("b")
	require.Len(t, net.to, maxForwards)
	require.NoError(t, net.sent[0].Err())
	net.done[0](false)
	nextLeader("b")
	require.Len(t, net.to, maxForwards)
	nextLeader("c")
	require.Equal(t, []peer.ID{f.other, "b", "c"}, net.to)
	// the shard's last certificate moved on: the proof is built on another seal
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	f.cm.retained[f.shard].msg.IrChangeReq.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
	f.cm.forwardRetained(f.ctx)
	require.Empty(t, f.cm.retained)
	require.ErrorIs(t, net.sent[2].Err(), context.Canceled)
}

// A forwarded request is taken only from the root that signed it.
func TestForwardedRequestOfAnotherRoot(t *testing.T) {
	mockNet := testnetwork.NewRootMockNetwork()
	cm, rootNode, shardNodes := initConsensusManager(t, mockNet)
	si, err := cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	msg := &abdrc.IrChangeReqMsg{Author: rootNode.PeerConf.ID.String(), IrChangeReq: &drctypes.IRChangeReq{Partition: partitionID,
		CertReason: drctypes.Quorum, Requests: buildBlockCertificationRequest(t, shardNodes[:2], si.LastCR)}}
	require.NoError(t, msg.Sign(rootNode.Signer))
	cm.pacemaker.startNewRound(t.Context(), 2) // a running manager is always in a round
	for _, test := range []struct {
		from  peer.ID
		taken bool
	}{{"another", false}, {rootNode.PeerConf.ID, true}} {
		cm.origins = originOf(test.from)
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { done <- cm.loop(ctx) }()
		mockNet.WaitReceive(t, msg)
		cancel()
		<-done
		require.Equal(t, test.taken, cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}))
	}
}

// More than the shard's ten duplicate retries with no repeat UC: one entry, and each still leaves a working retry behind.
func TestRetainedRequestSurvivesDuplicateTriggers(t *testing.T) {
	f := newRetentionFixture(t)
	req := f.request(t)
	for range 12 {
		require.NoError(t, f.cm.retainRequest(f.ctx, req))
	}
	require.Len(t, f.cm.retained, 1)
	f.requireSends(t, 1)
	f.nextRound()
	f.requireSends(t, 2)
}

// When this node is the next leader the copy goes to the proposal buffer, and a proposal clearing that buffer does not end it.
func TestRetainedRequestOutlivesTheProposalBuffer(t *testing.T) {
	f := newRetentionFixture(t)
	f.cm.leaderSelector = constLeader{leader: f.cm.id, nodes: f.cm.Validators()}
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	require.True(t, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}))
	payload := f.cm.irReqBuffer.GeneratePayload(nil, eligible)
	require.Len(t, payload.Requests, 1)
	require.False(t, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}), "the proposal cleared the buffer")
	require.Contains(t, f.cm.retained, f.shard, "an uncommitted proposal is no reason to let go")
	f.nextRound()
	require.True(t, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}), "the next round puts it back")
}

func TestRetainedRequestWaitsForAKnownLeader(t *testing.T) {
	f := newRetentionFixture(t)
	f.cm.leaderSelector = unknownLeader{}
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	f.requireSends(t, 0)
	require.Contains(t, f.cm.retained, f.shard, "an unknown next leader is not a reason to lose it")
	f.cm.leaderSelector = constLeader{leader: f.other, nodes: f.cm.Validators()}
	f.nextRound()
	f.requireSends(t, 1)
}

type unknownLeader struct{ constLeader }

func (unknownLeader) GetLeaderForRound(uint64) (peer.ID, error) {
	return "", errBrokenLeader
}

func TestRetainedRequestDroppedWhenTheVerifierSaysStale(t *testing.T) {
	f := newRetentionFixture(t)
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	// the shard's last certificate moved on: the proof is built on another seal
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	f.cm.retained[f.shard].msg.IrChangeReq.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
	f.requireSends(t, 1) // the send on acceptance: settled before the count that follows
	f.nextRound()
	require.NotContains(t, f.cm.retained, f.shard)
	f.requireSends(t, 1)
}

// Only a verdict on the request drops it. A view that cannot be resolved, and a change pending in the pipeline, say nothing about it.
func TestRetainedRequestKeptOnTransientFailure(t *testing.T) {
	f := newRetentionFixture(t)
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	sentinel := errors.New("the view is not resolvable now")
	f.cm.SetViewResolver(failingResolver{sentinel})
	verdict, err := f.cm.judgeRetained(f.cm.retained[f.shard].msg.IrChangeReq)
	require.Equal(t, retainedUnknown, verdict)
	require.ErrorIs(t, err, sentinel)
	f.nextRound()
	require.Contains(t, f.cm.retained, f.shard)

	require.Equal(t, retainedValid, viewVerdict(nil))
	require.Equal(t, retainedRefused, viewVerdict(fmt.Errorf("x: %w", storage.ErrStaleRequestContext)))
	require.Equal(t, retainedRefused, viewVerdict(fmt.Errorf("x: %w", quorumweight.ErrQuorumNotReached)))
	require.Equal(t, retainedRefused, viewVerdict(fmt.Errorf("x: %w", quorumweight.ErrInvalidSignature)))
	require.Equal(t, retainedRefused, viewVerdict(fmt.Errorf("x: %w", ErrProofInvalid)))
	require.Equal(t, retainedRefused, viewVerdict(errors.New("anything else the verifier refuses")), "the default is refusal")
	require.Equal(t, retainedUnknown, viewVerdict(fmt.Errorf("x: %w", storage.ErrPendingChange)), "its own change in an uncommitted proposal")
	require.Equal(t, retainedUnknown, viewVerdict(fmt.Errorf("x: %w", storage.ErrRequestNotActive)))

	missing := &drctypes.IRChangeReq{Partition: partitionID + 1, CertReason: drctypes.Quorum}
	f.cm.SetViewResolver(nil)
	verdict, err = f.cm.judgeRetained(missing)
	require.Equal(t, retainedUnknown, verdict, "no committed state to judge it")
	require.ErrorIs(t, err, ErrRequestStateUnavailable)
}

type failingResolver struct{ err error }

func (r failingResolver) ForParent(ParentSource) ViewResolver { return r }

func (r failingResolver) ResolveView(types.PartitionID, types.ShardID, uint64, storage.RequestPurpose) (*storage.RequestRoundView, error) {
	return nil, r.err
}

func TestRetainedRequestRefusesEquivocation(t *testing.T) {
	f := newRetentionFixture(t)
	held := f.request(t)
	require.NoError(t, f.cm.retainRequest(f.ctx, held))
	other := f.request(t) // another valid proof with a different input record
	require.ErrorIs(t, f.cm.retainRequest(f.ctx, other), ErrEquivocation)
	require.Same(t, held, f.cm.retained[f.shard].msg.IrChangeReq, "a valid pending request is not overwritten")

	// the held one going stale makes room
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	held.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
	require.NoError(t, f.cm.retainRequest(f.ctx, other))
	require.Same(t, other, f.cm.retained[f.shard].msg.IrChangeReq)
}

func TestRetainRefusesAStaleRequest(t *testing.T) {
	f := newRetentionFixture(t)
	req := f.request(t)
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	req.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
	require.Error(t, f.cm.retainRequest(f.ctx, req))
	require.Empty(t, f.cm.retained)
	f.requireSends(t, 0)
}

// Only the freeze is a verdict: a failed read of the frozen shard says nothing about the request.
func TestFrozenVerdict(t *testing.T) {
	require.Equal(t, retainedRefused, frozenVerdict(fmt.Errorf("x: %w", storage.ErrHandoffFrozen)))
	require.Equal(t, retainedUnknown, frozenVerdict(errors.New("the store cannot read the frozen shard")))
}

// countingResolver counts the judging of retained requests: judgeRetained resolves a certify view for each. It says nothing about the request.
type countingResolver struct {
	n   *int
	err error
}

func (r countingResolver) ForParent(ParentSource) ViewResolver { return r }

func (r countingResolver) ResolveView(_ types.PartitionID, _ types.ShardID, _ uint64, purpose storage.RequestPurpose) (*storage.RequestRoundView, error) {
	if purpose == storage.PurposeCertify {
		*r.n++
	}
	return nil, r.err
}

var errBrokenLeader = errors.New("the selector failed")

// knownFrom models a lookup failure that clears at the given round.
type knownFrom struct {
	constLeader
	first uint64
}

func (l knownFrom) GetLeaderForRound(round uint64) (peer.ID, error) {
	if round < l.first {
		return "", errBrokenLeader
	}
	return l.leader, nil
}

// Recheck every round and forward as soon as the next leader is known.
func TestRoundBeforeTheFirstKnownLeaderForwardsTheRetainedRequest(t *testing.T) {
	t.Run("another root leads it: checked twice and sent once", func(t *testing.T) {
		f := newRetentionFixture(t)
		n := f.cm.pacemaker.GetCurrentRound() + 3
		f.cm.leaderSelector = knownFrom{constLeader{leader: f.other, nodes: f.cm.Validators()}, n}
		require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
		judged := 0
		f.cm.SetViewResolver(countingResolver{&judged, errors.New("not resolvable now")})

		f.nextRound()
		require.Equal(t, n-2, f.cm.pacemaker.GetCurrentRound())
		require.Equal(t, 1, judged)
		f.requireSends(t, 0)

		f.nextRound()
		require.Equal(t, n-1, f.cm.pacemaker.GetCurrentRound())
		_, err := f.cm.leaderSelector.GetLeaderForRound(n - 1)
		require.ErrorIs(t, err, errBrokenLeader, "this round's own leader is unknown")
		require.Equal(t, 2, judged)
		f.requireSends(t, 1)
	})
	t.Run("this root leads it: buffered", func(t *testing.T) {
		f := newRetentionFixture(t)
		n := f.cm.pacemaker.GetCurrentRound() + 3
		f.cm.leaderSelector = knownFrom{constLeader{leader: f.cm.id, nodes: f.cm.Validators()}, n}
		require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))

		f.nextRound()
		require.Equal(t, n-2, f.cm.pacemaker.GetCurrentRound())
		require.False(t, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}))

		f.nextRound()
		require.Equal(t, n-1, f.cm.pacemaker.GetCurrentRound())
		require.True(t, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}))
		f.requireSends(t, 0)
	})
}

func TestAnotherLeaderErrorStillJudgesRetainedRequests(t *testing.T) {
	f := newRetentionFixture(t)
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	f.requireSends(t, 1)
	judged := 0
	f.cm.SetViewResolver(countingResolver{&judged, errors.New("not resolvable now")})
	f.cm.leaderSelector = unknownLeader{}
	f.nextRound()
	require.Equal(t, 1, judged)
	require.Contains(t, f.cm.retained, f.shard)
	f.requireSends(t, 1)
}

func TestStaleCopyIsDroppedEvenWithALookupError(t *testing.T) {
	f := newRetentionFixture(t)
	f.cm.leaderSelector = unknownLeader{}
	require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	f.cm.retained[f.shard].msg.IrChangeReq.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
	f.nextRound()
	require.NotContains(t, f.cm.retained, f.shard)

	f.cm.leaderSelector = constLeader{leader: f.other, nodes: f.cm.Validators()}
	f.nextRound()
	require.NotContains(t, f.cm.retained, f.shard)
	f.requireSends(t, 0)
}

// The same when this root is the first known leader: a stale copy is not buffered, a valid one is.
func TestFirstKnownLeaderBeingThisRootBuffersOnlyAValidCopy(t *testing.T) {
	for _, stale := range []bool{true, false} {
		f := newRetentionFixture(t)
		f.cm.leaderSelector = unknownLeader{}
		require.NoError(t, f.cm.retainRequest(f.ctx, f.request(t)))
		if stale {
			si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
			require.NoError(t, err)
			f.cm.retained[f.shard].msg.IrChangeReq.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
		}
		f.nextRound()
		require.False(t, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}))

		f.cm.leaderSelector = constLeader{leader: f.cm.id, nodes: f.cm.Validators()}
		f.nextRound()
		require.Equal(t, !stale, f.cm.irReqBuffer.IsChangeInBuffer(partitionID, types.ShardID{}), "stale %v", stale)
		if stale {
			require.NotContains(t, f.cm.retained, f.shard)
		} else {
			require.Contains(t, f.cm.retained, f.shard, "a valid copy stays after it is buffered")
		}
		f.requireSends(t, 0)
	}
}

// A stale copy must not obstruct a fresh request while the selector is unavailable.
func TestFreshRequestReplacesAStaleCopyDuringUnknownRounds(t *testing.T) {
	f := newRetentionFixture(t)
	f.cm.leaderSelector = unknownLeader{}
	held := f.request(t)
	require.NoError(t, f.cm.retainRequest(f.ctx, held))
	fresh := f.request(t)
	require.ErrorIs(t, f.cm.retainRequest(f.ctx, fresh), ErrEquivocation, "while the held one is valid")
	si, err := f.cm.ShardInfo(partitionID, types.ShardID{})
	require.NoError(t, err)
	held.Requests[0].InputRecord.Timestamp = si.LastCR.UC.UnicitySeal.Timestamp + 1
	f.nextRound()
	require.NotContains(t, f.cm.retained, f.shard)
	require.NoError(t, f.cm.retainRequest(f.ctx, fresh))
	require.Same(t, fresh, f.cm.retained[f.shard].msg.IrChangeReq)

	f.cm.leaderSelector = constLeader{leader: f.other, nodes: f.cm.Validators()}
	f.nextRound()
	f.requireSends(t, 1)
	require.Same(t, fresh, f.sends()[0].IrChangeReq)
}

// Rev's binding condition, through the entry point: a shard request arriving while the next leader is unknown is not refused and not lost.
func TestShardRequestIsKeptWhileTheNextLeaderIsUnknown(t *testing.T) {
	f := newRetentionFixture(t)
	f.cm.leaderSelector = unknownLeader{}
	req := f.request(t)
	require.NoError(t, f.cm.onPartitionIRChangeReq(f.ctx, &IRChangeRequest{RootEpoch: f.cm.InstalledRootEpoch(), Partition: req.Partition, Shard: req.Shard, Reason: Quorum, Requests: req.Requests}))
	require.Contains(t, f.cm.retained, f.shard, "held")
	f.requireSends(t, 0)
	f.cm.leaderSelector = constLeader{leader: f.other, nodes: f.cm.Validators()}
	f.nextRound()
	f.requireSends(t, 1)
}

// No root queue crosses an epoch: the shard resubmits under the successor.
func TestEpochInstallDropsRetainedRequests(t *testing.T) {
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
	for _, r := range c.replicas {
		r.manager.retained = map[types.PartitionShardID]*retainedRequest{{PartitionID: 1}: {}}
	}
	c.activateAll()
	for _, r := range c.replicas {
		require.Empty(t, r.manager.retained)
	}
}

// frozenRetentionFixture is a handoff-profile root that is the next leader and holds a request the verifier accepts, so only the freeze check
// stands between it and the proposal buffer: on this route nothing else asks (the other route's recipient refuses it itself).
func frozenRetentionFixture(t *testing.T) (*ConsensusManager, *drctypes.IRChangeReq, types.PartitionShardID, *retainedRequest) {
	t.Helper()
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
	r := c.replicas[0]
	selectRuntimeRequestHistory(t, r)
	anchor := c.activateAll()
	cm := r.manager
	// two successor blocks and the QC of the second, as in TestQ3InstallPreservesSelectedRequestHistory: a high QC with a block, which the freeze check reads
	parent, err := cm.blockStore().Block(anchor.Slot)
	require.NoError(t, err)
	first := &drctypes.BlockData{Version: 3, Epoch: 2, Round: 7, Author: r.author(t, 7), Anchor: anchor, Payload: &drctypes.Payload{Version: 3}}
	b7, err := parent.Extend(first, cm.irReqVerifier, r.orchestration, crypto.SHA256, cm.log, cm.blockStore().LeaderInputs())
	require.NoError(t, err)
	second := &drctypes.BlockData{Version: 3, Epoch: 2, Round: 8, Author: r.author(t, 8), Payload: &drctypes.Payload{Version: 3},
		Qc: &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: 7, ParentRoundNumber: anchor.Slot, Epoch: 2, CurrentRootHash: b7.RootHash}, LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, Epoch: 2}, Signatures: map[string]hex.Bytes{r.id().String(): {1}}}}
	b8, err := b7.Extend(second, cm.irReqVerifier, r.orchestration, crypto.SHA256, cm.log, cm.blockStore().LeaderInputs())
	require.NoError(t, err)
	_, err = cm.blockStore().Add(first, cm.irReqVerifier)
	require.NoError(t, err)
	_, err = cm.blockStore().ProcessQc(second.Qc)
	require.NoError(t, err)
	_, err = cm.blockStore().Add(second, cm.irReqVerifier)
	require.NoError(t, err)
	_, err = cm.blockStore().ProcessQc(&drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: 8, ParentRoundNumber: 7, Epoch: 2, CurrentRootHash: b8.RootHash},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, Epoch: 2, Timestamp: 99, RootChainRoundNumber: 7, Hash: b7.RootHash}, Signatures: map[string]hex.Bytes{r.id().String(): {1}}})
	require.NoError(t, err)
	req := retentionProof(t, r)
	cm.leaderSelector = constLeader{leader: cm.id, nodes: cm.Validators()}
	key := types.PartitionShardID{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}.Key()}
	entry := newRetainedRequest(t.Context(), &abdrc.IrChangeReqMsg{Author: cm.id.String(), IrChangeReq: req})
	cm.retained = map[types.PartitionShardID]*retainedRequest{key: entry}
	return cm, req, key, entry
}

func freezeShardAtHighQC(t *testing.T, cm *ConsensusManager, key types.PartitionShardID) {
	t.Helper()
	block, err := cm.blockStore().Block(cm.blockStore().GetHighQc().GetRound())
	require.NoError(t, err)
	parent := bytes.Repeat([]byte{0x42}, 32)
	block.ShardState.States[key].IR.BlockHash = parent
	require.NotNil(t, block.ShardState.Control)
	block.ShardState.Control.Phase, block.ShardState.Control.FrozenParent = "endorsed", parent
	frozen, active, err := cm.blockStore().FrozenShardAt(block.GetRound())
	require.NoError(t, err)
	require.True(t, active)
	require.Equal(t, key, frozen)
}

// sendRetained buffers directly when this root leads next, so judgeRetained's freeze check is the only one before buffering (the proposer filters too, later).
func TestRetainedRequestOfAFrozenShardIsDroppedAndNotBufferedByTheNextLeader(t *testing.T) {
	t.Run("not frozen: this route buffers it", func(t *testing.T) {
		cm, _, key, _ := frozenRetentionFixture(t)
		cm.forwardRetained(context.Background())
		require.Contains(t, cm.retained, key)
		require.True(t, cm.irReqBuffer.IsChangeInBuffer(q3fixture.PartitionID, types.ShardID{}), "without this the frozen case below proves nothing")
	})
	t.Run("frozen: dropped, not buffered", func(t *testing.T) {
		cm, req, key, _ := frozenRetentionFixture(t)
		freezeShardAtHighQC(t, cm, key)
		cm.forwardRetained(context.Background())
		_, kept := cm.retained[key]
		buffered := cm.irReqBuffer.IsChangeInBuffer(q3fixture.PartitionID, types.ShardID{})
		require.Equal(t, [2]bool{false, false}, [2]bool{kept, buffered}, "[kept, buffered]")
		verdict, err := cm.judgeRetained(req)
		require.Equal(t, retainedRefused, verdict)
		require.ErrorIs(t, err, storage.ErrHandoffFrozen)
	})
	t.Run("frozen during a lookup error: dropped unbuffered", func(t *testing.T) {
		cm, _, key, _ := frozenRetentionFixture(t)
		known := cm.leaderSelector
		cm.leaderSelector = unknownLeader{}
		freezeShardAtHighQC(t, cm, key)
		cm.forwardRetained(context.Background())
		require.NotContains(t, cm.retained, key)
		cm.leaderSelector = known
		cm.forwardRetained(context.Background())
		_, kept := cm.retained[key]
		buffered := cm.irReqBuffer.IsChangeInBuffer(q3fixture.PartitionID, types.ShardID{})
		require.Equal(t, [2]bool{false, false}, [2]bool{kept, buffered}, "[kept, buffered]")
	})
}

func retentionProof(t *testing.T, r *q3Replica) *drctypes.IRChangeReq {
	t.Helper()
	cm := r.manager
	view, enabled, err := cm.RequestView(q3fixture.PartitionID, types.ShardID{})
	require.NoError(t, err)
	require.True(t, enabled)
	tr := view.ExpectedTR()
	req := &drctypes.IRChangeReq{Partition: q3fixture.PartitionID, Shard: types.ShardID{}, CertReason: drctypes.Quorum}
	for _, id := range view.Context().NodeIDs() {
		bcr := &certification.BlockCertificationRequest{PartitionID: q3fixture.PartitionID, ShardID: types.ShardID{}, NodeID: id, InputRecord: &types.InputRecord{
			Version: 1, Epoch: tr.Epoch, RoundNumber: tr.Round, PreviousHash: view.PreviousStateHash(), Hash: bytes.Repeat([]byte{0x81}, 32), BlockHash: bytes.Repeat([]byte{0x82}, 32),
			SummaryValue: []byte{3}, Timestamp: view.Reference().Time}}
		require.NoError(t, bcr.Sign(r.f.EVMSigners[id]))
		req.Requests = append(req.Requests, bcr)
	}
	return req
}
