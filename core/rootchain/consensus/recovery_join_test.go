package consensus

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

func deliverDelayed(t *testing.T, root *ConsensusManager, state *abdrc.StateMsg) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r := root.recovery
	require.NoError(t, root.acceptAnswer(ctx, &recoveryAnswer{state: state, done: make(chan error, 1)}))
	for r.active != nil {
		require.Nil(t, r.tick(), "a join must not request another whole state")
		select {
		case err := <-r.results():
			require.NoError(t, root.finishFetch(ctx, err))
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
}

func requireCurrentVote(t *testing.T, root *ConsensusManager, p *abdrc.ProposalMsg) {
	t.Helper()
	require.False(t, root.recovery.InRecovery())
	require.Empty(t, root.recovery.proposals)
	require.Nil(t, root.recovery.tick())
	votes := root.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootVote)
	require.Len(t, votes, 1)
	vote := votes[0].Message.(*abdrc.VoteMsg)
	require.Equal(t, p.Block.Round, vote.VoteInfo.RoundNumber)
	require.Equal(t, root.CurrentRound(), vote.VoteInfo.RoundNumber)
	require.Equal(t, p.Block.Epoch, vote.VoteInfo.Epoch)
	require.Equal(t, vote.VoteInfo.RoundNumber, mustRound(t, root.safety.storage.GetHighestVotedRound))
	// A repeated proposal may retransmit the stored decision under scheme 2.
	if err := root.onProposalMsg(t.Context(), p); err != nil {
		require.ErrorIs(t, err, ErrAlreadyVotedForRound)
	}
	for _, sent := range root.net.(*testnetwork.MockNet).SentMessages(network.ProtocolRootVote) {
		require.Equal(t, revBytes(t, vote), revBytes(t, sent.Message))
	}
}

func TestRecoveryJoinDelayed(t *testing.T) {
	for _, delay := range []int{3, 10} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) {
			c := newAnchorCluster(t)
			state := clone(t, c.pastTheFirstSuccessor())
			root := restartedRoot(t, firstReplica(c.replicas))
			defer root.recovery.Clear()
			require.ErrorContains(t, root.onProposalMsg(t.Context(), c.proposals[len(c.proposals)-1]), "triggers recovery")
			for range delay {
				require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
			}
			deliverDelayed(t, root, state)
			requireCurrentVote(t, root, c.proposals[len(c.proposals)-1])
		})
	}
}

func TestRecoveryJoinAcrossActivation(t *testing.T) {
	for _, delay := range []int{3, 10} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) {
			c := newQ3Cluster(t, q3fixture.Options{Assignment: true})
			anchor := c.activateAll()
			c.firstProposal(anchor.Slot)
			proposals := []*abdrc.ProposalMsg{c.proposal}
			for range 5 {
				c.advance(&proposals)
			}
			last := proposals[len(proposals)-1]
			id, err := peer.Decode(last.Block.Author)
			require.NoError(t, err)
			state, err := c.byID(id).manager.blockStore().GetState()
			require.NoError(t, err)
			state = clone(t, state)
			r := newQ3Replica(t, c.f, c.f.NewNodes[3])
			r.mustOpen(true)
			t.Cleanup(r.close)
			r.activate()
			r.restart()
			root := r.manager
			defer root.recovery.Clear()
			root.net.(*testnetwork.MockNet).ResetSentMessages(network.ProtocolRootVote)
			require.ErrorContains(t, root.onProposalMsg(t.Context(), last), "triggers recovery")
			for range delay {
				c.advance(&proposals)
				require.ErrorContains(t, root.onProposalMsg(t.Context(), proposals[len(proposals)-1]), "triggers recovery")
			}
			deliverDelayed(t, root, state)
			requireCurrentVote(t, root, proposals[len(proposals)-1])
			voted := root.CurrentRound()
			r.restart()
			require.Empty(t, r.manager.recovery.proposals)
			require.Equal(t, voted, mustRound(t, r.manager.safety.storage.GetHighestVotedRound))
		})
	}
}

func TestRecoveryJoinKeepsProposalsBeyondAGap(t *testing.T) {
	for _, delay := range []int{3, 10} {
		t.Run(fmt.Sprint(delay), func(t *testing.T) { joinAcrossGap(t, delay) })
	}
}

func joinAcrossGap(t *testing.T, delay int) {
	t.Helper()
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.proposals[len(c.proposals)-1]), "triggers recovery")
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	gap := c.advance()
	for range delay - 2 {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	}
	next := clone(t, c.state())
	for range delay {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
	}
	// No further request while a large answer is arriving.
	root.states.arrival = time.Now()
	net := root.net.(*testnetwork.MockNet)
	requests := len(net.SentMessages(network.ProtocolRootStateReq))
	deliverDelayed(t, root, state)
	require.Len(t, net.SentMessages(network.ProtocolRootStateReq), requests)
	require.True(t, root.recovery.InRecovery())
	require.NotNil(t, root.recovery.tick())
	require.Nil(t, root.pacemaker.GetVoted())
	require.Equal(t, gap.Block.Round+1, root.recovery.proposals[0].Block.Round)
	deliverDelayed(t, root, next)
	requireCurrentVote(t, root, c.proposals[len(c.proposals)-1])
}

func TestRecoveryJoinAuthorShare(t *testing.T) {
	r := &recoveryState{}
	add := func(author string, round uint64) {
		t.Helper()
		p := &abdrc.ProposalMsg{Block: &drctypes.BlockData{Round: round, Author: author, Payload: &drctypes.Payload{}}}
		require.NoError(t, r.buffer(p, proposalBytes/256))
	}
	add("other", 1)
	for i := uint64(1); i <= proposalWindow; i++ {
		add("first", i)
	}
	require.Equal(t, "other", r.proposals[0].Block.Author)
	require.Greater(t, r.proposals[1].Block.Round, uint64(1))
	total := 0
	for _, p := range r.proposals[1:] {
		total += p.size
	}
	require.LessOrEqual(t, total, 256)
	large := &abdrc.ProposalMsg{Block: &drctypes.BlockData{Round: 33, Author: "first", Payload: &drctypes.Payload{}}, Signature: make([]byte, 256)}
	require.NoError(t, r.buffer(large, proposalBytes/256))
	require.Less(t, r.proposals[len(r.proposals)-1].Block.Round, large.Block.Round)
	require.Equal(t, "other", r.proposals[0].Block.Author)
	add("first", proposalWindow+1)
	require.Greater(t, r.proposals[0].Block.Round, uint64(1))
}

func TestRecoveryJoinFetchesOnlyTheLeader(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	require.ErrorContains(t, root.onProposalMsg(t.Context(), c.proposals[len(c.proposals)-1]), "triggers recovery")
	honest := clone(t, c.advance())
	lie := clone(t, honest)
	other := firstReplica(c.replicas)
	for _, r := range c.replicas {
		if r.manager.id.String() != honest.Block.Author && r.manager.id != root.id {
			other = r
			break
		}
	}
	lie.Block.Author = other.manager.id.String()
	missing := sha256.Sum256([]byte("other"))
	lie.Block.Payload.PosControls = []drctypes.PosControl{validControl(lie.Block, missing)}
	require.NoError(t, lie.Sign(other.manager.safety.signer))
	// Defer the leader lookup until the parent is present.
	root.leaderSelector = struct{ Leader }{root.leaderSelector}
	require.ErrorContains(t, root.onProposalMsg(t.Context(), lie), "triggers recovery")
	require.ErrorContains(t, root.onProposalMsg(t.Context(), honest), "triggers recovery")
	require.Len(t, root.recovery.proposals, 3)
	asked := make(chan [32]byte, 2)
	root.witnesses = func(_ context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
		asked <- h
		return nil, fmt.Errorf("unavailable")
	}
	deliverDelayed(t, root, state)
	require.Empty(t, asked)
	requireCurrentVote(t, root, honest)
}

func TestRecoveryJoinAfterCertificate(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	first := c.proposals[len(c.proposals)-1]
	middle, last := c.advance(), c.advance()
	require.NoError(t, root.sendRecoveryRequests(t.Context(), last.Block.Qc))
	for _, p := range []*abdrc.ProposalMsg{last, first, middle, middle} {
		require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
	}
	require.Len(t, root.recovery.proposals, 3)
	deliverDelayed(t, root, state)
	requireCurrentVote(t, root, last)
}

func TestRecoveryJoinWitnessFailure(t *testing.T) {
	for _, historical := range []bool{false, true} {
		t.Run(fmt.Sprint(historical), func(t *testing.T) {
			c := newAnchorCluster(t)
			state := clone(t, c.pastTheFirstSuccessor())
			root := restartedRoot(t, firstReplica(c.replicas))
			defer root.recovery.Clear()
			p := clone(t, c.proposals[len(c.proposals)-1])
			hash := sha256.Sum256([]byte("unavailable"))
			p.Block.Payload.PosControls = []drctypes.PosControl{validControl(p.Block, hash)}
			id, err := peer.Decode(p.Block.Author)
			require.NoError(t, err)
			require.NoError(t, p.Sign(c.replicas[id].manager.safety.signer))
			require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
			if historical {
				require.ErrorContains(t, root.onProposalMsg(t.Context(), c.advance()), "triggers recovery")
			}
			asked := make(chan [32]byte, 1)
			root.witnesses = func(_ context.Context, h [32]byte, _ []peer.ID, _ int) ([]byte, error) {
				asked <- h
				return nil, fmt.Errorf("unavailable")
			}
			a := &recoveryAnswer{state: state, done: make(chan error, 1)}
			require.NoError(t, root.acceptAnswer(t.Context(), a))
			select {
			case err = <-root.recovery.results():
			case <-time.After(5 * time.Second):
				t.Fatal("missing fetch result")
			}
			select {
			case got := <-asked:
				require.Equal(t, hash, got)
			default:
				t.Fatal("the leader's witness was not requested")
			}
			err = root.finishFetch(t.Context(), err)
			require.Nil(t, root.pacemaker.GetVoted())
			require.Equal(t, historical, root.recovery.InRecovery())
			if historical {
				require.NoError(t, err)
				require.NotNil(t, root.recovery.tick())
			} else {
				require.Error(t, err)
				require.False(t, root.recovery.InRecovery())
			}
		})
	}
}

func TestRecoveryJoinDiscardsCanceledWork(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	p := c.proposals[len(c.proposals)-1]
	require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
	require.NoError(t, root.acceptAnswer(t.Context(), &recoveryAnswer{state: state, done: make(chan error, 1)}))
	old := root.recovery.results()
	require.NotNil(t, old)
	root.resetVolatile()
	require.Nil(t, root.recovery.results())
	require.Empty(t, root.recovery.proposals)
	require.NoError(t, root.sendRecoveryRequests(t.Context(), c.advance().Block.Qc))
	require.Nil(t, root.recovery.results())
	require.NotNil(t, root.recovery.tick())
	select {
	case err := <-old:
		require.NoError(t, err)
	default:
		t.Fatal("the queued step was lost")
	}
	require.Nil(t, root.pacemaker.GetVoted())
}

func joinReplica(t *testing.T) (*anchorCluster, *ConsensusManager) {
	t.Helper()
	c := newAnchorCluster(t)
	for range 5 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1]
	for id, r := range c.replicas {
		if id.String() != last.Block.Author {
			t.Cleanup(func() { r.manager.recovery.Clear() })
			return c, r.manager
		}
	}
	t.Fatal("no other replica")
	return nil, nil
}

func TestRecoveryJoinKeepsLockSearch(t *testing.T) {
	c, root := joinReplica(t)
	n := len(c.proposals)
	ctx := t.Context()
	require.NoError(t, root.requestRecovery(ctx, c.proposals[n-1].Block.Qc, true))
	target := root.recovery.currentTarget()
	// Admission is the ordinary one: this root has already voted in the round.
	require.ErrorIs(t, root.onProposalMsg(ctx, c.proposals[n-2]), ErrAlreadyVotedForRound)
	require.Equal(t, target, root.recovery.currentTarget())
	require.Empty(t, root.recovery.proposals)
	for id := range c.replicas {
		if id != root.id {
			require.NoError(t, root.onStateReq(ctx, &abdrc.StateRequestMsg{NodeId: id.String()}))
			break
		}
	}
}

func TestRecoveryJoinFinishesAfterTimeout(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	ctx := t.Context()
	require.ErrorContains(t, root.onProposalMsg(ctx, c.proposals[len(c.proposals)-1]), "triggers recovery")
	var p *abdrc.ProposalMsg
	for range 3 {
		p = c.advance()
		require.ErrorContains(t, root.onProposalMsg(ctx, p), "triggers recovery")
	}
	require.True(t, root.pacemaker.AdvanceRoundTC(ctx, &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{
		Epoch: p.Block.Epoch, Round: p.Block.Round, HighQc: p.Block.Qc,
	}}))
	deliverDelayed(t, root, state)
	_, err := root.blockStore().Block(p.Block.Round)
	require.NoError(t, err)
	require.Nil(t, root.pacemaker.GetVoted())
	require.False(t, root.recovery.InRecovery())
	require.Nil(t, root.recovery.tick())
	next := c.advance()
	require.NoError(t, root.onProposalMsg(ctx, next))
	requireCurrentVote(t, root, next)
}

func TestRecoveryJoinSafetyRefusal(t *testing.T) {
	t.Run("live", func(t *testing.T) {
		c, root := joinReplica(t)
		p := c.proposals[len(c.proposals)-1]
		ctx := t.Context()
		require.NoError(t, root.sendRecoveryRequests(ctx, p.Block.Qc))
		root.pacemaker.AdvanceRoundTC(ctx, &drctypes.TimeoutCert{Timeout: &drctypes.Timeout{
			Epoch: p.Block.Epoch, Round: p.Block.Round - 1, HighQc: c.proposals[len(c.proposals)-2].Block.Qc,
		}})
		root.onLocalTimeout(ctx)
		require.NotNil(t, root.pacemaker.GetTimeoutVote())
		root.frontier = &frontierSampler{}
		err := root.onProposalMsg(ctx, p)
		require.ErrorIs(t, err, ErrNotSafeToVote)
		require.NotErrorIs(t, err, errRecoveryWrite)
		require.False(t, root.frontier.faulted.Load())
	})
	t.Run("after installation", func(t *testing.T) {
		f := newFollowup(t, 4, nil)
		f.cm.frontier = &frontierSampler{}
		f.ingress(f.proposal4())
		err := f.cm.onStateResponse(f.ctx, f.state)
		require.ErrorIs(t, err, ErrNotSafeToVote)
		require.NotErrorIs(t, err, errRecoveryWrite)
		require.False(t, f.cm.frontier.faulted.Load())
		require.Empty(t, f.votes())
	})
}

func TestRecoveryJoinTargetBeyondShare(t *testing.T) {
	c := newAnchorCluster(t)
	c.pastTheFirstSuccessor()
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	// Use a small share to exercise the size boundary without a large allocation.
	tb := *root.trustBase.Load()
	tb.RootNodes = slices.Repeat(tb.RootNodes, 1024)
	root.trustBase.Store(&tb)
	for range 2 {
		p := clone(t, c.advance())
		p.Block.Payload.HandoffRecords = [][]byte{make([]byte, proposalBytes/len(tb.RootNodes))}
		require.NoError(t, p.Sign(c.replicas[c.leader(p.Block.Round)].manager.safety.signer))
		require.ErrorContains(t, root.onProposalMsg(t.Context(), p), "triggers recovery")
		require.Equal(t, p.Block.Qc.GetRound(), root.recovery.ToRound())
		require.Empty(t, root.recovery.proposals)
		require.NotNil(t, root.recovery.tick())
	}
}

// refusedOnExecution adds a quorum change without the validators' requests.
func refusedOnExecution(t *testing.T, f *followup, b *drctypes.BlockData) {
	t.Helper()
	require.NotEmpty(t, f.state.CommittedHead.ShardInfo)
	si := f.state.CommittedHead.ShardInfo[0]
	b.Payload.Requests = []*drctypes.IRChangeReq{{Partition: si.Partition, Shard: si.Shard, CertReason: drctypes.Quorum}}
}

// timedOutBlock is a proposal of round 3 which does not execute, and a state
// which ends before the block of round 4.
func timedOutBlock(t *testing.T) (*followup, *abdrc.ProposalMsg) {
	t.Helper()
	f := newFollowup(t, 2, func(state *abdrc.StateMsg, _ *drctypes.BlockData) {
		state.Pending = state.Pending[:len(state.Pending)-1]
	})
	old := clone(t, f.block4)
	old.Round--
	refusedOnExecution(t, f, old)
	return f, f.signed(old, nil)
}

func TestRecoveryJoinContinuesAfterTimedOutBlock(t *testing.T) {
	f, old := timedOutBlock(t)
	f.ingress(old)
	f.ingress(f.proposal4())
	require.NoError(t, f.cm.onStateResponse(f.ctx, f.state))
	_, err := f.cm.blockStore().Block(old.Block.Round)
	require.Error(t, err)
	require.False(t, f.cm.recovery.InRecovery())
	require.Len(t, f.votes(), 1)
	require.EqualValues(t, 4, f.cm.pacemaker.GetVoted().VoteInfo.RoundNumber)
}

func TestRecoveryJoinDoesNotRetryAFailedBlock(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	root := restartedRoot(t, firstReplica(c.replicas))
	defer root.recovery.Clear()
	ctx := t.Context()
	require.ErrorContains(t, root.onProposalMsg(ctx, c.proposals[len(c.proposals)-1]), "triggers recovery")
	// The block of the next round cannot be executed, so the later ones lack their parent.
	bad := clone(t, c.advance())
	bad.Block.Payload.PosControls = []drctypes.PosControl{validControl(bad.Block, sha256.Sum256([]byte("unavailable")))}
	require.NoError(t, bad.Sign(c.replicas[c.leader(bad.Block.Round)].manager.safety.signer))
	require.ErrorContains(t, root.onProposalMsg(ctx, bad), "triggers recovery")
	require.ErrorContains(t, root.onProposalMsg(ctx, c.advance()), "triggers recovery")
	fetched := make(chan struct{}, 4)
	root.witnesses = func(context.Context, [32]byte, []peer.ID, int) ([]byte, error) {
		fetched <- struct{}{}
		return nil, errors.New("unavailable")
	}
	deliverDelayed(t, root, state)
	require.True(t, root.recovery.InRecovery())
	require.Len(t, fetched, 1)
	net := root.net.(*testnetwork.MockNet)
	requests := len(net.SentMessages(network.ProtocolRootStateReq))
	tick := root.recovery.tick()
	require.NotNil(t, tick)
	require.NoError(t, root.onProposalMsg(ctx, bad))
	require.Nil(t, root.recovery.active)
	require.Len(t, net.SentMessages(network.ProtocolRootStateReq), requests)
	require.Equal(t, tick, root.recovery.tick())
}

// liveProposal opens a recovery with a live proposal of round 4, to be joined
// once the state, which ends before that block, is installed.
func liveProposal(t *testing.T, change func(*followup, *drctypes.BlockData)) *followup {
	t.Helper()
	f := newFollowup(t, 3, func(state *abdrc.StateMsg, _ *drctypes.BlockData) {
		state.Pending = state.Pending[:len(state.Pending)-1]
	})
	f.cm.frontier = &frontierSampler{}
	block := clone(t, f.block4)
	if change != nil {
		change(f, block)
	}
	f.ingress(f.signed(block, f.tc))
	return f
}

// installThenJoin installs the state, lets the caller arm a fault and runs the join.
func installThenJoin(t *testing.T, f *followup, arm func()) error {
	t.Helper()
	require.NoError(t, f.cm.acceptAnswer(f.ctx, &recoveryAnswer{state: f.state, done: make(chan error, 1)}))
	require.NotNil(t, f.cm.recovery.active)
	arm()
	return f.cm.finishFetch(f.ctx, <-f.cm.recovery.results())
}

func TestRecoveryJoinExecutionFailureIsARefusal(t *testing.T) {
	f := liveProposal(t, func(f *followup, b *drctypes.BlockData) { refusedOnExecution(t, f, b) })
	err := installThenJoin(t, f, func() {})
	require.ErrorContains(t, err, "failed to execute proposal")
	require.NotErrorIs(t, err, errRecoveryWrite)
	require.False(t, f.cm.frontier.faulted.Load())
	require.Empty(t, f.votes())
}

// journalDownSigner is a signer whose journal cannot say whether it recorded the signature.
type journalDownSigner struct{ abcrypto.Signer }

func (journalDownSigner) SignBytes([]byte) ([]byte, error) {
	return nil, fmt.Errorf("%w: fence lost", signerjournal.ErrWriteUncertain)
}

func TestUncertainWriteLeavesRefusalsUnmarked(t *testing.T) {
	for _, refusal := range []error{storage.ErrDecisionConflict, storage.ErrBelowMark, storage.ErrDecisionEpoch} {
		require.NotErrorIs(t, uncertainWrite("record", refusal), storage.ErrPersistenceUncertain)
	}
	require.ErrorIs(t, uncertainWrite("record", errors.New("disk full")), storage.ErrPersistenceUncertain)
}

func TestCustodyDecisionMarksOnlyWrites(t *testing.T) {
	t.Run("refusals", func(t *testing.T) {
		r := newCustodyRig(t)
		m := r.open("")
		require.NoError(t, r.journal.Raise(1, 9, 0, nil))
		store := m.storage.(*custodySafetyStore)
		record := func(round uint64) error {
			_, err := m.recordDecision(store, storage.DecisionVote, 1, round, []byte("s"), []byte("m"), DecisionMarks{Voted: round, QCRound: round - 1})
			return err
		}
		err := record(5)
		require.ErrorIs(t, err, signerjournal.ErrBelowMark)
		require.NotErrorIs(t, err, storage.ErrPersistenceUncertain)
		require.NoError(t, r.journal.SetGate(false, r.binding.Generation))
		err = record(12)
		require.ErrorIs(t, err, signerjournal.ErrGateClosed)
		require.NotErrorIs(t, err, storage.ErrPersistenceUncertain)
	})
	for _, fault := range []string{"root decision", "root rounds"} {
		t.Run(fault, func(t *testing.T) {
			r := newCustodyRig(t)
			_, err := r.open(fault).MakeVote(r.committingBlock(5), hash32(1), nil, nil)
			require.ErrorIs(t, err, storage.ErrPersistenceUncertain)
		})
	}
}

func TestRecoveryJoinUncertainWriteLatches(t *testing.T) {
	for name, arm := range map[string]func(*followup){
		"block":     func(f *followup) { f.db.failBlock = true },
		"last vote": func(f *followup) { f.db.failWrite = true },
		"signature record": func(f *followup) {
			f.cm.safety.signer = journalDownSigner{f.cm.safety.signer}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := liveProposal(t, nil)
			err := installThenJoin(t, f, func() { arm(f) })
			require.ErrorIs(t, err, errRecoveryWrite)
			require.True(t, f.cm.frontier.faulted.Load())
			require.Empty(t, f.votes())
		})
	}
}

// failCommits is a store whose commits fail once armed.
type failCommits struct {
	storage.BoltDB
	armed *bool
}

func (f failCommits) CommitBlock(b *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput) error {
	if *f.armed {
		return errors.New("disk full")
	}
	return f.BoltDB.CommitBlock(b, recs, cut, obs)
}

func (f failCommits) CommitBlockWithFreezes(b *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput, freezes []storage.FreezeEvidenceRef) error {
	if *f.armed {
		return errors.New("disk full")
	}
	return f.BoltDB.CommitBlockWithFreezes(b, recs, cut, obs, freezes)
}

func (f failCommits) CommitBlockWithHandoffCheckpoint(b *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput, freezes []storage.FreezeEvidenceRef, checkpoint []byte) error {
	if *f.armed {
		return errors.New("disk full")
	}
	return f.BoltDB.CommitBlockWithHandoffCheckpoint(b, recs, cut, obs, freezes, checkpoint)
}

func TestRecoveryJoinKeepsTimerAfterUncertainWrite(t *testing.T) {
	c := newAnchorCluster(t)
	state := clone(t, c.pastTheFirstSuccessor())
	source := firstReplica(c.replicas)
	root := restartedRoot(t, source)
	defer root.recovery.Clear()
	armed := false
	faulty := failCommits{root.blockStore().GetDB().(storage.BoltDB), &armed}
	bs, err := storage.NewFromCheckpoint(crypto.SHA256, source.oldHead, faulty, root.orchestration, root.log, storage.GenesisPins{}, storage.ProfileHandoff)
	require.NoError(t, err)
	root.storeRef.Store(bs)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	require.ErrorContains(t, root.onProposalMsg(ctx, c.proposals[len(c.proposals)-1]), "triggers recovery")
	for range 3 {
		require.ErrorContains(t, root.onProposalMsg(ctx, c.advance()), "triggers recovery")
	}
	require.NoError(t, root.acceptAnswer(ctx, &recoveryAnswer{state: state, done: make(chan error, 1)}))
	armed = true
	for err == nil && root.recovery.active != nil {
		select {
		case result := <-root.recovery.results():
			err = root.finishFetch(ctx, result)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
	}
	require.ErrorIs(t, err, errRecoveryWrite)
	require.True(t, root.recovery.InRecovery())
	require.NotNil(t, root.recovery.tick())
}

func TestRecoveryJoinKeepsRequestsUntilReady(t *testing.T) {
	c, root := joinReplica(t)
	n := len(c.proposals)
	ctx := t.Context()
	last := c.proposals[n-1]
	require.NoError(t, root.sendRecoveryRequests(ctx, last.Block.Qc))
	net := root.net.(*testnetwork.MockNet)
	before := len(net.SentMessages(network.ProtocolRootStateReq))
	tick := root.recovery.tick()
	target := root.recovery.currentTarget()
	for range 10 {
		require.NoError(t, root.onProposalMsg(ctx, c.proposals[n-3]))
	}
	require.Len(t, net.SentMessages(network.ProtocolRootStateReq), before)
	require.Equal(t, tick, root.recovery.tick())
	require.Equal(t, target, root.recovery.currentTarget())

	// The leader can only be selected on the executed parent.
	root.leaderSelector = struct{ Leader }{root.leaderSelector}
	other := clone(t, last)
	for id, replica := range c.replicas {
		if id != root.id && id.String() != last.Block.Author {
			other.Block.Author = id.String()
			require.NoError(t, other.Sign(replica.manager.safety.signer))
			break
		}
	}
	_ = root.onProposalMsg(ctx, other)
	require.Equal(t, target, root.recovery.currentTarget())
	require.Equal(t, tick, root.recovery.tick())
	require.Len(t, net.SentMessages(network.ProtocolRootStateReq), before)
}
