package consensus

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

// stuckRoot is a root after a hard stop. It voted for the last block but one, whose certificate only its collector has.
type stuckRoot struct {
	*ConsensusManager
	replica   *anchorReplica
	db        storage.BoltDB
	transport *answeringNet
	path      string
	reads     int // of the kept blocks
	lost      uint64
	collector peer.ID
	answer    *abdrc.StateMsg // the collector's state
}

// readCounter counts the reads of the kept blocks, which lack the one of the lost round.
type readCounter struct {
	storage.BoltDB
	reads *int
	lost  *uint64
}

func (s readCounter) VoteBlocks(epoch uint64) (map[uint64]*drctypes.BlockData, error) {
	*s.reads++
	blocks, err := s.BoltDB.VoteBlocks(epoch)
	delete(blocks, *s.lost)
	return blocks, err
}

func newStuckRoot(t *testing.T) *stuckRoot {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 6 {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1].Block
	s := &stuckRoot{collector: c.leader(last.Round), answer: clone(t, c.state())}
	require.Equal(t, last.Qc.GetRound(), s.answer.CommittedHead.CommitQc.GetRound())
	for id, r := range replicas {
		if id != s.collector {
			s.replica = r
		}
	}
	s.replica.manager.params.LocalTimeout = 500 * time.Millisecond
	s.path = s.replica.dbPath
	s.restart(t)
	require.Equal(t, last.Qc.GetParentRound(), s.blockStore().GetHighQc().GetRound())
	return s
}

// restart is a new process on what a hard stop leaves.
func (s *stuckRoot) restart(t *testing.T) {
	s.path = lockImage(t, s.path)
	db, err := storage.OpenRootBoltStorageWithDurability(s.path, storage.RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	old := s.replica.manager
	s.db, s.transport = db, &answeringNet{MockNet: testnetwork.NewRootMockNetwork(), collector: s.collector}
	s.ConsensusManager, err = NewConsensusManager(old.id, s.replica.store, old.orchestration, s.transport, old.safety.signer, readCounter{db, &s.reads, &s.lost},
		testobservability.Default(t), storage.GenesisPins{}, WithConsensusParams(*old.params), WithRecoveryProfile2(s.replica.history))
	require.NoError(t, err)
	t.Cleanup(s.pacemaker.Stop)
	require.NoError(t, restoreOnly(t, s.ConsensusManager))
	s.reads = 0
}

func (s *stuckRoot) asked() (peers []peer.ID) {
	for _, m := range s.transport.SentMessages(network.ProtocolRootStateReq) {
		peers = append(peers, m.ID)
	}
	return peers
}

func (s *stuckRoot) files(t *testing.T) (all [][]byte) {
	for _, suffix := range []string{"", ".signing", ".chain"} {
		data, err := os.ReadFile(s.path + suffix)
		require.NoError(t, err)
		all = append(all, data)
	}
	return all
}

// give hands the root an answer of the collector, as the loop does.
func (s *stuckRoot) give(t *testing.T, rsp *abdrc.StateMsg) (bool, error) {
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); _ = s.sendCertificates(ctx) }()
	defer func() { cancel(); <-done }()
	now := time.Now()
	s.follow.requested, s.follow.until = s.collector, now.Add(time.Second)
	return s.beginPolledRecovery(ctx, rsp, messageOrigin{from: s.collector, known: true}, now)
}

func (s *stuckRoot) requireRecovered(t *testing.T) {
	head := s.answer.CommittedHead
	require.Equal(t, head.GetRound(), s.blockStore().CommittedRound())
	require.Equal(t, head.CommitQc.GetRound(), s.blockStore().GetHighQc().GetRound())
	state, err := s.blockStore().GetState()
	require.NoError(t, err)
	require.Equal(t, head.CommitQc.LedgerCommitInfo.Hash, state.CommittedHead.CommitQc.LedgerCommitInfo.Hash)
	require.False(t, s.recovery.InRecovery())
}

func TestStuckRoundAsksOneRootAtATime(t *testing.T) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	c.advance()
	last := c.advance()
	timeout := func(r *anchorReplica) (asked []peer.ID) {
		r.net.ResetSentMessages(network.ProtocolRootStateReq)
		r.manager.onLocalTimeout(t.Context())
		for _, m := range r.net.SentMessages(network.ProtocolRootStateReq) {
			asked = append(asked, m.ID)
		}
		return asked
	}
	var firsts []peer.ID
	for id, r := range replicas {
		r.manager.sendTimeoutVote(t.Context(), "silent_leader")
		require.Empty(t, timeout(r), "the first deadline of a round, although its timeout vote went out early")
		var asked []peer.ID
		for range 6 {
			peers := timeout(r)
			require.Len(t, peers, 1)
			asked = append(asked, peers...)
		}
		require.Equal(t, asked[:3], asked[3:])
		require.NotContains(t, asked, id)
		firsts = append(firsts, asked[0])
		slices.Sort(asked)
		require.Len(t, slices.Compact(asked), 3, "every other root in turn")
	}
	slices.Sort(firsts)
	require.Len(t, slices.Compact(firsts), 4, "every root begins with another one")

	for id, r := range replicas {
		if id == c.leader(last.Block.Round) {
			continue
		}
		round := r.manager.pacemaker.GetCurrentRound()
		require.NoError(t, r.manager.onProposalMsg(t.Context(), last))
		require.Greater(t, r.manager.pacemaker.GetCurrentRound(), round)
		require.Empty(t, timeout(r), "a new round")

		r.manager.recovery.setTarget(recoveryTarget{qc: last.Block.Qc})
		require.Empty(t, timeout(r), "a recovery asks for itself")
		r.manager.recovery.Clear()
		r.manager.memberOverride = func() bool { return false }
		require.Empty(t, timeout(r), "not a member")
		r.manager.memberOverride = nil
		require.Len(t, timeout(r), 1)
	}
}

func TestStuckRoundIgnoresFalseAnswers(t *testing.T) {
	s := newStuckRoot(t)
	before, committed, highest := s.files(t), s.blockStore().CommittedRound(), s.blockStore().GetHighQc()
	now := time.Now()
	for _, test := range []struct {
		name   string
		origin messageOrigin
		until  time.Time
	}{
		{"from another root", messageOrigin{from: s.id, known: true}, now.Add(time.Second)},
		{"from an unknown sender", messageOrigin{from: s.collector}, now.Add(time.Second)},
		{"late", messageOrigin{from: s.collector, known: true}, now},
	} {
		s.follow.requested, s.follow.until = s.collector, test.until
		started, err := s.beginPolledRecovery(t.Context(), clone(t, s.answer), test.origin, now)
		require.NoError(t, err, test.name)
		require.False(t, started, test.name)
		require.Equal(t, committed, s.blockStore().CommittedRound(), test.name)
	}

	own, err := s.blockStore().GetState()
	require.NoError(t, err)
	for _, test := range []struct {
		name  string
		spoil func(*abdrc.StateMsg)
		fails string
	}{
		{name: "no head", spoil: func(m *abdrc.StateMsg) { m.CommittedHead = nil }},
		{name: "no block", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.Block = nil }},
		{name: "no certificate", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.CommitQc = nil }},
		{name: "empty certificate", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.CommitQc.VoteInfo = nil }},
		{name: "old", spoil: func(m *abdrc.StateMsg) { *m = *clone(t, own) }},
		{name: "old head with the certificate", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.Block.Round = committed }},
		{name: "a certificate it has", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.CommitQc = highest }},
		{name: "head of another epoch", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.Block.Epoch++ }},
		{name: "certificate of another epoch", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.CommitQc.VoteInfo.Epoch++ }},
		{name: "another epoch", spoil: func(m *abdrc.StateMsg) {
			m.CommittedHead.Block.Epoch++
			m.CommittedHead.CommitQc.VoteInfo.Epoch++
		}},
		{name: "no quorum", fails: "verify polled peer QC", spoil: func(m *abdrc.StateMsg) {
			for id := range m.CommittedHead.CommitQc.Signatures {
				delete(m.CommittedHead.CommitQc.Signatures, id)
				break
			}
		}},
		{name: "changed certificate", fails: "verify polled peer QC", spoil: func(m *abdrc.StateMsg) {
			m.CommittedHead.CommitQc.VoteInfo.CurrentRootHash[0]++
		}},
		{name: "a signature of no one", fails: "verify polled peer QC", spoil: func(m *abdrc.StateMsg) {
			for id, sig := range m.CommittedHead.CommitQc.Signatures {
				changed := slices.Clone(sig)
				changed[0]++
				m.CommittedHead.CommitQc.Signatures[id] = changed
			}
		}},
	} {
		spoiled := clone(t, s.answer)
		test.spoil(spoiled)
		started, err := s.give(t, spoiled)
		if test.fails == "" {
			require.NoError(t, err, test.name)
		} else {
			require.ErrorContains(t, err, test.fails, test.name)
		}
		require.False(t, started, test.name)
		require.False(t, s.recovery.InRecovery(), test.name)
		require.Equal(t, committed, s.blockStore().CommittedRound(), test.name)
		require.Equal(t, highest, s.blockStore().GetHighQc(), test.name)
	}
	require.Zero(t, s.reads, "the certificate is verified before the kept blocks are read")
	require.Equal(t, before, s.files(t), "nothing is written")

	// only the certificate counts: whatever else the answer says does not reach the store
	s.answer.Pending = append(slices.Repeat([]*drctypes.BlockData{nil}, 1000), &drctypes.BlockData{Round: 1})
	head := clone(t, s.answer)
	head.CommittedHead.Block.Payload, head.CommittedHead.ShardInfo = nil, nil
	started, err := s.give(t, head)
	require.NoError(t, err)
	require.False(t, started)
	s.requireRecovered(t)
}

// A certificate is of no use without the block, and an incumbent does not take the block from the answer.
func TestStuckRoundWithoutTheBlock(t *testing.T) {
	s := newStuckRoot(t)
	s.lost = s.answer.CommittedHead.CommitQc.GetRound()
	before, committed := s.files(t), s.blockStore().CommittedRound()
	started, err := s.give(t, s.answer)
	require.NoError(t, err)
	require.False(t, started)
	require.False(t, s.recovery.InRecovery())
	require.Equal(t, 1, s.reads)
	require.Equal(t, committed, s.blockStore().CommittedRound())
	require.Equal(t, before, s.files(t))
}

// answeringNet delivers the collector's answer to a request, as the transport does with its sender. The others stay silent.
type answeringNet struct {
	*testnetwork.MockNet
	collector peer.ID
	answer    *abdrc.StateMsg // nil: the collector is silent too
}

func (n *answeringNet) TrackOrigins()                          {}
func (n *answeringNet) TakeOrigin(any) (peer.ID, uint64, bool) { return n.collector, 0, true }
func (n *answeringNet) Send(ctx context.Context, msg any, to ...peer.ID) error {
	if _, ok := msg.(*abdrc.StateRequestMsg); ok && n.answer != nil && slices.Contains(to, n.collector) {
		n.Receive(n.answer)
	}
	return n.MockNet.Send(ctx, msg, to...)
}

func (s *stuckRoot) run(t *testing.T, answer *abdrc.StateMsg) (stop func(), ended <-chan error) {
	s.transport.answer = answer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- s.Run(ctx) }()
	return cancel, done
}

func TestStuckRoundRequestsHaveAPause(t *testing.T) {
	s := newStuckRoot(t)
	start := time.Now()
	stop, ended := s.run(t, nil)
	require.Eventually(t, func() bool { return len(s.asked()) >= 4 }, 60*time.Second, 5*time.Millisecond)
	passed := time.Since(start)
	stop()
	<-ended
	asked := s.asked()
	require.GreaterOrEqual(t, passed, time.Duration(len(asked)+1)*s.params.LocalTimeout-100*time.Millisecond, "one request a deadline, from the second one on")
	require.Equal(t, asked[0], asked[3])
	first := slices.Clone(asked[:3])
	slices.Sort(first)
	require.Len(t, slices.Compact(first), 3)
}

// The replay writes as it does at the start: if it fails in the middle, the process ends, and the next one gets there from the same files.
func TestStuckRoundFailedReplayEndsTheProcess(t *testing.T) {
	s := newStuckRoot(t)
	lock, voted := mustRound(t, s.db.GetHighestQcRound), mustRound(t, s.db.GetHighestVotedRound)
	failure := errors.New("injected")
	hook := func() error { return failure }
	s.recoveryBeforeSwap.Store(&hook)
	stop, ended := s.run(t, s.answer)
	defer stop()
	select {
	case err := <-ended:
		require.ErrorIs(t, err, errRecoveryWrite)
		require.ErrorIs(t, err, failure)
	case <-time.After(60 * time.Second):
		t.Fatal("the process goes on")
	}
	s.pacemaker.Stop()

	s.restart(t)
	require.Equal(t, lock, mustRound(t, s.db.GetHighestQcRound))
	require.Equal(t, voted, mustRound(t, s.db.GetHighestVotedRound))
	round := s.answer.CommittedHead.CommitQc.GetRound()
	stop, ended = s.run(t, s.answer)
	require.Eventually(t, func() bool {
		return slices.ContainsFunc(s.transport.SentMessages(network.ProtocolRootTimeout), func(m testnetwork.PeerMessage) bool {
			timeout := m.Message.(*abdrc.TimeoutMsg).Timeout
			return timeout.Round > round && timeout.HighQc.GetRound() == round
		})
	}, 60*time.Second, 5*time.Millisecond, "its next timeout carries the certificate to the others")
	stop()
	<-ended
	s.requireRecovered(t)
}
