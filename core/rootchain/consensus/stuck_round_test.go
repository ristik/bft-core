package consensus

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

// stuckRoot is a root after a hard stop. It voted for the last block but one, whose certificate only its collector has.
type stuckRoot struct {
	*ConsensusManager
	replica   *anchorReplica
	replicas  map[peer.ID]*anchorReplica
	db        storage.BoltDB
	transport *answeringNet
	path      string
	faults    storeFaults
	reads     int // of the kept blocks
	collector peer.ID
	answer    *abdrc.StateMsg // the collector's state
}

type storeFaults struct {
	lost        uint64 // the round of a kept block that is not there
	certificate uint64 // the round of a block that cannot be stored with its certificate, the first time
	commit      error
}

// stuckStore counts the reads of the kept blocks and fails as it is told.
type stuckStore struct {
	storage.BoltDB
	s *stuckRoot
}

func (f stuckStore) VoteBlocks(epoch uint64) (map[uint64]*drctypes.BlockData, error) {
	f.s.reads++
	blocks, err := f.BoltDB.VoteBlocks(epoch)
	delete(blocks, f.s.faults.lost)
	return blocks, err
}

func (f stuckStore) WriteBlock(block *storage.ExecutedBlock, root bool) error {
	if block.Qc != nil && block.GetRound() == f.s.faults.certificate {
		f.s.faults.certificate = 0
		return errors.New("injected")
	}
	return f.BoltDB.WriteBlock(block, root)
}

func (f stuckStore) CommitBlock(block *storage.ExecutedBlock, recs []rootrecords.Record, cut *storage.CutEntry, obs []storage.ObservationInput) error {
	if err := f.s.faults.commit; err != nil {
		return err
	}
	return f.BoltDB.CommitBlock(block, recs, cut, obs)
}

func newStuckRoot(t *testing.T) *stuckRoot { return stuckRootOf(t, false) }

// stuckRootOf is one of the voters, or the collector itself, which stops before it has the certificate and is asked by the test all the same.
func stuckRootOf(t *testing.T, itself bool) *stuckRoot {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for range 5 {
		c.advance()
	}
	var voted string
	c.voted = func(next *anchorReplica) { voted = lockImage(t, next.dbPath) }
	c.advance()
	last := c.proposals[len(c.proposals)-1].Block
	s := &stuckRoot{replicas: replicas, collector: c.leader(last.Round), answer: clone(t, c.state())}
	require.Equal(t, last.Qc.GetRound(), s.answer.CommittedHead.CommitQc.GetRound())
	for id, r := range replicas {
		if (id == s.collector) == itself {
			s.replica = r
		}
	}
	s.replica.manager.params.LocalTimeout = 500 * time.Millisecond
	s.path = s.replica.dbPath
	if itself {
		s.path = voted
	}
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
	s.ConsensusManager, err = NewConsensusManager(old.id, s.replica.store, old.orchestration, s.transport, old.safety.signer, stuckStore{db, s},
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
	started, _, err := s.beginPolledRecovery(ctx, rsp, messageOrigin{from: s.collector, known: true}, now)
	return started, err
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
		r.manager.pacemaker.roundStart = r.manager.pacemaker.roundStart.Add(-r.manager.params.LocalTimeout) // one more deadline has passed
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
		started, _, err := s.beginPolledRecovery(t.Context(), clone(t, s.answer), test.origin, now)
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
		{name: "a lower head than the certificate commits", spoil: func(m *abdrc.StateMsg) { m.CommittedHead.CommitQc.LedgerCommitInfo.RootChainRoundNumber++ }},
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
	s.faults.lost = s.answer.CommittedHead.CommitQc.GetRound()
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
	once      bool            // silent after one answer
}

func (n *answeringNet) TrackOrigins()                          {}
func (n *answeringNet) TakeOrigin(any) (peer.ID, uint64, bool) { return n.collector, 0, true }
func (n *answeringNet) Send(ctx context.Context, msg any, to ...peer.ID) error {
	if _, ok := msg.(*abdrc.StateRequestMsg); ok && n.answer != nil && slices.Contains(to, n.collector) {
		n.Receive(n.answer)
		if n.once {
			n.answer = nil
		}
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

// The timeouts of others make this root's round time out early, and once more when the clock ticks next. Neither is a deadline.
func TestStuckRoundCountsDeadlinesNotEarlyTimeouts(t *testing.T) {
	s := newStuckRoot(t)
	s.params.LocalTimeout, s.pacemaker.maxRoundLen = time.Second, time.Second
	require.NoError(t, s.startContext(t.Context()))
	round := s.pacemaker.GetCurrentRound()
	var timeouts []*abdrc.TimeoutMsg
	for id, r := range s.replicas {
		if id != s.id && id != s.collector {
			require.Equal(t, round, r.manager.pacemaker.GetCurrentRound())
			r.net.ResetSentMessages(network.ProtocolRootTimeout)
			r.manager.sendTimeoutVote(t.Context(), "pacemaker")
			timeouts = append(timeouts, r.net.SentMessages(network.ProtocolRootTimeout)[0].Message.(*abdrc.TimeoutMsg))
		}
	}
	require.Len(t, timeouts, 2)
	untilAsked := func() time.Duration {
		start := s.pacemaker.roundStart
		s.transport.ResetSentMessages(network.ProtocolRootStateReq)
		for len(s.asked()) == 0 {
			s.handlePacemakerEvent(t.Context(), <-s.pacemaker.StatusEvents())
		}
		require.Len(t, s.asked(), 1)
		return time.Since(start)
	}
	for _, m := range timeouts {
		require.NoError(t, s.onTimeoutMsg(t.Context(), m))
	}
	require.False(t, s.pacemaker.timeoutBroadcast)
	require.EqualValues(t, pmsRoundTimeout, s.pacemaker.status.Load(), "two timeouts of four end the round early")
	require.GreaterOrEqual(t, untilAsked(), 2*s.params.LocalTimeout)

	require.NoError(t, s.onTimeoutMsg(t.Context(), s.pacemaker.GetTimeoutVote()))
	require.Equal(t, round+1, s.pacemaker.GetCurrentRound())
	s.follow.until = time.Time{} // the first request has had its time
	require.GreaterOrEqual(t, untilAsked(), 2*s.params.LocalTimeout, "a new round counts from its own start")
}

// The certificate comes when the root is already in a later round, entered by a timeout certificate. It commits the block and stays in that
// round: this root would be the leader of the round after the certificate, which is over.
func TestStuckRoundStaysInALaterRound(t *testing.T) {
	s := stuckRootOf(t, true)
	require.NoError(t, s.startContext(t.Context()))
	ended := s.answer.CommittedHead.CommitQc.GetRound() + 1
	leader, err := s.leaderSelector.GetLeaderForRound(ended)
	require.NoError(t, err)
	require.Equal(t, s.id, leader)
	tc := &drctypes.TimeoutCert{Timeout: drctypes.NewTimeout(ended, s.trustBase.Load().Epoch, s.blockStore().GetHighQc())}
	for range 7 { // the deadline grows only after several of them
		tc.Timeout.Round = max(ended, s.pacemaker.GetCurrentRound())
		require.True(t, s.pacemaker.AdvanceRoundTC(t.Context(), clone(t, tc)))
	}
	s.sendTimeoutVote(t.Context(), "pacemaker")
	round, last, vote, deadline := s.pacemaker.GetCurrentRound(), s.pacemaker.LastRoundTC(), s.pacemaker.GetTimeoutVote(), s.pacemaker.roundTimeout()
	require.NotNil(t, vote)
	require.Greater(t, deadline, s.params.LocalTimeout)
	started, err := s.give(t, s.answer)
	require.NoError(t, err)
	require.False(t, started)
	s.requireRecovered(t)
	require.Equal(t, round, s.pacemaker.GetCurrentRound())
	require.Same(t, last, s.pacemaker.LastRoundTC())
	require.Same(t, vote, s.pacemaker.GetTimeoutVote())
	require.Equal(t, deadline, s.pacemaker.roundTimeout())
	require.Empty(t, s.transport.SentMessages(network.ProtocolRootProposal))
}

// The replay can fail in a way that makes the root ask the others. That recovery goes on.
func TestStuckRoundKeepsTheRecoveryItCauses(t *testing.T) {
	s := newStuckRoot(t)
	require.NoError(t, s.startContext(t.Context()))
	s.faults.certificate = s.answer.CommittedHead.CommitQc.GetRound()
	started, err := s.give(t, s.answer)
	require.NoError(t, err)
	require.False(t, started)
	target := s.recovery.currentTarget()
	require.Equal(t, s.answer.CommittedHead.CommitQc.GetRound(), target.qc.GetRound())
	require.False(t, target.lock)
	require.NotEmpty(t, s.asked())
}

// The answer behind such a replay does not serve the recovery the replay began as well: that one waits for a fresh answer.
func TestStuckRoundUsesAnAnswerOnce(t *testing.T) {
	s := stuckRootOf(t, true)
	certificate := s.answer.CommittedHead.CommitQc.GetRound()
	for id := range s.replicas {
		if id != s.id {
			s.transport.collector = id // the root itself is the collector, so another one answers
		}
	}
	tc := &drctypes.TimeoutCert{Timeout: drctypes.NewTimeout(certificate+3, s.trustBase.Load().Epoch, s.blockStore().GetHighQc())}
	require.NoError(t, s.db.WriteTC(tc))
	s.faults.certificate = certificate
	var installs, asked atomic.Int64
	hook := func() error {
		installs.Add(1)
		asked.Store(int64(len(s.asked())))
		return nil
	}
	s.recoveryBeforeSwap.Store(&hook)
	s.transport.once = true
	stop, ended := s.run(t, s.answer)
	defer stop()
	require.Eventually(t, func() bool { return installs.Load() > 0 && int64(len(s.asked())) > asked.Load()+recoveryBatchSize },
		60*time.Second, 5*time.Millisecond, "the recovery asks, and asks again")
	require.EqualValues(t, 1, installs.Load())
	target := s.recovery.currentTarget()
	require.Equal(t, certificate, target.qc.GetRound())
	require.False(t, target.lock)
	require.NotNil(t, s.recovery.tick())
	require.Less(t, s.blockStore().GetHighQc().GetRound(), certificate)
	require.Equal(t, tc.GetRound()+1, s.pacemaker.GetCurrentRound())
	require.Empty(t, s.transport.SentMessages(network.ProtocolRootProposal))

	s.transport.Receive(clone(t, s.answer))
	require.Eventually(t, func() bool { return installs.Load() == 2 && !s.recovery.InRecovery() }, 60*time.Second, 5*time.Millisecond)
	stop()
	<-ended
	s.requireRecovered(t)
}

// At the start the same failure asks for nothing: the first round has not begun.
func TestStuckRoundFailureAtTheStart(t *testing.T) {
	s := newStuckRoot(t)
	lock := mustRound(t, s.db.GetHighestQcRound)
	require.Equal(t, lock, s.blockStore().GetHighQc().GetRound())
	s.path = s.replica.dbPath
	s.faults.certificate = lock
	s.restart(t)
	require.Less(t, s.blockStore().GetHighQc().GetRound(), lock)
	require.False(t, s.recovery.InRecovery())
}

// The replay writes as it does at the start: if it fails in the middle, the process ends, and the next one gets there from the same files.
func TestStuckRoundFailedReplayEndsTheProcess(t *testing.T) {
	failure := errors.New("injected")
	t.Run("before the new store is in place", func(t *testing.T) {
		s := newStuckRoot(t)
		hook := func() error { return failure }
		s.recoveryBeforeSwap.Store(&hook)
		s.endsAndRestarts(t, failure)
	})
	t.Run("in the commit by the certificate", func(t *testing.T) {
		s := newStuckRoot(t)
		s.faults.commit = failure
		s.endsAndRestarts(t, failure)
	})
}

func (s *stuckRoot) endsAndRestarts(t *testing.T, failure error) {
	lock, voted := mustRound(t, s.db.GetHighestQcRound), mustRound(t, s.db.GetHighestVotedRound)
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

	s.faults = storeFaults{}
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
