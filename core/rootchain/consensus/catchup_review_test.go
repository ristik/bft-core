package consensus

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func revState(t *testing.T, m *ConsensusManager) *abdrc.StateMsg {
	t.Helper()
	s, err := m.blockStore().GetState()
	require.NoError(t, err)
	return s
}

func revBytes(t *testing.T, v any) []byte {
	t.Helper()
	b, err := types.Cbor.Marshal(v)
	require.NoError(t, err)
	return b
}

func (c *anchorCluster) leader(round uint64) peer.ID {
	id, err := firstReplica(c.replicas).manager.leaderSelector.GetLeaderForRound(round)
	require.NoError(c.t, err)
	return id
}

// revTimeout lets the given roots time out their round and gives every timeout to collector.
func revTimeout(t *testing.T, rs map[peer.ID]*anchorReplica, skip peer.ID, collector *anchorReplica) {
	ctx := context.Background()
	var msgs []*abdrc.TimeoutMsg
	for id, r := range rs {
		if id == skip {
			continue
		}
		r.net.ResetSentMessages(network.ProtocolRootTimeout)
		r.manager.onLocalTimeout(ctx)
		sent := r.net.SentMessages(network.ProtocolRootTimeout)
		require.NotEmpty(t, sent)
		msgs = append(msgs, sent[0].Message.(*abdrc.TimeoutMsg))
	}
	for _, m := range msgs {
		if err := collector.manager.onTimeoutMsg(ctx, m); err != nil {
			require.ErrorIs(t, err, errStaleTimeoutVote)
		}
	}
}

// revDrive runs cycles in which only the live roots exchange everything they can: timeouts, the newest proposal, state requests and replies.
// It counts the replies and records any errors at the returning root.
func revDrive(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, newest *abdrc.ProposalMsg, cycles int) (replies int, errs map[string]int) {
	ctx := context.Background()
	errs = map[string]int{}
	for i := 0; i < cycles; i++ {
		var tm []*abdrc.TimeoutMsg
		for _, r := range live {
			r.net.ResetSentMessages(network.ProtocolRootTimeout)
			r.manager.onLocalTimeout(ctx)
			sent := r.net.SentMessages(network.ProtocolRootTimeout)
			require.NotEmpty(t, sent)
			tm = append(tm, sent[0].Message.(*abdrc.TimeoutMsg))
		}
		for _, r := range live {
			for _, m := range tm {
				_ = r.manager.onTimeoutMsg(ctx, m)
			}
			_ = r.manager.onProposalMsg(ctx, newest)
		}
		for _, r := range live {
			if r == lag {
				continue
			}
			s := clone(t, revState(t, r.manager))
			if lag.manager.recovery.InRecovery() {
				replies++
				if err := lag.manager.onStateResponse(ctx, s); err != nil {
					errs[err.Error()]++
				} else {
					errs["accepted"]++
				}
			}
			// and the other way round: the peers get the lagging root's state if they ask for it
			if r.manager.recovery.InRecovery() {
				if err := r.manager.onStateResponse(ctx, clone(t, revState(t, lag.manager))); err != nil {
					errs["peer: "+err.Error()]++
				}
			}
		}
	}
	return
}

type revDriver func(*testing.T, map[peer.ID]*anchorReplica, *anchorReplica, *abdrc.ProposalMsg, int) (int, map[string]int)

// revLive runs the managers' own loops over a lossless network with real timers: from the state in memory, or (restart) through Run, which
// starts from what the root stored.
func revLive(restart bool) revDriver {
	return func(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, newest *abdrc.ProposalMsg, _ int) (int, map[string]int) {
		n := newSkewedNet(t)
		n.setFilter(func(_, to peer.ID, _ any) bool { return live[to] == nil })
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		for _, r := range live {
			r.manager.net = n.connect(r.manager.id)
		}
		start := map[peer.ID]uint64{}
		for id, r := range live {
			start[id] = r.manager.blockStore().CommittedRound()
		}
		for _, r := range live {
			m := r.manager
			// Run starts this consumer itself. A bare loop otherwise
			// blocks on its second batch of shard certificates.
			if !restart {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_ = m.sendCertificates(ctx)
				}()
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				if restart {
					_ = m.Run(ctx)
				} else {
					_ = m.loop(ctx)
				}
			}()
		}
		defer func() {
			cancel()
			wg.Wait()
		}()
		if !restart {
			require.NoError(t, lag.manager.net.Send(ctx, newest, lag.manager.id))
		}
		var highest uint64
		for _, r := range start {
			highest = max(highest, r)
		}
		require.Eventually(t, func() bool {
			if lag.manager.recovery.InRecovery() {
				return false
			}
			for _, r := range live {
				if r.manager.blockStore().CommittedRound() <= highest {
					return false
				}
			}
			return true
		}, 100*time.Second, 100*time.Millisecond, "all three live roots must make a new commit")
		for id, r := range live {
			t.Logf("live: %s committed %d -> %d", id.ShortString(), start[id], r.manager.blockStore().CommittedRound())
		}
		return 0, nil
	}
}

// The story the change is for: the returning root still stands at the anchor.
func revAtAnchor(t *testing.T, drive revDriver) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	a := c.anchor.Slot
	leaders := map[peer.ID]bool{c.leader(a + 1): true, c.leader(a + 2): true, c.leader(a + 3): true}
	var lag *anchorReplica
	for id, r := range c.replicas {
		if !leaders[id] {
			lag = r
			delete(c.replicas, id)
		}
	}
	require.NotNil(t, lag)
	c.advance()
	third := c.advance()
	z := c.leader(a + 3)
	for id := range c.replicas {
		if id != z {
			delete(c.replicas, id)
			break
		}
	}
	live := map[peer.ID]*anchorReplica{lag.manager.id: lag}
	for id, r := range c.replicas {
		live[id] = r
		require.NoError(t, r.manager.onProposalMsg(ctx, third))
	}
	_ = lag.manager.onProposalMsg(ctx, third)
	drive(t, live, lag, third, 20)
	var top uint64
	for _, r := range live {
		top = max(top, r.manager.blockStore().CommittedRound())
	}
	if top <= a+1 {
		t.Errorf("no commit after %d", a+1)
	}
}

func TestRev1763Live(t *testing.T) {
	for name, f := range map[string]func(*testing.T){
		"at the anchor":                    func(t *testing.T) { revAtAnchor(t, revLive(false)) },
		"at the anchor, all restarted":     func(t *testing.T) { revAtAnchor(t, revLive(true)) },
		"holds first block":                func(t *testing.T) { revLocalAtHead(t, 0, revLive(false)) },
		"holds first block, all restarted": func(t *testing.T) { revLocalAtHead(t, 0, revLive(true)) },
		"holds first block, later":         func(t *testing.T) { revLocalAtHead(t, 3, revLive(false)) },
		"ahead":                            func(t *testing.T) { revAhead(t, 0, revLive(false)) },
		"ahead, later":                     func(t *testing.T) { revAhead(t, 3, revLive(false)) },
		"ahead, later, all restarted":      func(t *testing.T) { revAhead(t, 3, revLive(true)) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f(t)
		})
	}
}

// The returning root has itself committed the first block of the epoch, but misses a later block that a quorum certified after one timed
// out round. The others' committed head is still that first block. extra moves the same story past the start of the epoch.
func revLocalAtHead(t *testing.T, extra int, drive revDriver) (*anchorReplica, map[string]int, int, map[peer.ID]*anchorReplica) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	for i := 0; i < extra+2; i++ {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1]
	n := last.Block.Round // a+3+extra; every root handles it and commits n-2, the votes are lost
	for _, r := range c.replicas {
		require.NoError(t, r.manager.onProposalMsg(ctx, last))
		require.Equal(t, n-2, r.manager.blockStore().CommittedRound())
	}
	y, z := c.leader(n+1), c.leader(n+2)
	var lagID peer.ID
	for id := range c.replicas {
		if id != y && id != z {
			lagID = id
			break
		}
	}
	lag := c.replicas[lagID]
	revTimeout(t, c.replicas, "", c.replicas[y]) // round n ends by a timeout, the lagging root took part
	p := c.replicas[y].net.WaitRootProposal(t)
	require.Equal(t, n+1, p.Block.Round)
	require.Equal(t, n-1, p.Block.GetParentRound())
	delete(c.replicas, lagID)
	c.proposals = append(c.proposals, p)
	c.replicas[z].manager.pacemaker.setState(ctx, pmsRoundMatured)
	for _, r := range c.replicas {
		r.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, r.manager.onProposalMsg(ctx, p))
	}
	c.replicas[z].manager.pacemaker.setState(ctx, pmsRoundMatured)
	for _, r := range c.replicas {
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		if c.replicas[z].manager.pacemaker.GetCurrentRound() == n+1 {
			require.NoError(t, c.replicas[z].manager.onVoteMsg(ctx, votes[0].Message.(*abdrc.VoteMsg)))
		}
	}
	q := c.replicas[z].net.WaitRootProposal(t)
	require.Equal(t, n+2, q.Block.Round)
	require.Equal(t, n+1, q.Block.Qc.GetRound())
	// one signer of that certificate stops for good, the lagging root is back
	for id := range c.replicas {
		if id != z {
			delete(c.replicas, id)
			break
		}
	}
	live := map[peer.ID]*anchorReplica{lagID: lag}
	for id, r := range c.replicas {
		live[id] = r
		require.Equal(t, n-2, r.manager.blockStore().CommittedRound())
	}
	require.Len(t, live, 3)
	_ = lag.manager.onProposalMsg(ctx, q)
	replies, errs := drive(t, live, lag, q, 20)
	for id, r := range live {
		t.Logf("%s committed %d round %d recovery %v", id.ShortString(), r.manager.blockStore().CommittedRound(), r.manager.pacemaker.GetCurrentRound(), r.manager.recovery.InRecovery())
	}
	t.Logf("n=%d replies %d %v", n, replies, errs)
	return lag, errs, replies, live
}

func TestRev1763LagHoldsFirstBlock(t *testing.T) {
	lag, _, _, _ := revLocalAtHead(t, 0, revDrive)
	require.False(t, lag.manager.recovery.InRecovery(), "still stuck")
}

func TestRev1763LagHoldsFirstBlockLaterInTheEpoch(t *testing.T) {
	lag, _, _, _ := revLocalAtHead(t, 3, revDrive)
	require.False(t, lag.manager.recovery.InRecovery(), "still stuck")
}

// The returning root collected a certificate nobody else saw and so committed one block more than the others.
func revAhead(t *testing.T, extra int, drive revDriver) *anchorReplica {
	c := newAnchorCluster(t)
	ctx := t.Context()
	for i := 0; i < extra+2; i++ {
		c.advance()
	}
	last := c.proposals[len(c.proposals)-1] // only its author has the certificate in it
	n := last.Block.Round
	lagID := c.leader(n)
	lag := c.replicas[lagID]
	delete(c.replicas, lagID)
	require.Equal(t, n-2, lag.manager.blockStore().CommittedRound())
	for _, r := range c.replicas {
		require.Less(t, r.manager.blockStore().CommittedRound(), n-2)
	}
	// rounds end by timeouts of the three until one of them proposes
	var p *abdrc.ProposalMsg
	for i := 0; i < 6 && p == nil; i++ {
		round := firstReplica(c.replicas).manager.pacemaker.GetCurrentRound()
		for _, r := range c.replicas {
			require.Equal(t, round, r.manager.pacemaker.GetCurrentRound())
		}
		var msgs []*abdrc.TimeoutMsg
		for _, r := range c.replicas {
			r.net.ResetSentMessages(network.ProtocolRootTimeout)
			r.manager.onLocalTimeout(ctx)
			msgs = append(msgs, r.net.SentMessages(network.ProtocolRootTimeout)[0].Message.(*abdrc.TimeoutMsg))
		}
		for _, r := range c.replicas {
			for _, m := range msgs {
				_ = r.manager.onTimeoutMsg(ctx, m)
			}
		}
		if l := c.leader(round + 1); l != lagID {
			p = c.replicas[l].net.WaitRootProposal(t)
		}
	}
	require.NotNil(t, p)
	m := p.Block.Round
	require.Equal(t, n-2, p.Block.GetParentRound(), "extends the highest certificate the three know")
	z := c.leader(m + 1)
	require.NotEqual(t, lagID, z, "fixture needs a live next leader")
	for _, r := range c.replicas {
		r.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, r.manager.onProposalMsg(ctx, p))
	}
	c.replicas[z].manager.pacemaker.setState(ctx, pmsRoundMatured)
	for _, r := range c.replicas {
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		if c.replicas[z].manager.pacemaker.GetCurrentRound() == m {
			require.NoError(t, c.replicas[z].manager.onVoteMsg(ctx, votes[0].Message.(*abdrc.VoteMsg)))
		}
	}
	q := c.replicas[z].net.WaitRootProposal(t)
	require.Equal(t, m, q.Block.Qc.GetRound())
	for id := range c.replicas {
		if id != z {
			delete(c.replicas, id)
			break
		}
	}
	live := map[peer.ID]*anchorReplica{lagID: lag}
	for id, r := range c.replicas {
		live[id] = r
	}
	_ = lag.manager.onProposalMsg(ctx, q)
	replies, errs := drive(t, live, lag, q, 20)
	for id, r := range live {
		t.Logf("%s committed %d round %d recovery %v", id.ShortString(), r.manager.blockStore().CommittedRound(), r.manager.pacemaker.GetCurrentRound(), r.manager.recovery.InRecovery())
	}
	t.Logf("n=%d m=%d replies %d %v", n, m, replies, errs)
	return lag
}

func TestRev1763LagAheadAtEpochStart(t *testing.T) {
	require.False(t, revAhead(t, 0, revDrive).manager.recovery.InRecovery(), "still stuck")
}
func TestRev1763LagAheadLaterInTheEpoch(t *testing.T) {
	require.False(t, revAhead(t, 3, revDrive).manager.recovery.InRecovery(), "still stuck")
}

// revResign signs the test certificate with every member of the supplied cluster.
func revResign(t *testing.T, c *anchorCluster, qc *rctypes.QuorumCert) {
	h, err := qc.VoteInfo.Hash(crypto.SHA256)
	require.NoError(t, err)
	qc.LedgerCommitInfo.PreviousHash = h
	msg, err := qc.LedgerCommitInfo.SigBytes()
	require.NoError(t, err)
	qc.Signatures = map[string]hex.Bytes{}
	for id, r := range c.replicas {
		sig, err := r.manager.safety.signer.SignBytes(msg)
		require.NoError(t, err)
		qc.Signatures[id.String()] = sig
	}
}

func TestRev1763InvalidReplies(t *testing.T) {
	c := newAnchorCluster(t)
	c.advance()
	trigger := c.advance()
	honest := firstReplica(c.replicas)
	for _, r := range c.replicas {
		require.NoError(t, r.manager.onProposalMsg(t.Context(), trigger))
	}
	honest = firstReplica(c.replicas)
	state := clone(t, revState(t, honest.manager))
	require.Equal(t, c.anchor.Slot+1, state.CommittedHead.GetRound())
	r := restartedRoot(t, honest)
	ctx := t.Context()
	require.NoError(t, r.sendRecoveryRequests(ctx, trigger.Block.Qc))
	defer r.recovery.Clear()
	before, beforeState := r.blockStore(), revBytes(t, revState(t, r))
	oldOnly := ""
	for id := range honest.oldSigners {
		pid, err := peer.Decode(id)
		require.NoError(t, err)
		if c.replicas[pid] == nil {
			oldOnly = id
		}
	}
	require.NotEmpty(t, oldOnly)
	trim := func(qc *rctypes.QuorumCert, keep int) {
		for id := range qc.Signatures {
			if len(qc.Signatures) > keep {
				delete(qc.Signatures, id)
			}
		}
	}
	for name, edit := range map[string]func(*abdrc.StateMsg){
		"two of three signatures, head":   func(s *abdrc.StateMsg) { trim(s.CommittedHead.Qc, 2) },
		"two of three signatures, commit": func(s *abdrc.StateMsg) { trim(s.CommittedHead.CommitQc, 2) },
		"a former member fills the quorum": func(s *abdrc.StateMsg) {
			qc := s.CommittedHead.CommitQc
			trim(qc, 2)
			msg, err := qc.LedgerCommitInfo.SigBytes()
			require.NoError(t, err)
			sig, err := honest.oldSigners[oldOnly].SignBytes(msg)
			require.NoError(t, err)
			qc.Signatures[oldOnly] = sig
		},
		"one member's signature under other names": func(s *abdrc.StateMsg) {
			qc := s.CommittedHead.Qc
			var sig hex.Bytes
			for _, x := range qc.Signatures {
				sig = x
			}
			for id := range qc.Signatures {
				qc.Signatures[id] = sig
			}
		},
		// from here on every certificate is signed by all four roots: only the binding to the local execution can refuse it
		"signed: commits another state root": func(s *abdrc.StateMsg) {
			s.CommittedHead.CommitQc.LedgerCommitInfo.Hash = bytes.Repeat([]byte{9}, 32)
			revResign(t, c, s.CommittedHead.CommitQc)
		},
		"signed: commits another time": func(s *abdrc.StateMsg) {
			s.CommittedHead.CommitQc.LedgerCommitInfo.Timestamp++
			revResign(t, c, s.CommittedHead.CommitQc)
		},
		"signed: commits another round": func(s *abdrc.StateMsg) {
			s.CommittedHead.CommitQc.LedgerCommitInfo.RootChainRoundNumber--
			revResign(t, c, s.CommittedHead.CommitQc)
		},
		"signed: commit certificate of another child": func(s *abdrc.StateMsg) {
			s.CommittedHead.CommitQc.VoteInfo.Timestamp++
			revResign(t, c, s.CommittedHead.CommitQc)
		},
		"signed: commit certificate of a child with another state": func(s *abdrc.StateMsg) {
			s.CommittedHead.CommitQc.VoteInfo.CurrentRootHash = bytes.Repeat([]byte{8}, 32)
			revResign(t, c, s.CommittedHead.CommitQc)
		},
		"signed: commits nothing": func(s *abdrc.StateMsg) {
			s.CommittedHead.CommitQc.LedgerCommitInfo = &types.UnicitySeal{Version: 1}
			revResign(t, c, s.CommittedHead.CommitQc)
		},
		"signed: a first block with a state it does not execute to": func(s *abdrc.StateMsg) {
			s.CommittedHead.Qc.VoteInfo.CurrentRootHash = bytes.Repeat([]byte{7}, 32)
			revResign(t, c, s.CommittedHead.Qc)
			s.CommittedHead.CommitQc.LedgerCommitInfo.Hash = bytes.Repeat([]byte{7}, 32)
			revResign(t, c, s.CommittedHead.CommitQc)
			s.Pending[0].Qc = clone(t, s.CommittedHead.Qc)
		},
		"signed: first certificate commits something": func(s *abdrc.StateMsg) {
			s.CommittedHead.Qc.LedgerCommitInfo = clone(t, s.CommittedHead.CommitQc.LedgerCommitInfo)
			revResign(t, c, s.CommittedHead.Qc)
		},
		"signed: another parent round": func(s *abdrc.StateMsg) {
			s.CommittedHead.Qc.VoteInfo.ParentRoundNumber--
			revResign(t, c, s.CommittedHead.Qc)
		},
		"head has a QC and an anchor": func(s *abdrc.StateMsg) { s.CommittedHead.Block.Qc = clone(t, s.CommittedHead.Qc) },
		"first block with another payload": func(s *abdrc.StateMsg) {
			s.CommittedHead.Block.Payload.Requests = append(s.CommittedHead.Block.Payload.Requests, &rctypes.IRChangeReq{Partition: partitionID, Shard: shardID, CertReason: rctypes.T2Timeout})
		},
		"the child is missing, a later block is there": func(s *abdrc.StateMsg) { s.Pending = s.Pending[1:] },
		"nil pending":           func(s *abdrc.StateMsg) { s.Pending = append(s.Pending, nil) },
		"no head certificate":   func(s *abdrc.StateMsg) { s.CommittedHead.Qc = nil },
		"no commit certificate": func(s *abdrc.StateMsg) { s.CommittedHead.CommitQc = nil },
		"no commit info":        func(s *abdrc.StateMsg) { s.CommittedHead.CommitQc.LedgerCommitInfo = nil },
		"no vote info":          func(s *abdrc.StateMsg) { s.CommittedHead.Qc.VoteInfo = nil },
	} {
		t.Run(name, func(t *testing.T) {
			bad := clone(t, state)
			edit(bad)
			err := r.onStateResponse(ctx, bad)
			t.Log(err)
			require.Error(t, err)
			require.Same(t, before, r.blockStore())
			require.Equal(t, beforeState, revBytes(t, revState(t, r)), "the refused reply changed the local state")
			require.True(t, r.recovery.InRecovery())
		})
	}

	// what the state root does not cover comes from the peer nowhere: a forged snapshot changes nothing
	forged := clone(t, state)
	for i := range forged.CommittedHead.ShardInfo {
		forged.CommittedHead.ShardInfo[i].UC, forged.CommittedHead.ShardInfo[i].TR = nil, nil
		forged.CommittedHead.ShardInfo[i].Fees["attacker"] = 77
		forged.CommittedHead.ShardInfo[i].T2Timeout = 1
	}
	// the same block twice changes nothing
	forged.Pending = append(forged.Pending, forged.Pending[0])
	require.NoError(t, r.onStateResponse(ctx, forged))
	require.Equal(t, certifiedPair(t, state), revBytes(t, revState(t, r)), "the certified state is the honest one, byte for byte")
}

// The sender also executed the next proposal. Its body is not certified
// by this reply. Compare the entire certified state before admitting the
// signed proposal separately.
func certifiedPair(t *testing.T, s *abdrc.StateMsg) []byte {
	t.Helper()
	require.Len(t, s.Pending, 2)
	require.Equal(t, s.CommittedHead.CommitQc.GetRound(), s.Pending[0].Round)
	return revBytes(t, &abdrc.StateMsg{CommittedHead: s.CommittedHead, Pending: s.Pending[:1]})
}

// A certified first block and a certified block two rounds later (the round between timed out) commit nothing. A peer presents the
// first one as committed with the later certificate.
func TestRev1763CertifiedButNotCommitted(t *testing.T) {
	c := newAnchorCluster(t)
	ctx := t.Context()
	second := c.advance() // a+2, carries QC(a+1)
	for _, r := range c.replicas {
		require.NoError(t, r.manager.onProposalMsg(ctx, second))
	}
	a := c.anchor.Slot
	y := c.leader(a + 3)
	revTimeout(t, c.replicas, "", c.replicas[y])
	third := c.replicas[y].net.WaitRootProposal(t)
	require.Equal(t, a+1, third.Block.GetParentRound())
	c.proposals = append(c.proposals, third)
	fourth := c.advance()
	require.Equal(t, a+3, fourth.Block.Qc.GetRound())
	honest := clone(t, c.state())
	require.NotNil(t, honest.CommittedHead.Anchor, "nothing is committed yet")
	var pending []*rctypes.BlockData
	for _, b := range honest.Pending {
		if b.Round > a+1 {
			pending = append(pending, b)
		}
	}
	r := restartedRoot(t, firstReplica(c.replicas))
	require.NoError(t, r.sendRecoveryRequests(ctx, fourth.Block.Qc))
	defer r.recovery.Clear()
	firstBlock, err := firstReplica(c.replicas).manager.blockStore().Block(a + 1)
	require.NoError(t, err)
	mk := func(p []*rctypes.BlockData) *abdrc.StateMsg {
		return clone(t, &abdrc.StateMsg{CommittedHead: &abdrc.CommittedBlock{Block: c.proposals[0].Block, Qc: second.Block.Qc, CommitQc: fourth.Block.Qc,
			ShardInfo: honest.CommittedHead.ShardInfo, Control: firstBlock.ShardState.Control, Leader: firstBlock.ShardState.Leader}, Pending: p})
	}
	for name, p := range map[string][]*rctypes.BlockData{"with the timed out block": pending, "without it": pending[1:]} {
		err := r.onStateResponse(ctx, mk(p))
		t.Log(name, err)
		require.Error(t, err)
		require.Equal(t, c.anchor, r.blockStore().RootAnchor())
	}
	require.NoError(t, r.onStateResponse(ctx, honest))
	require.Equal(t, a, r.blockStore().CommittedRound(), "the honest reply commits nothing either")
}

// The same bytes as an honest root that executed the rounds live, on the fixture with a real handoff history and a leader state, and
// after a crash inside the takeover.
func TestRev1763ReplayEqualsExecutionAndCrash(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"weighted": {}, "assignment": {Assignment: true}, "checkpoint epoch entry": {Checkpoint: true}} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			c := newQ3Cluster(t, o)
			for _, r := range c.replicas {
				r.durable = true
			}
			a := c.activateAll()
			c.firstProposal(a.Slot)
			props := []*abdrc.ProposalMsg{c.proposal}
			lag := c.replicas[3]
			// bring the root back to the anchor: a second instance over its own directory state before the first proposal is not kept,
			// so a fresh one of the same key installs the epoch now
			fresh := newQ3Replica(t, c.f, lag.node)
			fresh.durable = true
			fresh.mustOpen(true)
			t.Cleanup(fresh.close)
			fresh.activate()
			c.advance(&props)
			c.advance(&props)
			last := props[len(props)-1]
			for _, r := range c.replicas {
				require.NoError(t, r.manager.onProposalMsg(ctx, last))
			}
			honest := c.replicas[0].manager
			state := clone(t, revState(t, honest))
			require.Equal(t, a.Slot+1, state.CommittedHead.GetRound())
			m := fresh.manager
			crash := errors.New("crash")
			hook := func() error { return crash }
			m.recoveryBeforeSwap.Store(&hook)
			require.NoError(t, m.sendRecoveryRequests(ctx, last.Block.Qc))
			require.ErrorIs(t, m.onStateResponse(ctx, clone(t, state)), crash)
			require.Empty(t, fresh.net.SentMessages(network.ProtocolRootVote), "no vote from a half finished takeover")
			m.recovery.Clear()
			fresh.close()
			fresh.mustOpen(true)
			require.NoError(t, fresh.rt.Recover(ctx))
			m = fresh.manager
			t.Logf("after the crash: committed %d, high QC %d", m.blockStore().CommittedRound(), m.blockStore().GetHighQc().GetRound())
			require.Equal(t, certifiedPair(t, state), revBytes(t, revState(t, m)), "after crash and reopen")

			// and without a crash
			other := newQ3Replica(t, c.f, lag.node)
			other.mustOpen(true)
			t.Cleanup(other.close)
			other.activate()
			require.NoError(t, other.manager.sendRecoveryRequests(ctx, last.Block.Qc))
			require.NoError(t, other.manager.onStateResponse(ctx, clone(t, state)))
			require.Equal(t, certifiedPair(t, state), revBytes(t, revState(t, other.manager)))
			require.NoError(t, other.manager.onProposalMsg(ctx, last))
			require.Equal(t, revBytes(t, revState(t, honest)), revBytes(t, revState(t, other.manager)))
			hb, err := honest.blockStore().Block(last.Block.Round)
			require.NoError(t, err)
			ob, err := other.manager.blockStore().Block(last.Block.Round)
			require.NoError(t, err)
			require.Equal(t, hb.RootHash, ob.RootHash)
			hl, herr := honest.leaderSelector.GetLeaderForRound(last.Block.Round)
			ol, oerr := other.manager.leaderSelector.GetLeaderForRound(last.Block.Round)
			require.Equal(t, herr == nil, oerr == nil)
			require.Equal(t, hl, ol, "both name the same leader")
		})
	}
}

// A root that signed a timeout or a vote for a round before it recovered signs no vote for that round afterwards, and one vote at most.
func TestRev1763NoSecondVote(t *testing.T) {
	for _, mode := range []string{"clean", "timeout recorded for the trigger round", "voted for another first block"} {
		t.Run(mode, func(t *testing.T) {
			c := newAnchorCluster(t)
			ctx := t.Context()
			a := c.anchor.Slot
			leaders := map[peer.ID]bool{c.leader(a + 1): true, c.leader(a + 2): true, c.leader(a + 3): true}
			var lag *anchorReplica
			for id, r := range c.replicas {
				if !leaders[id] {
					lag = r
					delete(c.replicas, id)
				}
			}
			require.NotNil(t, lag)
			if mode == "voted for another first block" {
				// the first leader equivocates: the lagging root votes for a block nobody else gets
				other := clone(t, c.proposals[0])
				other.Block.Timestamp++
				require.NoError(t, other.Sign(c.replicas[c.leader(a+1)].manager.safety.signer))
				require.NoError(t, lag.manager.onProposalMsg(ctx, other))
				require.Len(t, lag.net.SentMessages(network.ProtocolRootVote), 1)
				lag.net.ResetSentMessages(network.ProtocolRootVote)
			}
			c.advance()
			third := c.advance()
			for _, r := range c.replicas {
				require.NoError(t, r.manager.onProposalMsg(ctx, third))
			}
			if mode == "timeout recorded for the trigger round" {
				// what SignTimeout records before it signs: this root is done with the trigger round
				require.NoError(t, lag.manager.safety.storage.SetHighestVotedRound(a+3))
			}
			state := clone(t, revState(t, firstReplica(c.replicas).manager))
			t.Log(lag.manager.onProposalMsg(ctx, third))
			require.True(t, lag.manager.recovery.InRecovery())
			err := lag.manager.onStateResponse(ctx, state)
			t.Log("reply:", err)
			require.Equal(t, a+1, lag.manager.blockStore().CommittedRound())
			votes := lag.net.SentMessages(network.ProtocolRootVote)
			t.Log("votes after recovery:", len(votes))
			for _, v := range votes {
				vm := v.Message.(*abdrc.VoteMsg)
				require.Equal(t, a+3, vm.VoteInfo.RoundNumber)
			}
			n := len(votes)
			require.LessOrEqual(t, n, 1)
			if mode == "timeout recorded for the trigger round" {
				require.Zero(t, n)
			}
			// the same round again, with another block of the same leader
			twin := clone(t, third)
			twin.Block.Timestamp++
			require.NoError(t, twin.Sign(c.replicas[c.leader(a+3)].manager.safety.signer))
			t.Log("twin:", lag.manager.onProposalMsg(ctx, twin))
			for _, v := range lag.net.SentMessages(network.ProtocolRootVote)[n:] {
				require.NotZero(t, n)
				require.Equal(t, votes[0].Message.(*abdrc.VoteMsg).VoteInfo, v.Message.(*abdrc.VoteMsg).VoteInfo, "a second, different vote")
			}
			// a delayed second reply changes nothing
			require.NoError(t, lag.manager.onStateResponse(ctx, clone(t, state)))
			require.Equal(t, a+1, lag.manager.blockStore().CommittedRound())
		})
	}
}

// The first leader timed out, so the first committed block is of the second round: the replayed state is byte for byte the executed one.
func TestRev1763ReplayAfterTimedOutFirstRound(t *testing.T) {
	replicas, a, _ := newAnchorReplicas(t, 4)
	ctx := t.Context()
	selector := firstReplica(replicas).manager.leaderSelector
	first, err := selector.GetLeaderForRound(a.Slot + 1)
	require.NoError(t, err)
	next, err := selector.GetLeaderForRound(a.Slot + 2)
	require.NoError(t, err)
	for id, r := range replicas {
		if id == first {
			continue
		}
		r.manager.onLocalTimeout(ctx)
		timeout := r.net.SentMessages(network.ProtocolRootTimeout)[0].Message.(*abdrc.TimeoutMsg)
		require.NoError(t, replicas[next].manager.onTimeoutMsg(ctx, timeout))
	}
	c := &anchorCluster{t: t, replicas: replicas, anchor: a, proposals: []*abdrc.ProposalMsg{replicas[next].net.WaitRootProposal(t)}}
	c.advance()
	c.advance()
	state := c.state()
	want := revBytes(t, state)
	r := restartedRoot(t, firstReplica(replicas))
	require.NoError(t, recoverTo(t, r, state))
	require.Equal(t, want, revBytes(t, revState(t, r)))
}
