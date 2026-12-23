package consensus

import (
	"context"
	"os"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// rev2Timeouts: the given roots end their common round by timeouts; every one gets every timeout.
func rev2Timeouts(t *testing.T, rs map[peer.ID]*anchorReplica) {
	ctx := context.Background()
	var tm []*abdrc.TimeoutMsg
	for _, r := range rs {
		r.net.ResetSentMessages(network.ProtocolRootTimeout)
		r.manager.onLocalTimeout(ctx)
		sent := r.net.SentMessages(network.ProtocolRootTimeout)
		require.NotEmpty(t, sent)
		tm = append(tm, sent[0].Message.(*abdrc.TimeoutMsg))
	}
	for _, r := range rs {
		for _, m := range tm {
			if err := r.manager.onTimeoutMsg(ctx, m); err != nil {
				t.Log(r.manager.id.ShortString(), err)
			}
			if r.manager.recovery.InRecovery() {
				for id, p := range rs {
					if id != r.manager.id && r.manager.recovery.InRecovery() {
						t.Log(r.manager.id.ShortString(), "recovers:", r.manager.onStateResponse(ctx, clone(t, revState(t, p.manager))))
					}
				}
				_ = r.manager.onTimeoutMsg(ctx, m)
			}
		}
	}
}

func rev2Marks(t *testing.T, name string, r *anchorReplica) {
	m := r.manager
	t.Logf("%s %s: committed %d, high certificate %d, lock %d, voted %d, round %d, recovering %v", name, m.id.ShortString(), m.blockStore().CommittedRound(),
		m.blockStore().GetHighQc().GetRound(), mustRound(t, m.safety.storage.GetHighestQcRound), mustRound(t, m.safety.storage.GetHighestVotedRound),
		m.pacemaker.GetCurrentRound(), m.recovery.InRecovery())
}

// Root A alone collected the certificate of block u, then was away. The others timed out and certified v beside u; root B alone collected
// that certificate, voted on its own next block (so it is locked on v) and went away. A came back, the others learned u's certificate.
// Now one more root stops and B is back. One root is away at any time. B never got the body of u.
func rev2LowerCertificate(t *testing.T, extra int, drive revDriver) {
	replicas, anchor, _ := newAnchorReplicasWith(t, anchorOptions{splitDB: true}, 4)
	c := startAnchorCluster(t, replicas, anchor)
	for i := 0; i < extra+2; i++ {
		c.advance()
	}
	u := c.proposals[len(c.proposals)-1]
	n := u.Block.Round
	aID, author := c.leader(n+1), c.leader(n)
	all := map[peer.ID]*anchorReplica{}
	for id, r := range c.replicas {
		all[id] = r
		r.net.ResetSentMessages(network.ProtocolRootVote)
	}
	bID := c.leader(n + 3)
	require.NotEqual(t, aID, bID)
	require.NotEqual(t, author, bID)
	rev2Try(t, c, all, u, aID, bID, drive)
}

func rev2Try(t *testing.T, c *anchorCluster, all map[peer.ID]*anchorReplica, u *abdrc.ProposalMsg, aID, bID peer.ID, drive revDriver) {
	ctx := t.Context()
	n := u.Block.Round
	a, b := all[aID], all[bID]
	a.manager.pacemaker.setState(ctx, pmsRoundMatured)
	for id, r := range all {
		if id == bID {
			continue // B misses u
		}
		require.NoError(t, r.manager.onProposalMsg(ctx, u))
	}
	a.manager.pacemaker.setState(ctx, pmsRoundMatured)
	for id, r := range all {
		if id == bID {
			continue
		}
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		require.NoError(t, a.manager.onVoteMsg(ctx, votes[0].Message.(*abdrc.VoteMsg)))
	}
	require.Equal(t, n, a.manager.blockStore().GetHighQc().GetRound())
	rev2Marks(t, "A", a)

	three := map[peer.ID]*anchorReplica{}
	for id, r := range all {
		if id != aID {
			three[id] = r
		}
	}
	// B enters round n by the certificate a timeout carries
	require.NoError(t, b.manager.processQC(ctx, u.Block.Qc))
	var v *abdrc.ProposalMsg
	for i := 0; i < 40 && v == nil; i++ {
		round := b.manager.pacemaker.GetCurrentRound()
		for _, r := range three {
			require.Equal(t, round, r.manager.pacemaker.GetCurrentRound())
		}
		rev2Timeouts(t, three)
		l := c.leader(round + 1)
		if l == aID {
			continue
		}
		p := all[l].net.WaitRootProposal(t)
		all[l].net.ResetSentMessages(network.ProtocolRootProposal)
		if c.leader(round+2) == bID {
			v = p
		}
	}
	require.NotNil(t, v, "no round with B as the next leader")
	m := v.Block.Round
	require.Equal(t, n-1, v.Block.GetParentRound())
	for _, r := range three {
		r.net.ResetSentMessages(network.ProtocolRootVote)
		require.NoError(t, r.manager.onProposalMsg(ctx, v))
	}
	b.manager.pacemaker.setState(ctx, pmsRoundMatured)
	for _, r := range three {
		votes := r.net.SentMessages(network.ProtocolRootVote)
		require.Len(t, votes, 1)
		if b.manager.pacemaker.GetCurrentRound() == m {
			require.NoError(t, b.manager.onVoteMsg(ctx, votes[0].Message.(*abdrc.VoteMsg)))
		}
	}
	q := b.net.WaitRootProposal(t)
	require.Equal(t, m, q.Block.Qc.GetRound())
	require.NoError(t, b.manager.onProposalMsg(ctx, q)) // its own proposal, nobody else gets it
	rev2Marks(t, "B", b)

	// A is back, B is away: the three end rounds until they are past B's
	delete(three, bID)
	three[aID] = a
	for i := 0; i < 8; i++ {
		rev2Timeouts(t, three)
	}
	var live = map[peer.ID]*anchorReplica{aID: a, bID: b}
	for id, r := range three {
		rev2Marks(t, "after A's return", r)
		require.Equal(t, n, r.manager.blockStore().GetHighQc().GetRound(), "all three know u's certificate")
		require.Greater(t, r.manager.pacemaker.GetCurrentRound(), m+1)
		if id != aID && len(live) == 2 {
			live[id] = r
		}
	}
	drive(t, live, b, q, 30)
}

// rev2Drive: every live root times out, everybody gets everything, whoever recovers is answered by the others.
func rev2Drive(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, cycles int) (int, map[string]int) {
	ctx := context.Background()
	silent := 0
	start := lag.manager.pacemaker.GetCurrentRound()
	for _, r := range live {
		start = max(start, r.manager.pacemaker.GetCurrentRound())
	}
	for i := 0; i < cycles; i++ {
		var tm []*abdrc.TimeoutMsg
		for _, r := range live {
			r.net.ResetSentMessages(network.ProtocolRootTimeout)
			r.manager.onLocalTimeout(ctx)
			sent := r.net.SentMessages(network.ProtocolRootTimeout)
			if len(sent) == 0 {
				silent++
				continue
			}
			tm = append(tm, sent[0].Message.(*abdrc.TimeoutMsg))
		}
		for _, r := range live {
			for _, m := range tm {
				_ = r.manager.onTimeoutMsg(ctx, m)
				for id, p := range live {
					if id != r.manager.id && r.manager.recovery.InRecovery() {
						_ = r.manager.onStateResponse(ctx, clone(t, revState(t, p.manager)))
					}
				}
			}
		}
	}
	var end uint64
	for _, r := range live {
		end = max(end, r.manager.pacemaker.GetCurrentRound())
	}
	for _, r := range live {
		rev2Marks(t, "end", r)
		require.GreaterOrEqual(t, r.manager.blockStore().GetHighQc().GetRound(), mustRound(t, r.manager.safety.storage.GetHighestQcRound))
	}
	t.Logf("rounds %d -> %d, %d times a root had no timeout to send", start, end, silent)
	if end <= start+2 {
		t.Errorf("stuck: round %d after %d cycles from %d", end, cycles, start)
	}
	return 0, nil
}

func TestRev2LowerCertificate(t *testing.T) {
	for name, extra := range map[string]int{"epoch start": 0, "later": 3} {
		t.Run(name, func(t *testing.T) { rev2LowerCertificate(t, extra, rev2Drive) })
	}
}

func TestRev2LowerCertificateLive(t *testing.T) {
	t.Run("epoch start", func(t *testing.T) {
		t.Parallel()
		rev2LowerCertificate(t, 0, revLive(false))
	})
	for name, restart := range map[string]bool{"running": false, "all restarted": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rev2LowerCertificate(t, 3, revLive(restart))
		})
	}
}

// Stop exactly after the root transaction, before the first replayed Add.
// Losing the entire disposable replica forces a restart from the synced
// boundary, while the independent signing store still enforces the lock.
func TestRecoveryRetainsLockBranchAtRootWrite(t *testing.T) {
	for _, loss := range []bool{false, true} {
		name := "replica"
		if loss {
			name = "durable boundary only"
		}
		t.Run(name, func(t *testing.T) {
			rev2LowerCertificate(t, 3, func(t *testing.T, live map[peer.ID]*anchorReplica, lag *anchorReplica, _ *abdrc.ProposalMsg, _ int) (int, map[string]int) {
				m := lag.manager
				old := m.blockStore()
				own := old.GetHighQc()
				lock := mustRound(t, m.safety.storage.GetHighestQcRound)
				require.Equal(t, own.GetRound(), lock)
				var peerState *abdrc.StateMsg
				for _, p := range live {
					if p != lag {
						peerState = clone(t, revState(t, p.manager))
						break
					}
				}
				target := peerState.CommittedHead.CommitQc
				require.Less(t, target.GetRound(), lock)
				plan, err := old.PrepareRecovery(peerState, target.GetRound())
				require.NoError(t, err)
				require.Equal(t, own, plan.Own)
				require.NoError(t, m.validateRecoveryState(plan, target, storage.StagedEvidence{}))
				_, err = old.InstallReplay(plan, old.CommittedRound())
				require.NoError(t, err)
				m.pacemaker.Stop()
				require.NoError(t, lag.db.Close())
				if loss {
					require.NoError(t, os.Remove(lag.dbPath+".chain"))
				}
				db, err := storage.OpenRootBoltStorageWithDurability(lag.dbPath, storage.RootDurability{})
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, db.Close()) })
				restored, err := storage.New(m.params.HashAlgorithm, db, m.orchestration, m.log, storage.GenesisPins{}, storage.ProfileHandoff)
				require.NoError(t, err)
				require.Equal(t, peerState.CommittedHead.GetRound(), restored.CommittedRound())
				require.Equal(t, lock, mustRound(t, db.GetHighestQcRound))
				require.Equal(t, revBytes(t, own), revBytes(t, restored.GetHighQc()))
				tip, err := restored.Block(lock)
				require.NoError(t, err)
				require.NoError(t, storage.CheckQcOfBlock(own, tip))
				return 0, nil
			})
		})
	}
}
