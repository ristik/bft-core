package consensus

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// crashCluster is four voting roots on the split stores of a production root, the last ones of them started from a checkpoint.
type crashCluster struct {
	*rulesCluster
	started   map[*rulesRoot]*votingFollower
	observers []func()
}

func newCrashCluster(t *testing.T, started int) *crashCluster {
	first := startVotingFollower(t)
	c := first.rc.c
	cc := &crashCluster{rulesCluster: c, started: map[*rulesRoot]*votingFollower{first.rc.fresh: first}}
	for len(cc.started) < started {
		c.roots = append(slices.Clone(c.roots[1:]), c.roots[0])
		log, cut := c.watch(c.roots[3].node.PeerConf.ID)
		v := &votingFollower{}
		hooks := v.replaysJumps(t)
		hooks.cluster(c)
		v.rc = replaceHost(t, c, log, cut, hooks)
		require.NoError(t, v.rc.journal.SetGate(true, v.rc.generation))
		require.Eventually(t, func() bool { return v.rc.fresh.cm.CheckpointVoting().Voting }, replayWait, 20*time.Millisecond)
		cc.started[v.rc.fresh] = v
	}
	c.stop()
	for _, r := range c.roots {
		if v := cc.started[r]; v != nil {
			v.stopObserver()
		}
		require.NoError(t, r.db.Close())
		cc.reopen(t, r, r.path)
	}
	c.run()
	require.True(t, cc.commits(2, 5, replayWait))
	cc.allVote(t)
	return cc
}

// reopen is a new process of the root on the files at path. It can ask every other root for the rounds it missed.
func (cc *crashCluster) reopen(t *testing.T, r *rulesRoot, path string) {
	if v := cc.started[r]; v != nil {
		require.NoError(t, v.rc.journal.Close())
		journal, err := signerjournal.Open(v.rc.dir, v.rc.binding)
		require.NoError(t, err)
		t.Cleanup(func() { _ = journal.Close() })
		v.rc.journal, r.custody = journal, &CheckpointCustody{Journal: journal}
	}
	db, err := storage.OpenRootBoltStorageWithDurability(path, storage.RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	r.db, r.path = db, path
	cc.open(r)
	observeEVMShard(t, cc.rulesCluster, r)
	if cc.started[r] != nil {
		require.True(t, r.cm.IsCheckpointFollower())
		var sources []SuffixSource
		for _, other := range cc.roots {
			if other != r {
				sources = append(sources, suffixClusterSource{roots: []*rulesRoot{other}})
			}
		}
		r.cm.SetSuffixSources(sources...)
	}
	stop, _ := drainObservationsRecording(t, r.cm)
	t.Cleanup(stop)
	cc.observers = append(cc.observers, stop)
}

func (cc *crashCluster) allVote(t *testing.T) {
	cc.all(replayWait, "every root votes", func(r *rulesRoot) bool { return cc.started[r] == nil || r.cm.CheckpointVoting().Voting })
}

// powerFailure stops all roots hard at the same moment and opens them, without the ones that are gone for good, from what their disks kept.
// filter is what the new network drops. It returns the highest round a root had committed.
func (cc *crashCluster) powerFailure(t *testing.T, filter netFilter, gone ...*rulesRoot) uint64 {
	cc.net.setFilter(func(peer.ID, peer.ID, any) bool { return true })
	var stopped sync.WaitGroup
	for _, r := range cc.roots {
		stopped.Go(r.stop)
	}
	stopped.Wait()
	for _, stop := range cc.observers {
		stop()
	}
	cc.observers = nil
	var highest uint64
	for _, r := range cc.roots {
		r.stop = nil
		highest = max(highest, r.cm.blockStore().CommittedRound())
	}
	cc.report(t, "stopped")
	cc.net = newSkewedNet(t)
	cc.net.setFilter(filter)
	for _, r := range gone {
		cc.net.connect(r.node.PeerConf.ID) // a root that is gone answers nothing, but others go on sending to it
		cc.roots = slices.DeleteFunc(slices.Clone(cc.roots), func(x *rulesRoot) bool { return x == r })
	}
	for _, r := range cc.roots {
		cc.reopen(t, r, lockImage(t, r.path))
	}
	cc.report(t, "reopened")
	return highest
}

func (cc *crashCluster) report(t *testing.T, at string) {
	for i, r := range cc.roots {
		synced, err := r.db.SyncedRound()
		require.NoError(t, err)
		lock := mustRound(t, r.db.GetHighestQcRound)
		if cc.started[r] == nil {
			t.Logf("%s root %d incumbent synced=%d head=%d lock=%d", at, i, synced, r.cm.blockStore().CommittedRound(), lock)
			continue
		}
		voting := r.cm.CheckpointVoting()
		t.Logf("%s root %d synced=%d head=%d lock=%d voting=%t missing=%s %s backfill=%+v", at, i, synced, r.cm.blockStore().CommittedRound(), lock,
			voting.Voting, voting.Missing, voting.Detail, r.cm.blockStore().SuffixBackfill())
	}
}

// goesOn waits until every root has committed past the round.
func (cc *crashCluster) goesOn(t *testing.T, past uint64) bool {
	for deadline := time.Now().Add(replayWait); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if !slices.ContainsFunc(cc.roots, func(r *rulesRoot) bool { return r.cm.blockStore().CommittedRound() <= past }) {
			return true
		}
	}
	return false
}

func (cc *crashCluster) noConflicts(t *testing.T) {
	for _, v := range cc.started {
		_, conflicts := v.rc.log.snapshot()
		require.Empty(t, conflicts)
	}
}

// All roots stop hard at the same moment, some of them after they were carried over rounds they have to fetch from another root. Whoever
// voted for these rounds has them again after its own restart, and serves them.
func TestAllRootsStopAtOnceAfterJumps(t *testing.T) {
	for _, test := range []struct {
		name                 string
		started, jumps, gone int
	}{
		{name: "one started from a checkpoint", started: 1, jumps: 1},
		{name: "the only one without a jump is gone", started: 4, jumps: 3, gone: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			cc := newCrashCluster(t, test.started)
			filter := cc.net.getFilter()
			for i, r := range cc.roots[4-test.jumps:] {
				cc.started[r].jump(t)
				if i < test.jumps-1 {
					cc.allVote(t) // the next one needs its vote
				}
			}
			highest := cc.powerFailure(t, filter, cc.roots[:test.gone]...)
			last := cc.roots[len(cc.roots)-1].cm
			require.False(t, last.blockStore().SuffixBackfill().Complete(), "the last one has lost what it fetched")
			require.False(t, last.CheckpointVoting().Voting)
			cc.run()
			ok := cc.goesOn(t, highest+5)
			cc.report(t, "restarted")
			require.True(t, ok, "the chain goes on past %d", highest)
			cc.allVote(t)
			cc.noConflicts(t)
		})
	}
}

// A root is carried to a head only the leader has committed, and all stop before the leader's next proposal, with the certificate for that
// head, reaches anyone. If one of the others is lost for good, the chain needs every root that is left, and the carried one signs only when
// the others have committed that head too. Then it can be the only one with the certificate they need for that.
func TestAllRootsStopAtOnceAfterJumpToTheLeadersHead(t *testing.T) {
	jumpToTheLeadersHead(t, 1)
}

func TestAllCheckpointStartedRootsStopAtOnceAfterJumpToTheLeadersHead(t *testing.T) {
	jumpToTheLeadersHead(t, 4)
}

func jumpToTheLeadersHead(t *testing.T, started int) {
	for _, test := range []struct {
		name       string
		skipped    bool // a round without a block just before the head: the others stand further back
		leaderGone bool // or else one of the voters
	}{
		{name: "leader gone", leaderGone: true},
		{name: "voter gone"},
		{name: "leader gone after a skipped round", skipped: true, leaderGone: true},
		{name: "voter gone after a skipped round", skipped: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cc := newCrashCluster(t, started)
			filter := cc.net.getFilter()
			lagging := cc.roots[3]
			v, id := cc.started[lagging], lagging.node.PeerConf.ID
			v.rc.cut.Store(true)
			start := cc.roots[0].cm.blockStore().CommittedRound()
			require.Eventually(t, func() bool { return cc.roots[0].cm.blockStore().CommittedRound() > start+10 }, replayWait, 10*time.Millisecond)

			var mu sync.Mutex
			var leader, asked peer.ID
			var head uint64
			var since time.Time
			var settled bool
			committee := lagging.cm.Validators()
			// Any timeout the leader signs stores the certificate. So the lagging root has to ask it next, before the round's deadline, and the
			// votes for its proposal must not go to a root it knows to be silent, or it signs one at once.
			asksNext := func(p peer.ID) bool {
				i := slices.Index(committee, asked) + 1
				if committee[i%4] == id {
					i++
				}
				return asked != "" && committee[i%4] == p
			}
			parents := map[uint64]uint64{}
			cc.net.setFilter(func(from, to peer.ID, msg any) bool {
				mu.Lock()
				defer mu.Unlock()
				if _, ok := msg.(*abdrc.StateRequestMsg); ok && from == id {
					asked = to
				}
				if p, ok := msg.(*abdrc.ProposalMsg); ok && from != id && leader == "" {
					qc := p.Block.Qc.VoteInfo
					parents[p.Block.Round] = qc.RoundNumber
					h := qc.ParentRoundNumber
					if before, ok := parents[h]; ok && qc.RoundNumber+1 == p.Block.Round && h+1 == qc.RoundNumber && (before+1 != h) == test.skipped && asksNext(from) {
						leader, head, since = from, h, time.Now()
					}
				}
				if _, ok := msg.(*abdrc.TimeoutMsg); ok && from == leader && !settled {
					leader = "" // the next one
				}
				if leader != "" {
					switch msg.(type) {
					case *abdrc.ProposalMsg, *abdrc.VoteMsg, *abdrc.TimeoutMsg:
						return true
					case *abdrc.StateRequestMsg:
						if from != id || to != leader {
							return true
						}
					}
				}
				return filter(from, to, msg)
			})
			require.Eventually(t, func() bool {
				mu.Lock()
				defer mu.Unlock()
				settled = leader != "" && time.Since(since) > 200*time.Millisecond
				return settled
			}, 2*replayWait, time.Millisecond)
			ahead, h := leader, head
			v.rc.cut.Store(false)
			require.Eventually(t, func() bool { return lagging.cm.blockStore().CommittedRound() == h }, 30*time.Second, 5*time.Millisecond)
			var gone []*rulesRoot
			for _, r := range cc.roots {
				if r.node.PeerConf.ID == ahead {
					require.Equal(t, h, r.cm.blockStore().CommittedRound())
					if test.leaderGone {
						gone = append(gone, r)
					}
				} else if r != lagging {
					if !test.leaderGone && gone == nil {
						gone = append(gone, r)
					}
					require.Less(t, r.cm.blockStore().CommittedRound(), h)
				}
			}
			highest := cc.powerFailure(t, filter, gone...)
			cc.run()
			ok := cc.goesOn(t, highest+5)
			cc.report(t, "restarted")
			require.True(t, ok, "the chain goes on past %d", highest)
			cc.allVote(t)
			cc.noConflicts(t)
		})
	}
}
