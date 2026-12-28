package consensus

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// crashTimeout is short because most of the time here goes into rounds of a root that is away. A slow machine only takes more rounds.
	crashTimeout = time.Second
	// jumpTimeout is as long as a root that is behind waits before it asks the next one for its state.
	jumpTimeout = checkpointStateInterval
)

// crashCluster is four voting roots on the split stores of a production root, the last ones of them started from a checkpoint.
type crashCluster struct {
	*rulesCluster
	started   map[*rulesRoot]*votingFollower
	observers []func()
}

func newCrashCluster(t *testing.T, started int, timeout time.Duration) *crashCluster {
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
	for _, v := range cc.started {
		cc.observers = append(cc.observers, v.stopObserver)
	}
	cc.discard()
	cc.localTimeout = timeout
	for _, r := range cc.roots {
		require.NoError(t, r.db.Close())
		cc.reopen(t, r, r.path)
	}
	cc.run()
	require.True(t, cc.commits(2, 5, replayWait))
	cc.allVote(t)
	return cc
}

// reopen is a new process of the root on the files at path. It can ask every other root for the rounds it missed.
func (cc *crashCluster) reopen(t *testing.T, r *rulesRoot, path string) {
	if v := cc.started[r]; v != nil {
		_ = v.rc.journal.Close() // a hard stop has closed it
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

// crashImage is what the disks of all roots keep when they stop hard at the same moment. A cluster can be restarted from it more than once.
type crashImage struct {
	roots   []*rulesRoot
	kept    map[*rulesRoot]rootImage
	highest uint64 // the highest round a root had committed
}

type rootImage struct {
	path                                 string
	journal                              map[string][]byte // the files of the signer journal of a root in custody
	trustDB, historyDB, journalDB, utbDB *memorydb.MemoryDB
	signed                               map[string][]byte // what the test has seen it sign
}

func copyMemoryDB(t *testing.T, from *memorydb.MemoryDB) *memorydb.MemoryDB {
	to := memorydb.New()
	it := from.First()
	defer func() { require.NoError(t, it.Close()) }()
	for ; it.Valid(); it.Next() {
		var value types.RawCBOR
		require.NoError(t, it.Value(&value))
		require.NoError(t, to.Write(it.Key(), value))
	}
	return to
}

// stopHard stops all roots at the same moment. The shard configurations are not part of the image: they do not change here.
func (cc *crashCluster) stopHard(t *testing.T) *crashImage {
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
	image := &crashImage{roots: cc.roots, kept: map[*rulesRoot]rootImage{}}
	cc.report(t, "stopped")
	for _, r := range cc.roots {
		r.stop = nil
		image.highest = max(image.highest, r.cm.blockStore().CommittedRound())
		kept := rootImage{path: lockImage(t, r.path), trustDB: copyMemoryDB(t, r.trustDB), historyDB: copyMemoryDB(t, r.historyDB),
			journalDB: copyMemoryDB(t, r.journalDB), utbDB: copyMemoryDB(t, r.utbDB)}
		require.NoError(t, r.db.Close())
		if v := cc.started[r]; v != nil {
			require.NoError(t, v.rc.journal.Close())
			kept.journal = map[string][]byte{}
			for _, name := range []string{signerjournal.FenceFile, signerjournal.FileName} {
				data, err := os.ReadFile(filepath.Join(v.rc.dir, name))
				require.NoError(t, err)
				kept.journal[name] = data
			}
			v.rc.log.mu.Lock()
			kept.signed = maps.Clone(v.rc.log.seen)
			v.rc.log.mu.Unlock()
		}
		image.kept[r] = kept
	}
	return image
}

// restart opens the roots, without the ones that are gone for good, from copies of the image. filter is what the new network drops.
func (cc *crashCluster) restart(t *testing.T, image *crashImage, filter netFilter, gone ...*rulesRoot) {
	cc.net = newSkewedNet(t)
	cc.net.setFilter(filter)
	cc.roots = nil
	for _, r := range image.roots {
		if slices.Contains(gone, r) {
			cc.net.connect(r.node.PeerConf.ID) // a root that is gone answers nothing, but others go on sending to it
		} else {
			cc.roots = append(cc.roots, r)
		}
	}
	for _, r := range cc.roots {
		kept := image.kept[r]
		r.trustDB, r.historyDB, r.journalDB, r.utbDB = copyMemoryDB(t, kept.trustDB), copyMemoryDB(t, kept.historyDB), copyMemoryDB(t, kept.journalDB), copyMemoryDB(t, kept.utbDB)
		if v := cc.started[r]; v != nil {
			v.rc.dir = t.TempDir()
			for name, data := range kept.journal {
				require.NoError(t, os.WriteFile(filepath.Join(v.rc.dir, name), data, 0o600))
			}
			v.rc.log.mu.Lock()
			v.rc.log.seen = maps.Clone(kept.signed)
			v.rc.log.mu.Unlock()
		}
		cc.reopen(t, r, lockImage(t, kept.path))
	}
	cc.report(t, "reopened")
}

// highestCertificate is the round of the highest certificate anywhere in the files the root was opened from.
func (r *rulesRoot) highestCertificate(t *testing.T) uint64 {
	found := []*drctypes.QuorumCert{r.cm.blockStore().GetHighQc()}
	blocks, err := r.db.VoteBlocks(2)
	require.NoError(t, err)
	found = append(found, r.cm.lockCertificates(t.Context(), 0, blocks)...)
	tc, err := r.cm.blockStore().GetLastTC()
	require.NoError(t, err)
	if tc != nil {
		found = append(found, tc.Timeout.HighQc)
	}
	return slices.MaxFunc(found, func(a, b *drctypes.QuorumCert) int { return cmp.Compare(a.GetRound(), b.GetRound()) }).GetRound()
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
			cc := newCrashCluster(t, test.started, crashTimeout)
			filter := cc.net.getFilter()
			for i, r := range cc.roots[4-test.jumps:] {
				if i < test.jumps-1 {
					cc.started[r].jump(t)
					cc.allVote(t) // the next one needs its vote
					continue
				}
				cc.jumpAndCutOff(t, r)
				// there is something to lose
				require.Eventually(t, func() bool { return r.cm.blockStore().SuffixBackfill().Complete() }, replayWait, 20*time.Millisecond,
					"the last one has fetched the rounds it jumped over")
			}
			image := cc.stopHard(t)
			cc.restart(t, image, filter, image.roots[:test.gone]...)
			last := cc.roots[len(cc.roots)-1].cm
			require.False(t, last.blockStore().SuffixBackfill().Complete(), "the last one has lost what it fetched")
			require.False(t, last.CheckpointVoting().Voting)
			cc.recovers(t, image.highest)
		})
	}
}

// jumpAndCutOff is jump for a root that is to lose what it fetches: from the moment it has taken over the head nothing reaches it, and it asks
// nobody. Another state of a peer, even of the next round only, would be written to disk, and everything fetched until then with it.
func (cc *crashCluster) jumpAndCutOff(t *testing.T, r *rulesRoot) {
	v, id, filter := cc.started[r], r.node.PeerConf.ID, cc.net.getFilter()
	v.beforeRelease = func(jumps uint64) {
		cc.net.setFilter(func(from, to peer.ID, msg any) bool {
			drop := filter(from, to, msg) // it also lifts the cut and records what is signed
			gap := r.cm.blockStore().CheckpointReplayGap()
			return drop || (from == id || to == id) && gap != nil && gap.Gaps > jumps
		})
	}
	defer func() { v.beforeRelease = nil }()
	v.jump(t)
}

func (cc *crashCluster) recovers(t *testing.T, highest uint64) {
	cc.run()
	ok := cc.goesOn(t, highest+5)
	cc.report(t, "restarted")
	require.True(t, ok, "the chain goes on past %d", highest)
	cc.allVote(t)
	cc.noConflicts(t)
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
	cc := newCrashCluster(t, started, jumpTimeout)
	filter := cc.net.getFilter()
	for _, skipped := range []bool{false, true} { // a round without a block just before the head: the others stand further back
		var image *crashImage
		var leader int
		for deadline := time.Now().Add(3 * replayWait); ; {
			require.True(t, time.Now().Before(deadline), "no stop with the certificate on the lagging root only")
			var head uint64
			leader, head = cc.freezeAtJump(t, filter, skipped)
			image = cc.stopHard(t)
			lagging := len(image.roots) - 1
			behind := !slices.ContainsFunc(image.roots, func(r *rulesRoot) bool {
				committed := r.cm.blockStore().CommittedRound()
				return r != image.roots[leader] && r != image.roots[lagging] && (committed >= head || (committed+1 < head) != skipped)
			})
			cc.restart(t, image, filter)
			only := cc.roots[lagging].highestCertificate(t) == head+1
			for i, r := range cc.roots {
				only = only && (i == lagging || r.highestCertificate(t) <= head)
			}
			if behind && only {
				break
			}
			t.Log("stopped too late, once more")
			cc.recovers(t, image.highest)
		}
		cc.localTimeout = crashTimeout
		for _, gone := range []int{leader, (leader + 1) % (len(image.roots) - 1)} {
			name := "voter gone"
			if gone == leader {
				name = "leader gone"
			}
			if skipped {
				name += " after a skipped round"
			}
			cc.discard()
			t.Run(name, func(t *testing.T) {
				defer func(parent *testing.T) { cc.discard(); cc.t = parent }(cc.t)
				cc.t = t
				cc.restart(t, image, filter, image.roots[gone])
				cc.recovers(t, image.highest)
			})
		}
		if !skipped {
			cc.discard()
			cc.localTimeout = jumpTimeout
			cc.restart(t, image, filter)
			cc.recovers(t, image.highest)
		}
	}
}

// discard ends what was restarted from an image.
func (cc *crashCluster) discard() {
	cc.stop()
	for _, stop := range cc.observers {
		stop()
	}
	cc.observers = nil
}

// freezeAtJump cuts the last root off and holds back the third proposal after that. Its leader alone has committed the block of the first one. The
// last root gets this head when it asks the leader for its last commit, and freezeAtJump returns at that moment. With skipped there is a round without
// a block just before that head.
//
// The leader must not sign a timeout before that, because it would store the certificate. So the cut comes at a moment from which the last root
// asks just this leader soon after the proposal is held back.
func (cc *crashCluster) freezeAtJump(t *testing.T, filter netFilter, skipped bool) (leader int, head uint64) {
	lagging := cc.roots[3]
	cut, id := cc.started[lagging].rc.cut, lagging.node.PeerConf.ID
	turns := slices.DeleteFunc(slices.Clone(lagging.cm.Validators()), func(p peer.ID) bool { return p == id })
	asks := 1
	if skipped {
		asks = 3 // two pass first: the others also miss the certificate in the proposal that is dropped, and its round
	}
	var asked peer.ID
	var askedAt time.Time
	now := func(round uint64) bool {
		if since := time.Since(askedAt); since < checkpointStateInterval*6/10 || since > checkpointStateInterval*8/10 {
			return false
		}
		var leaders []peer.ID
		for i := range uint64(3) {
			p, err := cc.roots[0].cm.leaderSelector.GetLeaderForRound(round + i + 1)
			if err != nil {
				return false
			}
			leaders = append(leaders, p)
		}
		return !slices.Contains(leaders, id) && leaders[2] == turns[(slices.Index(turns, asked)+asks)%len(turns)]
	}
	var mu sync.Mutex
	for deadline := time.Now().Add(2 * replayWait); time.Now().Before(deadline); {
		var frozen peer.ID
		var at uint64 // the round of the cut
		var failed string
		cc.net.setFilter(func(from, to peer.ID, msg any) bool {
			drop := filter(from, to, msg)
			mu.Lock()
			defer mu.Unlock()
			if _, ok := msg.(*abdrc.CommitCertRequestMsg); ok && from == id {
				asked, askedAt = to, time.Now()
			}
			if p, ok := msg.(*abdrc.ProposalMsg); ok && frozen == "" {
				qc, round := p.Block.Qc.VoteInfo, p.Block.Round
				switch {
				case at == 0 && qc.RoundNumber+1 == round && qc.ParentRoundNumber+2 == round && now(round):
					at = round
					cut.Store(true)
				case at != 0 && round == at+3 && qc.RoundNumber == at+2 && qc.ParentRoundNumber == at+1:
					frozen, head = from, at+1
				case at != 0 && round >= at+3:
					failed = fmt.Sprintf("cut in round %d, but round %d is proposed on %d and %d", at, round, qc.RoundNumber, qc.ParentRoundNumber)
				}
				if round == at && skipped {
					return true
				}
			}
			if frozen == "" {
				return drop
			}
			switch msg.(type) {
			case *abdrc.TimeoutMsg:
				if from == frozen {
					failed = "the leader has signed a timeout"
				}
				return true
			case *abdrc.ProposalMsg, *abdrc.VoteMsg:
				return true
			case *abdrc.CommitCertRequestMsg, *abdrc.StateRequestMsg:
				return drop || from != id || to != frozen
			}
			return drop
		})
		var reason string
		for ; reason == "" && time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			mu.Lock()
			if frozen != "" {
				cut.Store(false)
				leader = slices.IndexFunc(cc.roots, func(r *rulesRoot) bool { return r.node.PeerConf.ID == frozen })
			}
			jumped := frozen != "" && lagging.cm.blockStore().CommittedRound() == head
			reason = failed
			mu.Unlock()
			if jumped && reason == "" {
				return leader, head
			}
		}
		t.Log("no jump, once more:", reason)
		cut.Store(false)
		cc.net.setFilter(filter)
		cc.allVote(t)
	}
	t.Fatal("no jump to the head of a leader")
	return 0, 0
}
