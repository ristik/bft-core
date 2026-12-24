package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// paceLink is one directed link: first in, first out, like a TCP stream, each message late by the one-way delay plus a normal jitter of a tenth of it.
type paceLink struct{ q chan pacePacket }

type pacePacket struct {
	at  time.Time
	msg any
}

type paceConn struct {
	*skewedConn
	delay    time.Duration
	far      time.Duration // the one-way delay of all links of the first root, if set
	farID    func() peer.ID
	proc     time.Duration // the mean time a host spends on a message
	links    map[peer.ID]*paceLink
	bytes    *atomic.Int64 // encoded bytes handed to the network, once per remote receiver
	messages *atomic.Int64
	timeouts *sync.Map // rounds in which some root sent a timeout vote
	stop     chan struct{}
	mu       sync.Mutex
}

func (w *paceConn) Send(_ context.Context, msg any, to ...peer.ID) error {
	if v, ok := msg.(*abdrc.TimeoutMsg); ok {
		w.timeouts.Store(v.GetRound(), true)
	}
	remote := 0
	for _, id := range to {
		if id == w.id {
			if _, err := w.net.deliver(w.id, id, msg); err != nil {
				return err
			}
			continue
		}
		remote++
		w.mu.Lock()
		l := w.links[id]
		if l == nil {
			l = &paceLink{q: make(chan pacePacket, 4096)}
			w.links[id] = l
			go func() {
				for {
					select {
					case <-w.stop:
						return
					case p := <-l.q:
						if d := time.Until(p.at); d > 0 {
							time.Sleep(d)
						}
						_, _ = w.net.deliver(w.id, id, p.msg)
					}
				}
			}()
		}
		w.mu.Unlock()
		base := w.delay
		if w.far > 0 && (w.id == w.farID() || id == w.farID()) {
			base = w.far
		}
		d := float64(base)*(1+0.1*rand.NormFloat64()) + float64(w.proc)*(0.5+rand.Float64())
		l.q <- pacePacket{at: time.Now().Add(time.Duration(max(d, 0))), msg: msg}
	}
	if remote > 0 {
		raw, err := types.Cbor.Marshal(msg)
		if err != nil {
			return err
		}
		w.bytes.Add(int64(len(raw) * remote))
		w.messages.Add(int64(remote))
	}
	return nil
}

type paceQuantiles struct {
	N                  int
	P50, P95, P99, Max float64 // milliseconds
	Over2s             float64 // share
}

func paceStats(ds []time.Duration) paceQuantiles {
	if len(ds) == 0 {
		return paceQuantiles{}
	}
	ds = slices.Clone(ds)
	slices.Sort(ds)
	ms := func(d time.Duration) float64 {
		return float64(d.Round(100*time.Microsecond)) / float64(time.Millisecond)
	}
	q := func(p int) float64 { return ms(ds[min(len(ds)-1, (len(ds)*p+99)/100-1)]) }
	over := len(ds) - func() int { i, _ := slices.BinarySearch(ds, 2*time.Second); return i }()
	return paceQuantiles{N: len(ds), P50: q(50), P95: q(95), P99: q(99), Max: ms(ds[len(ds)-1]), Over2s: float64(over) / float64(len(ds))}
}

type paceResult struct {
	Roots, Offline        int
	PaceMS, ShortMS       int
	Policy                string
	DelayMS, Aggregators  int
	Rounds                paceQuantiles
	RoundsQC              int // rounds of the window that ended by a certificate
	TimeoutRounds         int
	EVM, Aggregator       paceQuantiles
	FarVotes              float64 // share of the certificates with the first root's vote
	Votes                 float64 // mean signers per certificate
	Seconds               float64
	RoundsPerHour         float64
	CPUSecPerRootHour     float64
	MBOutPerRootHour      float64
	MessagesPerRootHour   float64
	Refused, Resubmitted  int64
	DeadRecoveryRuns      int
	LoadBefore, LoadAfter string
}

// TestRootPace measures the round time and the time from a shard's request to its certificate on real managers with synced stores and an in-process
// network. A cell is roots/offline/pace ms/one-way delay ms/policy/aggregator shards, BFT_PACE a comma-separated list of them.
//
// Finality is taken at the roots: from the moment a root is handed the shard's complete request (its quorum of signatures) until one of the two
// roots it was handed to has the certificate ready for the shard. The way from the shard to the root and back is not in it.
func TestRootPace(t *testing.T) {
	cells := os.Getenv("BFT_PACE")
	if cells == "" {
		t.Skip("set BFT_PACE to roots/offline/pace/delay/policy/aggregators, ...")
	}
	for _, cell := range strings.Split(cells, ",") {
		if os.Getenv("BFT_PACE_REAL") != "" {
			t.Run(strings.ReplaceAll(cell, "/", "-"), func(t *testing.T) { measurePace(t, cell) })
			continue
		}
		// on the test clock: it stands still while any goroutine computes or writes, so a busy host cannot stretch a round. What a real host
		// spends on a message is added to the link (BFT_PACE_PROC).
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC)))
			measurePace(t, cell)
		})
	}
}

func measurePace(t *testing.T, cell string) {
	f := strings.Split(cell, "/")
	require.Len(t, f, 6)
	num := func(i int) int { n, err := strconv.Atoi(f[i]); require.NoError(t, err); return n }
	res := paceResult{Roots: num(0), Offline: num(1), PaceMS: num(2), DelayMS: num(3), Policy: f[4], Aggregators: num(5)}
	window := uint64(traceEnvInt(t, "BFT_PACE_ROUNDS", 2*leader.RecoverySpacing))
	if res.Aggregators == 0 {
		window *= 2
	}
	const t2 = 18 * time.Second

	opts := q3fixture.Options{EVMT2: t2, Params: map[string]string{"proof_type": "exec"}, SameCommitteeGenesis: res.Roots > 4}
	for i := range res.Aggregators {
		opts.ExtraShards = append(opts.ExtraShards, q3fixture.ExtraShard{Partition: types.PartitionID(20 + i), Validators: 1, T2Timeout: t2})
	}
	var out, messages atomic.Int64
	var timeouts sync.Map
	stop := make(chan struct{})
	defer close(stop)
	setup := func(c *q4bLive) {
		c.link = func(i int, r *q3Replica) RootNet {
			return &paceConn{skewedConn: c.net.connect(r.id()), delay: time.Duration(res.DelayMS) * time.Millisecond, far: time.Duration(traceEnvInt(t, "BFT_PACE_FAR", 0)) * time.Millisecond,
				farID: func() peer.ID { return c.nodes[0].r.id() }, proc: time.Duration(traceEnvInt(t, "BFT_PACE_PROC", 0)) * time.Millisecond, links: map[peer.ID]*paceLink{},
				bytes: &out, messages: &messages, timeouts: &timeouts, stop: stop}
		}
	}
	names := rootTimingNames(res.Roots)
	pace := time.Duration(res.PaceMS) * time.Millisecond
	c := newEqualLiveRate(t, LocalTimeout*time.Millisecond, 2*pace, opts, setup, names...)
	for _, n := range c.nodes {
		m := n.r.manager
		require.Equal(t, pace, m.pacemaker.minRoundLen)
		short := pace / 2
		switch res.Policy {
		case "fixed":
			short = 0
		case "half": // a request in flight ends the round after half the length
			m.paceBranch = true
		case "halfw": // and so does a request waiting for the next proposal
			m.paceBranch, m.paceWaiting = true, true
		case "wait": // only a waiting request
			m.paceWaiting = true
		case "now": // both, as soon as the certificate is there
			m.paceBranch, m.paceWaiting, short = true, true, time.Millisecond
		case "w500", "w600": // as halfw, but a round lasts at least this long
			m.paceBranch, m.paceWaiting = true, true
			ms, _ := strconv.Atoi(res.Policy[1:])
			short = time.Duration(ms) * time.Millisecond
		default:
			t.Fatalf("unknown policy %q", res.Policy)
		}
		m.pacemaker.shortRoundLen = short
		res.ShortMS = int(short / time.Millisecond)
	}
	m := func(name string) *ConsensusManager { return c.nodes[c.idx(name)].r.manager }

	// the offline roots are off from the start; the first of them owns the first recovery run of the window
	ordered := c.all()
	slices.SortFunc(ordered, func(a, b string) int { return strings.Compare(c.id(a).String(), c.id(b).String()) })
	var dead []string
	for i := range res.Offline {
		dead = append(dead, ordered[i*res.Roots/res.Offline])
	}
	live := c.except(dead...)

	type waiter struct {
		hash []byte
		done chan time.Time
	}
	var mu sync.Mutex
	waiting := map[types.PartitionID]*waiter{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	defer func() { cancel(); wg.Wait() }()
	c.start(live...)
	for _, name := range live {
		cm := m(name)
		wg.Go(func() {
			for {
				select {
				case <-ctx.Done():
					return
				case cr := <-cm.CertificationResult():
					now := time.Now()
					mu.Lock()
					if w := waiting[cr.Partition]; w != nil && bytes.Equal(w.hash, cr.UC.InputRecord.Hash) {
						select {
						case w.done <- now:
						default:
						}
					}
					mu.Unlock()
				}
			}
		})
	}

	var measuring atomic.Bool
	samples := map[bool][]time.Duration{}
	drive := func(s liveShard, think func() time.Duration) {
		defer wg.Done()
		var certified []byte // the state of the shard's last certificate
		for n := 0; ctx.Err() == nil; n++ {
			select {
			case <-ctx.Done():
				return
			case <-time.After(think()):
			}
			hash := sha256.Sum256([]byte(fmt.Sprintf("%s %d", s, n)))
			w := &waiter{hash: hash[:], done: make(chan time.Time, 1)}
			mu.Lock()
			waiting[s.partition] = w
			mu.Unlock()
			var t0 time.Time
			counted := measuring.Load()
			sent := 0
			var under uint64
			first, second := live[rand.IntN(len(live))], live[rand.IntN(len(live))]
		attempts:
			for ctx.Err() == nil {
				// the shard's validators sign on the latest certificate they hold; a repeat certificate makes them sign again
				held, round := watchedShardCertificate(m(first), s)
				if (certified == nil || bytes.Equal(held, certified)) && (sent == 0 || round != under) {
					r := c.nodes[c.idx(first)].r
					view, enabled, err := r.manager.RequestView(s.partition, s.shard)
					if err == nil && enabled && !bytes.Equal(shardHash(r.manager, s), hash[:]) {
						req := signedShardRequest(t, r, s, view, hash[:], nil, view.Reference().Time)
						at := time.Now()
						if err := r.manager.RequestCertification(ctx, *req); err == nil {
							if t0.IsZero() {
								t0 = at
							}
							sent++
							under = round
							if second != first {
								_ = m(second).RequestCertification(ctx, *req)
							}
						}
					}
				}
				select {
				case at := <-w.done:
					if counted && measuring.Load() {
						mu.Lock()
						evm := s.partition == q3fixture.PartitionID
						samples[evm] = append(samples[evm], at.Sub(t0))
						if sent > 1 {
							res.Resubmitted++
						}
						mu.Unlock()
					}
					certified = hash[:]
					break attempts
				case <-time.After(10 * time.Millisecond):
				case <-ctx.Done():
					return
				}
			}
		}
	}
	roundTrip := 2 * time.Duration(res.DelayMS) * time.Millisecond
	for i, s := range liveShards(c, false) {
		wg.Add(1)
		if i == 0 { // the EVM shard: a request at a random moment
			// alone, about every eight seconds as in production; next to other shards more often, for the sample
			pause, spread := 500*time.Millisecond, 1500*time.Millisecond
			if res.Aggregators == 0 {
				pause, spread = 5500*time.Millisecond, 1500*time.Millisecond
			}
			go drive(s, func() time.Duration { return roundTrip + pause + rand.N(spread) })
		} else { // an aggregator shard: the next batch as soon as the certificate is back, 200 ms of collecting and 50 ms of building it
			go drive(s, func() time.Duration { return roundTrip + 250*time.Millisecond })
		}
	}

	watch := m(live[0])
	selector, ok := watch.leaderSelector.(*leader.EpochReputation)
	require.True(t, ok)
	lag := 4*uint64(res.Roots) + 4
	from := watch.epochAnchor.Slot + 2*lag + 8
	until := func(round uint64) {
		deadline := time.Now().Add(time.Hour)
		for watch.CurrentRound() < round {
			require.True(t, time.Now().Before(deadline), "round %d of %d", watch.CurrentRound(), round)
			time.Sleep(2 * time.Millisecond)
		}
	}
	until(from)
	load := func() string { b, _ := os.ReadFile("/proc/loadavg"); return strings.TrimSpace(string(b)) }
	cpu := func() time.Duration {
		var u syscall.Rusage
		require.NoError(t, syscall.Getrusage(syscall.RUSAGE_SELF, &u))
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	res.LoadBefore = load()
	clock := startRoundClock(watch)
	b0, m0, c0, at0 := out.Load(), messages.Load(), cpu(), time.Now()
	measuring.Store(true)
	// certificates are read from the watched root while it still holds them
	signers, certs := 0, 0
	for r := from; r < from+window; r++ {
		until(r)
		if b, err := watch.blockStore().Block(r - 2); err == nil && b.BlockData.Qc != nil {
			signers += len(b.BlockData.Qc.Signatures)
			certs++
			if _, yes := b.BlockData.Qc.Signatures[c.nodes[0].r.id().String()]; yes {
				res.FarVotes++
			}
		}
	}
	measuring.Store(false)
	elapsed := time.Since(at0)
	used := cpu() - c0
	rounds := clock.halt()
	res.LoadAfter = load()

	hours := elapsed.Hours()
	perRoot := func(x float64) float64 { return x / float64(len(live)) / hours }
	res.Seconds = elapsed.Seconds()
	res.CPUSecPerRootHour = perRoot(used.Seconds())
	res.MBOutPerRootHour = perRoot(float64(out.Load()-b0) / 1e6)
	res.MessagesPerRootHour = perRoot(float64(messages.Load() - m0))
	var ds []time.Duration
	for _, r := range rounds {
		ds = append(ds, r.d())
		if r.certified {
			res.RoundsQC++
		}
		if _, yes := timeouts.Load(r.round); yes {
			res.TimeoutRounds++
		}
	}
	res.Rounds = paceStats(ds)
	res.RoundsPerHour = float64(len(ds)) / hours
	if certs > 0 {
		res.Votes = float64(signers) / float64(certs)
		res.FarVotes /= float64(certs)
	}
	for r := from; r < from+window; r++ {
		if selector.RecoveryRunStart(r) {
			if id, err := selector.GetLeaderForRound(r); err == nil && slices.ContainsFunc(dead, func(n string) bool { return c.id(n) == id }) {
				res.DeadRecoveryRuns++
			}
		}
	}
	mu.Lock()
	res.EVM, res.Aggregator = paceStats(samples[true]), paceStats(samples[false])
	mu.Unlock()
	raw, err := json.Marshal(res)
	require.NoError(t, err)
	fmt.Printf("PACE %s\n", raw)
}
