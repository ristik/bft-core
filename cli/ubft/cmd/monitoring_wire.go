package cmd

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/monitoring"
)

// the peers watcher's cadence: the gauges are read at scrape time, the node.peers.* events are logged from this loop, and a set must stay
// below the expected count for the grace period before it is an event (a restart's reconnect is not one)
const (
	peersWatchEvery = 10 * time.Second
	peersWatchGrace = 30 * time.Second
)

// registerRootMonitoring registers the root node's node-level unicity_* metrics and starts the peers watcher. The consensus manager
// registered its own (round, epoch, lag, votes, proposals). Without --metrics prometheus the registry is empty and nothing is read.
func registerRootMonitoring(ctx context.Context, flags *rootNodeRunFlags, log *slog.Logger, host *network.Peer,
	cm interface{ Validators() peer.IDSlice }, store storage.BoltDB) *monitoring.Peers {
	mon := monitoring.New(flags.observe.PrometheusRegisterer())
	monitoring.RegisterBuildInfo(mon, "root")
	if flags.baseFlags != nil {
		volumes := []monitoring.Volume{{Name: "home", Path: flags.HomeDir}}
		if flags.RootDBFile != "" {
			volumes = append(volumes, monitoring.Volume{Name: "root_db", Path: flags.PathWithDefault(flags.RootDBFile, rootDBFileName)})
		}
		if flags.EvidenceJournalFile != "" {
			volumes = append(volumes, monitoring.Volume{Name: "evidence", Path: flags.EvidenceJournalFile})
		}
		monitoring.RegisterDisk(mon, log, volumes...)
	}
	if flags.VRDeploymentFile != "" {
		registerRootObservationMonitoring(mon, store)
	}
	peers := monitoring.RegisterPeers(mon, log, host.Network(), host.ID(), monitoring.PeerSet{Network: "root", Expected: func() []peer.ID { return cm.Validators() }})
	go peers.Watch(ctx, peersWatchEvery, peersWatchGrace)
	return peers
}

// peersPath serves the node's missing direct connections to the validator commands on its loopback RPC.
const peersPath = "/api/v1/peers"

// peersHandler answers with the peers the node has no connection to; ?dial=1 tries to connect to them first.
func peersHandler(peers *monitoring.Peers, dial func(context.Context, peer.ID) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		d := dial
		if r.URL.Query().Get("dial") != "1" {
			d = nil
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(peers.Report(r.Context(), d))
	}
}

func registerJournalMonitoring(mon *monitoring.Registry, candidateLimit, observationLimit int, byteLimit int64, read func() (int, int, int64, error)) {
	mon.Collector(&journalHeadroomCollector{candidateLimit: candidateLimit, observationLimit: observationLimit, byteLimit: byteLimit, read: read,
		desc: prometheus.NewDesc("unicity_shard_journal_headroom_ratio",
			"Fraction remaining before the hot execution journal's logical limit for each resource.", []string{"resource"}, nil)})
}

type journalHeadroomCollector struct {
	candidateLimit, observationLimit int
	byteLimit                        int64
	read                             func() (int, int, int64, error)
	desc                             *prometheus.Desc
}

func (c *journalHeadroomCollector) Describe(ch chan<- *prometheus.Desc) { ch <- c.desc }

func (c *journalHeadroomCollector) Collect(ch chan<- prometheus.Metric) {
	candidates, observations, size, err := c.read()
	for _, resource := range []struct {
		name        string
		used, limit int64
	}{
		{"candidates", int64(candidates), int64(c.candidateLimit)},
		{"observations", int64(observations), int64(c.observationLimit)},
		{"bytes", size, c.byteLimit},
	} {
		ratio := math.NaN()
		if err == nil && resource.limit > 0 {
			ratio = float64(max(0, resource.limit-resource.used)) / float64(resource.limit)
		}
		ch <- prometheus.MustNewConstMetric(c.desc, prometheus.GaugeValue, ratio, resource.name)
	}
}

func registerRootObservationMonitoring(mon *monitoring.Registry, store storage.BoltDB) {
	mon.GaugeFunc("unicity_root_observation_backlog_age_seconds", "Age of the oldest unacknowledged registry observation, or zero when the durable queue is empty.", func() float64 {
		entries, _, err := store.PendingObservations(1)
		if err != nil {
			return math.NaN()
		}
		if len(entries) == 0 {
			return 0
		}
		return max(0, time.Since(time.Unix(int64(entries[0].RootUCTime), 0)).Seconds())
	})
}

func registerRootEvidenceMonitoring(mon *monitoring.Registry, observer *rootevidence.Observer) {
	journal := observer.Journal()
	mon.CounterFunc("unicity_root_evidence_store_failures_total", "Journal failures that disabled recording in this root process.",
		func() float64 { return float64(observer.Coverage().StoreFailures) })
	mon.CounterFunc("unicity_root_evidence_dropped_rounds_total", "Oldest rounds removed from the rolling vote journal.",
		func() float64 { return float64(journal.DroppedRounds()) })
	mon.GaugeFunc("unicity_root_evidence_oldest_round", "Oldest retained single-vote round, or zero when empty.",
		func() float64 { return float64(journal.OldestRound()) })
	mon.GaugeFunc("unicity_root_evidence_span_rounds", "Retained single-vote span through the current round.",
		func() float64 { return float64(observer.Coverage().SpanRounds) })
	mon.CounterFunc("unicity_root_evidence_conflicts_total", "Conflicting vote pairs recorded by this root, including across restart.",
		func() float64 { return float64(journal.Conflicts()) })
	mon.GaugeFunc("unicity_root_evidence_journal_bytes", "Encoded single-vote bytes in the local rolling journal.", func() float64 {
		used, err := journal.Used()
		if err != nil {
			return math.NaN()
		}
		return float64(used - min(used, journal.PairBytes()))
	})
	mon.GaugeFunc("unicity_root_evidence_pair_bytes", "Encoded bytes held in the separate vote conflict reserve.",
		func() float64 { return float64(journal.PairBytes()) })
	mon.GaugeFunc("unicity_root_evidence_journal_budget_bytes", "Effective encoded-byte cap for the local root vote evidence journal.",
		func() float64 { return float64(journal.Budget()) })
	mon.CounterFunc("unicity_root_evidence_journal_budget_refusals_total", "Recorded refusals at the evidence journal budget, including the pair reserve.",
		func() float64 { return float64(journal.BudgetRefusals()) })
}

// registerShardMonitoring registers the shard node's unicity_* metrics: its health snapshot, the execution client's head, the disk of its
// home, and the peers of its shard and of the root network.
func registerShardMonitoring(ctx context.Context, flags *shardNodeRunFlags, log *slog.Logger, host *network.Peer, node *shardnode.Node,
	exec shardnode.Executor, shardPeers, rootPeers func() []peer.ID) *monitoring.Peers {
	mon := monitoring.New(flags.observe.PrometheusRegisterer())
	monitoring.RegisterBuildInfo(mon, "shard")
	shardnode.RegisterUnicityMetrics(mon, node.Health(), exec)
	if flags.baseFlags != nil {
		volumes := []monitoring.Volume{{Name: "home", Path: flags.HomeDir}}
		if flags.ExecutionJournal != "" {
			volumes = append(volumes, monitoring.Volume{Name: "execution_journal", Path: flags.ExecutionJournal})
		}
		if flags.ArchiveStore != "" {
			volumes = append(volumes, monitoring.Volume{Name: "archive", Path: flags.ArchiveStore})
		}
		monitoring.RegisterDisk(mon, log, volumes...)
	}
	sets := []monitoring.PeerSet{}
	if shardPeers != nil {
		sets = append(sets, monitoring.PeerSet{Network: "shard", Expected: shardPeers})
	}
	if rootPeers != nil {
		sets = append(sets, monitoring.PeerSet{Network: "root", Expected: rootPeers})
	}
	peers := monitoring.RegisterPeers(mon, log, host.Network(), host.ID(), sets...)
	go peers.Watch(ctx, peersWatchEvery, peersWatchGrace)
	return peers
}
