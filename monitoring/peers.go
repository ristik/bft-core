package monitoring

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
)

// PeerSet is a group of peers a node is expected to be connected to: the root committee, the shard's validators.
type PeerSet struct {
	Network  string           // the metric's network label: "root" or "shard"
	Expected func() []peer.ID // the peers it should reach, read at every scrape (the set changes with the committee); may include the node itself
}

// Peers registers unicity_peers_connected{network} and unicity_peers_expected{network} for each set, the node itself excluded, and logs
// node.peers.low when a set has fewer connected peers than expected (see Watch).
type Peers struct {
	net  network.Network
	self peer.ID
	log  *slog.Logger
	sets []PeerSet
	mu   sync.Mutex
	low  map[string]bool
	// since is when each expected peer was first seen without a connection, by network; a connected or no longer expected peer has no entry
	since map[string]map[peer.ID]time.Time
}

// NetworkPeers is one set's connections now, as the operator is told (served on a node's loopback RPC). It names peers, never addresses.
type NetworkPeers struct {
	Network   string        `json:"network"`
	Expected  int           `json:"expected"`
	Connected int           `json:"connected"`
	Missing   []MissingPeer `json:"missing,omitempty"`
}

// MissingPeer is an expected peer without a direct connection.
type MissingPeer struct {
	PeerID string    `json:"peerId"`
	Since  time.Time `json:"since"`
}

// dialTimeout bounds one connection attempt of Report.
const dialTimeout = 5 * time.Second

// Report is each set's state. With dial, the missing peers are dialled first, so that what is reported is what cannot be reached now.
func (p *Peers) Report(ctx context.Context, dial func(context.Context, peer.ID) error) []NetworkPeers {
	if p == nil {
		return nil
	}
	if dial != nil {
		var wg sync.WaitGroup
		for _, s := range p.sets {
			for _, id := range p.missing(s) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					ctx, cancel := context.WithTimeout(ctx, dialTimeout)
					defer cancel()
					_ = dial(ctx, id) // the outcome is read from the network below; a dial error names addresses and is not kept
				}()
			}
		}
		wg.Wait()
	}
	out := make([]NetworkPeers, 0, len(p.sets))
	for _, s := range p.sets {
		missing := p.observe(s)
		connected, expected := p.count(s)
		out = append(out, NetworkPeers{Network: s.Network, Expected: expected, Connected: connected, Missing: missing})
	}
	return out
}

func (p *Peers) missing(s PeerSet) (out []peer.ID) {
	for _, id := range s.Expected() {
		if id != p.self && p.net.Connectedness(id) != network.Connected {
			out = append(out, id)
		}
	}
	return out
}

// observe notes which of the set's peers have no connection now and since when.
func (p *Peers) observe(s PeerSet) []MissingPeer {
	ids := p.missing(s)
	p.mu.Lock()
	defer p.mu.Unlock()
	now, was := time.Now(), p.since[s.Network]
	is := make(map[peer.ID]time.Time, len(ids))
	out := make([]MissingPeer, 0, len(ids))
	for _, id := range ids {
		since, ok := was[id]
		if !ok {
			since = now
		}
		is[id] = since
		out = append(out, MissingPeer{PeerID: id.String(), Since: since.UTC().Truncate(time.Second)})
	}
	p.since[s.Network] = is
	slices.SortFunc(out, func(a, b MissingPeer) int { return strings.Compare(a.PeerID, b.PeerID) })
	return out
}

// RegisterPeers registers the peer gauges. Call Watch to log the events between scrapes.
func RegisterPeers(r *Registry, log *slog.Logger, net network.Network, self peer.ID, sets ...PeerSet) *Peers {
	p := &Peers{net: net, self: self, log: log, sets: sets, low: map[string]bool{}, since: map[string]map[peer.ID]time.Time{}}
	for _, s := range sets {
		r.GaugeFunc("unicity_peers_connected", "Peers of the network this node is connected to, itself excluded.", func() float64 { c, _ := p.count(s); return float64(c) }, "network", s.Network)
		r.GaugeFunc("unicity_peers_expected", "Peers of the network this node is expected to be connected to, itself excluded.", func() float64 { _, e := p.count(s); return float64(e) }, "network", s.Network)
	}
	return p
}

func (p *Peers) count(s PeerSet) (connected, expected int) {
	for _, id := range s.Expected() {
		if id == p.self {
			continue
		}
		expected++
		if p.net.Connectedness(id) == network.Connected {
			connected++
		}
	}
	return connected, expected
}

// Watch evaluates the sets every interval until ctx ends and logs node.peers.low and node.peers.recovered on the crossings. A set must stay
// low for grace before it is logged (a restart's reconnect is not an event).
func (p *Peers) Watch(ctx context.Context, interval, grace time.Duration) {
	if p == nil || p.log == nil {
		return
	}
	since := map[string]time.Time{}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			for _, s := range p.sets {
				p.observe(s)
				c, e := p.count(s)
				low := e > 0 && c < e
				p.mu.Lock()
				was := p.low[s.Network]
				if low {
					if since[s.Network].IsZero() {
						since[s.Network] = time.Now()
					}
					if !was && time.Since(since[s.Network]) >= grace {
						p.low[s.Network] = true
						p.mu.Unlock()
						p.log.Warn("connected peers are below the committee", "network", s.Network, "connected", c, "expected", e, Event(EvNodePeersLow))
						continue
					}
				} else {
					since[s.Network] = time.Time{}
					if was {
						p.low[s.Network] = false
						p.mu.Unlock()
						p.log.Info("connected peers are back to the committee", "network", s.Network, "connected", c, "expected", e, Event(EvNodePeersRecovered))
						continue
					}
				}
				p.mu.Unlock()
			}
		}
	}
}
