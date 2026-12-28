package recordsfeed

import (
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/internal/sourcebudget"
)

const (
	// Leave time for binding and execution within the shard's half-T2 budget.
	alternateDeadline = 800 * time.Millisecond
)

type candidate struct {
	id     string
	remote Remote
}

// PreferRoot lets a shard try its paired root first for live cuts and records.
// The role still decides which peers are eligible, and history still demotes
// failed sources. This hint never changes authentication or retry budgets.
func (s *Source) PreferRoot(root func() peer.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.preferred = root
}

func (s *Source) pairedRoot() peer.ID {
	s.mu.Lock()
	preferred := s.preferred
	s.mu.Unlock()
	if preferred == nil {
		return ""
	}
	return preferred()
}

// Resolve the current role on every lookup. Keep each peer separate so a
// multi-peer transport cannot consume the time reserved for its alternatives.
func (s *Source) candidates() []candidate {
	var sources []candidate
	seen := map[string]bool{}
	for i, remote := range s.remotes {
		if role, ok := remote.(RoleRemote); ok {
			remote = role.remote()
		}
		if p, ok := remote.(P2PRemote); ok {
			for _, id := range p.Roots {
				key := "peer:" + id.String()
				if id == "" || seen[key] {
					continue
				}
				seen[key] = true
				sources = append(sources, candidate{key, P2PRemote{Opener: p.Opener, Roots: []peer.ID{id}}})
			}
			continue
		}
		sources = append(sources, candidate{fmt.Sprintf("remote:%d", i), remote})
	}
	if preferred := s.pairedRoot(); preferred != "" {
		key := "peer:" + preferred.String()
		if i := slices.IndexFunc(sources, func(src candidate) bool { return src.id == key }); i > 0 {
			first := sources[i]
			copy(sources[1:i+1], sources[:i])
			sources[0] = first
		}
	}
	return sourcebudget.Order(&s.history, sources, func(src candidate) string { return src.id })
}
