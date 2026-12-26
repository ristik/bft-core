package recordsfeed

import (
	"fmt"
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
	return sourcebudget.Order(&s.history, sources, func(src candidate) string { return src.id })
}
