package recordsfeed

import (
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

const (
	// Leave time for binding and execution within the shard's half-T2 budget.
	alternateDeadline = 300 * time.Millisecond
	retryAfter        = 10 * time.Second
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
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, until := range s.failed {
		if !now.Before(until) {
			delete(s.failed, id)
		}
	}
	first := sources[:0]
	var last []candidate
	for _, src := range sources {
		if _, ok := s.failed[src.id]; ok {
			last = append(last, src)
		} else {
			first = append(first, src)
		}
	}
	return append(first, last...)
}

func (s *Source) noteResult(id string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		delete(s.failed, id)
		return
	}
	if s.failed == nil {
		s.failed = make(map[string]time.Time)
	}
	s.failed[id] = time.Now().Add(retryAfter)
}
