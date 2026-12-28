package recordsfeed

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/internal/sourcebudget"
)

const (
	// Leave time for binding and execution within the shard's half-T2 budget.
	alternateDeadline = 800 * time.Millisecond
	pairedCutPause    = 30 * time.Millisecond
	pairedCutBudget   = 250 * time.Millisecond
)

type candidate struct {
	id     string
	remote Remote
	peer   peer.ID
	paired bool
}

// A certificate can reach its shard before the paired root commits the
// corresponding proposal. Retry a definite miss once, within the original
// attempt. A silent or faulty source gets no extra time.
func (s *Source) fetchCut(ctx context.Context, src candidate, key CutKey) (Cut, error) {
	started := time.Now()
	cut, err := src.remote.Cut(ctx, key)
	if !src.paired || !errors.Is(err, errNotHeld) || ctx.Err() != nil {
		return cut, err
	}
	until := started.Add(pairedCutBudget)
	if time.Until(until) <= pairedCutPause {
		return cut, err
	}
	retry, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	timer := time.NewTimer(pairedCutPause)
	defer timer.Stop()
	select {
	case <-retry.Done():
		return cut, err
	case <-timer.C:
		s.refusals.log("cut request refused", src.peer, key, err)
		return src.remote.Cut(retry, key)
	}
}

// PreferRoot lets a shard try its paired root first for live cuts and records.
// The role still decides which peers are eligible, and history still demotes
// failed sources. This hint never changes authentication or retry budgets.
func (s *Source) PreferRoot(root func() peer.ID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.preferred = root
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
				sources = append(sources, candidate{id: key, peer: id, remote: P2PRemote{Opener: p.Opener, Roots: []peer.ID{id}}})
			}
			continue
		}
		sources = append(sources, candidate{id: fmt.Sprintf("remote:%d", i), remote: remote})
	}
	s.mu.Lock()
	preferred := s.preferred
	s.mu.Unlock()
	if preferred != nil {
		id := preferred()
		if i := slices.IndexFunc(sources, func(src candidate) bool { return src.peer == id && id != "" }); i >= 0 {
			first := sources[i]
			first.paired = true
			copy(sources[1:i+1], sources[:i])
			sources[0] = first
		}
	}
	return sourcebudget.Order(&s.history, sources, func(src candidate) string { return src.id })
}
