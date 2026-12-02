package handoffview

import (
	"sync"

	"github.com/unicitynetwork/bft-core/core/handoff/possession"
)

// PreparedPlan contains the identities used to track proposal refusals.
type PreparedPlan struct {
	Intent, Result, Body [32]byte
	Attempt              uint64
	ExpiresAtProgress    uint64
}

// LeaderState shares the locally held plan and miss certificates with the root
// proposer. It contains no certified state and is never used to admit a vote.
type LeaderState struct {
	mu         sync.RWMutex
	canPrepare bool
	prepared   *PreparedPlan
	request    [32]byte
	misses     []possession.MissCertificate
}

func (s *LeaderState) SetPlan(canPrepare bool, prepared *PreparedPlan) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.canPrepare = canPrepare
	s.prepared = prepared
}

func (s *LeaderState) CanPrepare() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.canPrepare
}

func (s *LeaderState) Prepared() (PreparedPlan, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.prepared == nil {
		return PreparedPlan{}, false
	}
	return *s.prepared, true
}

func (s *LeaderState) SetMisses(request [32]byte, misses []possession.MissCertificate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.request, s.misses = request, misses
}

func (s *LeaderState) MissCertificates(request possession.PoPRequest) []possession.MissCertificate {
	digest, err := request.Digest()
	if err != nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.request != digest {
		return nil
	}
	return s.misses
}
