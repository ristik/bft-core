package consensus

import (
	"log/slog"
	"sync"
	"time"
)

// What the log line of a slow epoch switch (step_trace.go) says about the way to it: when this root signed the successor's trust-base
// entry and when it held the certificate with enough signatures, both counted from the handoff being final here, and what became of the
// proposals it was still sending. Only measured; nothing here decides anything.

// Where the certificate that endorses the successor's entry came from.
const (
	certificateCollected = "ownCollection" // this root collected the votes
	certificateProposal  = "proposal"
	certificateTimeout   = "timeoutVote"
	certificateRecovery  = "recovery"
	certificateAsked     = "askedPeer" // in the activation a root peer served on request
	certificateOther     = "other"
)

// handoverMarks are the times of one handover out of the installed epoch. Loop-owned (and Run's while the worker is stopped).
type handoverMarks struct {
	final         time.Time // the committed handoff was first seen: the handoff is final here
	signed        time.Time // this root signed the successor's trust-base entry
	certified     time.Time // this root first held the certificate with enough signatures on it
	certifiedFrom string
	from          string // where the certificate being processed now came from
}

// arrivesFrom names the source of the certificates processed until the returned function is called.
func (h *handoverMarks) arrivesFrom(source string) func() {
	before := h.from
	h.from = source
	return func() { h.from = before }
}

func (h *handoverMarks) certificate(source string) {
	if h.certified.IsZero() {
		if source == "" {
			source = certificateOther
		}
		h.certified, h.certifiedFrom = time.Now(), source
	}
}

// attrs are the fields of the switch's line; switchStarted is when the switch began. A time this root has no start for is left out.
func (h *handoverMarks) attrs(switchStarted time.Time) []slog.Attr {
	var out []slog.Attr
	since := func(name string, at time.Time) {
		if !h.final.IsZero() && !at.IsZero() {
			out = append(out, slog.Int64(name, max(0, at.Sub(h.final).Milliseconds())))
		}
	}
	since("finalToOwnSignatureMs", h.signed)
	since("finalToCertificateMs", h.certified)
	if h.certifiedFrom != "" {
		out = append(out, slog.String("certificateFrom", h.certifiedFrom))
	}
	since("finalToSwitchStartMs", switchStarted)
	return out
}

// proposalSends counts this root's proposals still being sent to peers (network.SendWatch). The network's send goroutines report to it,
// so it has a lock; only the sends of a proposal take it.
type proposalSends struct {
	mu        sync.Mutex
	next      uint64
	running   map[uint64]time.Time
	cancelled int
}

func (s *proposalSends) SendStarted() func(cancelled bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.running == nil {
		s.running = make(map[uint64]time.Time)
	}
	s.next++
	id := s.next
	s.running[id] = time.Now()
	return func(cancelled bool) {
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.running, id)
		if cancelled {
			s.cancelled++
		}
	}
}

// atSwitch is how many sends are unfinished and since when the oldest runs; the count of cancelled sends starts over.
func (s *proposalSends) atSwitch() (unfinished int, oldest time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cancelled = 0
	for _, started := range s.running {
		oldest = max(oldest, time.Since(started))
	}
	return len(s.running), oldest
}

func (s *proposalSends) cancelledSinceSwitch() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelled
}
