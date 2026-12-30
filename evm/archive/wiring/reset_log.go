package archivewiring

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
)

var errFrameRead = errors.New("reading archive request")

type resetKey struct {
	peer   peer.ID
	reason string
}

type resetWindow struct {
	last      time.Time
	count     uint64
	operation string
}

type resetLog struct {
	mu        sync.Mutex
	windows   map[resetKey]resetWindow
	nextSweep time.Time
}

// Report the first refusal immediately. Subsequent counts include the current
// refusal and all suppressed refusals since the last line for this peer and reason.
func (l *resetLog) record(now time.Time, key resetKey, operation string) (uint64, string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) {
		for k, w := range l.windows {
			if now.Sub(w.last) >= 2*time.Minute || (now.Sub(w.last) >= time.Minute && w.count == 0) {
				delete(l.windows, k)
			}
		}
		l.nextSweep = now.Add(time.Minute)
	}
	if len(l.windows) >= 4096 {
		if _, ok := l.windows[key]; !ok {
			return 0, ""
		}
	}
	if l.windows == nil {
		l.windows = make(map[resetKey]resetWindow)
	}
	w := l.windows[key]
	if w.count == 0 {
		w.operation = operation
	} else if w.operation != operation {
		w.operation = "multiple"
	}
	w.count++
	if now.Sub(w.last) < time.Minute {
		l.windows[key] = w
		return 0, ""
	}
	l.windows[key] = resetWindow{last: now}
	return w.count, w.operation
}

func (s *Server) logReset(id peer.ID, operation string, err error) {
	reason := resetReasonName(err)
	count, operation := s.resets.record(time.Now(), resetKey{id, reason}, operation)
	if count == 0 {
		return
	}
	log := s.log
	if log == nil {
		log = slog.Default()
	}
	log.WarnContext(context.Background(), "archive stream reset", "peer", id.String(), "operation", operation, "reason", reason, "count", count, "error", err)
}
