// Package b1authority holds the opaque B1 capability for verified root history
// and its durable installation gate. The importer test restricts the internal
// constructor to the runtime projection adapter.
package b1authority

import (
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
)

type Source struct {
	history func(uint64) (*q3format.History, error)
	run     func(origin, from uint64, limit int) (*q3format.History, []b1state.Entry, error)
}

// Bind is called only by the B1 projection of the verified root runtime.
func Bind(history func(uint64) (*q3format.History, error), run func(origin, from uint64, limit int) (*q3format.History, []b1state.Entry, error)) *Source {
	return &Source{history: history, run: run}
}

// B1Run is the per-block capability: the authenticated history together with the admitted entries of epochs from.. up to the one holding origin, at most
// limit of them (0: no cap). Only that run is gated and converted, so the cost is independent of the epochs before from, which were admitted when they were
// imported. B1History (the whole prefix) remains for bootstrap, recovery and audits.
func (s *Source) B1Run(origin, from uint64, limit int) (*q3format.History, []b1state.Entry, error) {
	if s == nil || s.run == nil {
		return nil, nil, q3format.ErrHistory
	}
	return s.run(origin, from, limit)
}

func (s *Source) B1History(origin uint64) (*q3format.History, error) {
	if s == nil || s.history == nil {
		return nil, q3format.ErrHistory
	}
	return s.history(origin)
}
