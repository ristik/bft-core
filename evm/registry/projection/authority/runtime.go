package b1runtime

import (
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/evm/registry/projection/entries"
	"github.com/unicitynetwork/bft-core/internal/b1authority"
)

// History freezes one immutable authenticated history and refuses every
// incomplete intervening install, including expired epochs with no EVM block.
// Root installation verifies coupled candidate preimages before completion.
func History(r *q3active.Runtime, origin uint64) (*q3format.History, error) {
	if r == nil {
		return nil, q3active.ErrHistory
	}
	h := r.History()
	if h == nil {
		return nil, q3active.ErrHistory
	}
	entries, err := b1projection.Entries(h, origin)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if err := r.Admit(e.Epoch); err != nil {
			return nil, err
		}
	}
	return h, nil
}

// Run is the per-block form of B1History: the entries of epochs from.. up to the one holding origin, at most limit of them (0: no cap), each admitted by
// the journal's completion marker. Epochs before from were admitted when they were imported (the registry holds them), so they are neither converted nor
// admitted again: the cost does not depend on the length of the history. The history is returned for the committee and interval checks.
func Run(r *q3active.Runtime, origin, from uint64, limit int) (*q3format.History, []b1state.Entry, error) {
	if r == nil {
		return nil, nil, q3active.ErrHistory
	}
	h := r.History()
	if h == nil {
		return nil, nil, q3active.ErrHistory
	}
	entries, err := b1projection.EntriesFrom(h, origin, from, limit)
	if err != nil {
		return nil, nil, err
	}
	for _, e := range entries {
		if err := r.Admit(e.Epoch); err != nil {
			return nil, nil, err
		}
	}
	return h, entries, nil
}

// Authority binds an opaque admission capability to this runtime. It keeps
// shared execution-input code independent of root storage consumers.
func Authority(r *q3active.Runtime) *b1authority.Source {
	return b1authority.Bind(
		func(origin uint64) (*q3format.History, error) { return History(r, origin) },
		func(origin, from uint64, limit int) (*q3format.History, []b1state.Entry, error) {
			return Run(r, origin, from, limit)
		},
	)
}
