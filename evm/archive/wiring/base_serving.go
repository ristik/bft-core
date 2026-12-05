package archivewiring

import (
	"bytes"
	"context"
	"sync/atomic"

	"github.com/unicitynetwork/bft-core/core/archive"
	configuredprogress "github.com/unicitynetwork/bft-core/evm/admission/progress"
)

// BaseServing decides when the archive of a node that started from a certified base serves the base block's record. The base is usually taken in
// a running epoch, whose end nobody knows yet. If the epoch had in fact ended and the sources kept silent about it, the record's certificate may
// be one of the old committee's last rounds after the handoff: it names the right block and state, but it is handoff evidence and no ordinary
// history. The record therefore stays here until this node can tell: the archive server does not serve it, and the publisher does not offer it
// to the replicas.
type BaseServing struct {
	Journal *configuredprogress.Store
	Context configuredprogress.Context
	// Ended is whether this node has verified the activation after an epoch, and Ordinary refuses a round outside the epoch's verified interval.
	Ended    func(epoch uint64) bool
	Ordinary func(epoch, round uint64) error
	base     atomic.Pointer[configuredprogress.RestoreAnchor]
}

// Serves is whether the record may be served now. Only the base block is ever withheld, and until the base is installed everything is.
func (b *BaseServing) Serves(ctx context.Context, q archive.Request, rec *archive.Record) bool {
	base := b.base.Load()
	if base == nil {
		var err error
		if base, _, err = b.Journal.CertifiedBase(); err != nil || base == nil {
			return false
		}
		b.base.Store(base)
	}
	if q.BlockHash != base.Hash {
		return true
	}
	_, _, result, _, err := decodeRestorePairs(rec)
	if err != nil {
		return false
	}
	epoch, round := result.GetRootEpoch(), result.GetRootRoundNumber()
	if b.Ended(epoch) { // the authenticated handoff says where
		return b.Ordinary(epoch, round) == nil
	}
	// The epoch runs, as far as this node knows. A committee certifies no new state after its handoff, so a later state of the same epoch shows
	// that the base was certified before it.
	state, _, err := b.Journal.Load(ctx, b.Context)
	if err != nil {
		return false
	}
	observed, ok := state.Observed()
	if !ok {
		return false
	}
	uc := observed.Certificate()
	return uc.GetRootEpoch() == epoch && !bytes.Equal(uc.InputRecord.Hash, base.StateRoot[:])
}
