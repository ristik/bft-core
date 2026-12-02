package storage

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

var (
	// ErrRecordPrefixMissing reports an installed checkpoint whose source log this root does not retain and could not obtain.
	ErrRecordPrefixMissing = errors.New("P85 record log: the retained prefix is shorter than the checkpoint's and could not be fetched")
	// ErrRecordPrefixConflict reports a retained log that differs from the one the checkpoint's source state commits.
	ErrRecordPrefixConflict = errors.New("P85 record log: the retained log is not the one the checkpoint commits")
)

// RecordFetcher is where a root that joins without the log gets it: the verified records of another root, in bounded pages.
type RecordFetcher interface {
	Records(ctx context.Context, from uint64, max int) ([]rootrecords.Record, error)
}

// SourcedRecordFetcher is a RecordFetcher that can be asked one of its sources (the roots of the trust base) at a time. A source that serves a wrong
// chain is then skipped for the next one, instead of being asked first by every retry (#647).
type SourcedRecordFetcher interface {
	RecordFetcher
	// Sources is the number of sources; they are numbered 0..Sources()-1 in a fixed order.
	Sources() int
	// RecordsFromSource asks only the given source.
	RecordsFromSource(ctx context.Context, source int, from uint64, max int) ([]rootrecords.Record, error)
}

const prefixPage = 256

// prefixRotation numbers the fetches of this process: each one starts at another source, so a source that lies is not the first one asked every time.
var prefixRotation atomic.Uint64

// prefixTimeout bounds the whole fetch; prefixBackoff is the pause between attempts while no peer serves the records (the other roots
// restart together: a fetch that finds none up yet is repeated until one is, not given up on the first miss).
var (
	prefixTimeout = 30 * time.Second
	prefixBackoff = 500 * time.Millisecond
)

// SetRecordFetcher names where the missing prefix of the source log is fetched from when a checkpoint is installed.
func (x *BlockStore) SetRecordFetcher(f RecordFetcher) {
	x.lock.Lock()
	defer x.lock.Unlock()
	x.prefixSource = f
}

// recordFetcher carries the configured source into a replacement store after state recovery.
func (x *BlockStore) recordFetcher() RecordFetcher {
	x.lock.RLock()
	defer x.lock.RUnlock()
	return x.prefixSource
}

// ensureRetainedPrefix checks the installed checkpoint's source state (the length and tip of the log it commits) against the retained
// log before the successor consensus starts. A longer or equal retained log must carry the committed tip at the committed length; a
// shorter one is completed from the fetcher, each record verified link by link from the last retained one and the closed epochs
// authenticated by the checkpoint's state, and only a prefix that ends at exactly the committed tip is retained. A checkpoint whose
// cursor is valid but whose log is missing is not enough to start.
func (x *BlockStore) ensureRetainedPrefix(control *handoffstate.ControlState) error {
	return x.ensureRetainedPrefixCtx(context.Background(), control)
}

func (x *BlockStore) ensureRetainedPrefixCtx(parent context.Context, control *handoffstate.ControlState) error {
	if control == nil || len(control.Pos) == 0 {
		return nil
	}
	state, err := rootrecords.DecodeState(control.Pos)
	if err != nil {
		return fmt.Errorf("the checkpoint's source state: %w", err)
	}
	if state.Count == 0 {
		return nil
	}
	store, ok := x.storage.(RecordStore)
	if !ok {
		return ErrNoRecordStore
	}
	have, err := store.RecordCount()
	if err != nil {
		return err
	}
	if have >= state.Count {
		tip, err := store.Records(state.Count-1, 1)
		if err != nil || len(tip) != 1 || tip[0].ID != state.Tip {
			return errors.Join(ErrRecordPrefixConflict, err)
		}
		return nil
	}
	if x.prefixSource == nil {
		return fmt.Errorf("%w: %d of %d records retained", ErrRecordPrefixMissing, have, state.Count)
	}
	ctx, cancel := context.WithTimeout(parent, prefixTimeout)
	defer cancel()
	var prev *rootrecords.Record
	if have > 0 {
		last, err := store.Records(have-1, 1)
		if err != nil || len(last) != 1 {
			return errors.Join(ErrRecordPrefixConflict, err)
		}
		prev = &last[0]
	}
	if sourced, ok := x.prefixSource.(SourcedRecordFetcher); ok {
		staged, err := x.fetchFromSources(ctx, sourced, have, state, prev)
		if err != nil {
			return err
		}
		return store.AppendRecords(staged)
	}
	staged, err := collectPrefix(have, state, prev, func(next uint64, want int) ([]rootrecords.Record, error) {
		return x.fetchPage(ctx, next, want)
	})
	if err != nil {
		return err
	}
	return store.AppendRecords(staged)
}

// collectPrefix gathers and verifies the records from `have` to the checkpoint's tip, a page at a time through page. Each record is verified link by
// link from the last retained one, the closed epochs are authenticated by the checkpoint's state, and only a prefix that ends at exactly the
// committed tip is returned; nothing is written here.
func collectPrefix(have uint64, state rootrecords.State, prev *rootrecords.Record, page func(next uint64, want int) ([]rootrecords.Record, error)) ([]rootrecords.Record, error) {
	var staged []rootrecords.Record
	for next := have; next < state.Count; {
		want := min(state.Count-next, prefixPage)
		batch, err := page(next, int(want))
		if err != nil {
			return nil, errors.Join(ErrRecordPrefixMissing, err)
		}
		if uint64(len(batch)) > want {
			return nil, fmt.Errorf("%w: %d records for a request of %d", ErrRecordPrefixMissing, len(batch), want)
		}
		if err := rootrecords.VerifyAfter(prev, batch); err != nil {
			return nil, errors.Join(ErrRecordPrefixConflict, err)
		}
		for _, r := range batch {
			if err := closedEpochMatches(r, state); err != nil {
				return nil, err
			}
		}
		staged = append(staged, batch...)
		prev = &staged[len(staged)-1]
		next += uint64(len(batch))
	}
	if staged[len(staged)-1].ID != state.Tip {
		return nil, fmt.Errorf("%w: the fetched records end at another tip", ErrRecordPrefixConflict)
	}
	return staged, nil
}

// fetchFromSources takes the whole missing prefix from one source at a time, starting at a different source on every fetch. A source that fails,
// answers nothing or serves records that do not verify (wrong chain, wrong tip, wrong closed epoch, too many records) is skipped for the next one, and
// the sources are asked again after a pause until the bound; nothing it served is kept. The result is a verified prefix ending at the committed tip,
// or ErrRecordPrefixMissing (joined with what each source did, and with ErrRecordPrefixConflict when some source lied) at the bound.
func (x *BlockStore) fetchFromSources(ctx context.Context, f SourcedRecordFetcher, have uint64, state rootrecords.State, prev *rootrecords.Record) ([]rootrecords.Record, error) {
	start := prefixRotation.Add(1) - 1
	// The most recent outcome of each source, across passes; a refusal of its records is kept over a later failure, so that the bound
	// cannot hide that a source lied however far the pass in progress got.
	outcome := map[int]error{}
	for {
		n := f.Sources()
		for k := 0; k < n; k++ {
			if ctx.Err() != nil {
				break
			}
			source := int((start + uint64(k)) % uint64(n))
			staged, err := collectPrefix(have, state, prev, func(next uint64, want int) ([]rootrecords.Record, error) {
				batch, err := f.RecordsFromSource(ctx, source, next, want)
				if err == nil && len(batch) == 0 {
					err = errors.New("no records served")
				}
				return batch, err
			})
			if err == nil {
				return staged, nil
			}
			if old, lied := outcome[source]; lied && errors.Is(old, ErrRecordPrefixConflict) && !errors.Is(err, ErrRecordPrefixConflict) {
				continue
			}
			outcome[source] = fmt.Errorf("source %d: %w", source, err)
		}
		select {
		case <-ctx.Done():
			out := []error{ErrRecordPrefixMissing, ctx.Err()}
			for i := 0; i < n; i++ {
				if err, ok := outcome[i]; ok {
					out = append(out, err)
				}
			}
			return nil, errors.Join(out...)
		case <-time.After(prefixBackoff):
		}
	}
}

// fetchPage asks the fetcher for one page and repeats the ask, until the context ends, while it fails or serves nothing.
func (x *BlockStore) fetchPage(ctx context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	for {
		batch, err := x.prefixSource.Records(ctx, from, max)
		if err == nil && len(batch) > 0 {
			return batch, nil
		}
		if err == nil {
			err = errors.New("no records served")
		}
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("records from %d: %w", from, errors.Join(err, ctx.Err()))
		case <-time.After(prefixBackoff):
		}
	}
}

// EnsureRecordPrefix makes this root retain the source log that a recovery head commits, before the head replaces the root: a root that
// recovers from a state message has missed the records committed meanwhile, and the first commit past the head that carries one would
// otherwise find a gap. The head's control state is authenticated first (NewRootBlock binds it to the commit certificate; the state
// message verification does not), so a count or tip a peer chose drives neither a fetch nor a write. Nothing is written when the head is
// refused or the log cannot be completed; once it is completed the records stay, authentic, even if installing the head then fails.
func (x *BlockStore) EnsureRecordPrefix(ctx context.Context, head *abdrc.CommittedBlock) error {
	if head == nil {
		return nil
	}
	root, err := NewRootBlock(head, x.hash, x.orchestration, x.profile)
	if err != nil {
		return refusedBeforeWrite{err}
	}
	return x.ensureRetainedPrefixCtx(ctx, root.ShardState.Control)
}

// closedEpochMatches is the one field of a served Closure that its identifier does not cover: the epoch it closed, which the source
// state lists by H round.
func closedEpochMatches(r rootrecords.Record, state rootrecords.State) error {
	if r.Kind != rootrecords.KindClosure {
		return nil
	}
	if len(r.Data) < 64 {
		return fmt.Errorf("%w: closure %d is malformed", ErrRecordPrefixConflict, r.Index)
	}
	hRound := uint64(0)
	for _, b := range r.Data[56:64] {
		hRound = hRound<<8 | uint64(b)
	}
	epoch, ok := state.ClosedEpochOf(hRound)
	if !ok || epoch != r.ClosedEpoch {
		return fmt.Errorf("%w: closure %d names closed epoch %d, the checkpoint says %d (found %t)", ErrRecordPrefixConflict, r.Index, r.ClosedEpoch, epoch, ok)
	}
	return nil
}
