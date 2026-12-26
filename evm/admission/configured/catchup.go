package configuredadmission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/rootrecords/feed"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ArchiveCatchUp is the archive side of a catch-up longer than one recovery (https://github.com/ristik/bft-core/issues/769). Production wires
// archivewiring.CatchUp: an ArchivePlan walked back through the archive replicas, and the frontier worker's Advance. Its errors are
// availability conditions to the coordinator: a page's data is judged by admitFetched, as any fetched suffix is.
type ArchiveCatchUp interface {
	// Walk continues the plan from after, or starts one from after up to top when there is none (top is used only then), until it
	// joins after or until passes. walked is how many blocks the plan holds.
	Walk(ctx context.Context, after shardnode.BlockRef, top []byte, until time.Time) (joined bool, walked int, err error)
	// Live reports whether a plan for after is in progress (walking from after, or joined and holding after): its top is fixed then.
	Live(after shardnode.BlockRef) bool
	// Page returns up to max verified entries of the joined plan above from, oldest first, and how many planned blocks lie above from.
	Page(ctx context.Context, from shardnode.BlockRef, max int) (entries []shardnode.JournalFetchEntry, above int, err error)
	// Drop forgets the plan; the next call starts another.
	Drop()
	// AdvanceFrontier covers and prunes up to max blocks above the frontier, under the frontier's unchanged rules.
	AdvanceFrontier(ctx context.Context, max int) error
	// AdvanceFrontierPage is the optional advance after an admitted page (bft-core#1481): at most max blocks, and it yields to a busy worker or
	// to a call that has no time left rather than waiting. Its errors are availability conditions, except a confirmed local journal error.
	AdvanceFrontierPage(ctx context.Context, max int) error
}

// catchUpPageSize is how many blocks one call admits: a quarter of the journal's candidate limit leaves room for the certificates
// that arrive meanwhile, and one page is never more than one recovery.
func (r *ExecutionRecovery) catchUpPageSize() int {
	return max(1, min(64, r.walkLimit()/4, r.limits().Blocks))
}

// catchUpPage advances a long catch-up by one page (#769): it finds the top of the gap (the oldest parent of the peers' journal tail,
// else the target this coordinator saw last, else the target), walks the archive back to the retained anchor within a third of the
// call's time, then admits the next page through admitFetched and finalizes it. When the journal has no room for a page, the call
// first advances the frontier (the worker's passes do so too) and waits while it cannot. A call that made progress still returns ErrRecoveryUnavailable naming the height, unless its page reached
// the target: the next authenticated certificate continues it. advance is the caller's admission mode: a restarted node has usually
// retained the newest certificate already (its admission does so before it asks for the gap), and then the pages backfill the chain
// behind it (acquireMissing) instead of advancing progress.
func (r *ExecutionRecovery) catchUpPage(ctx context.Context, after shardnode.BlockRef, target []byte, expected *types.UnicityCertificate, advance bool) (err error) {
	started := time.Now()
	defer func() {
		// Out of time: what this call admitted is durable journal state and the next call resumes from it.
		if err != nil && !errors.Is(err, ErrRecoveryUnavailable) && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)) {
			err = fmt.Errorf("%w: archive catch-up call ran out of time after %s: %w", ErrRecoveryUnavailable, time.Since(started).Round(time.Millisecond), err)
		}
	}()
	catchUp := r.ArchiveCatchUp
	page := r.catchUpPageSize()
	var top []byte
	var source peer.ID // the provider whose tail named top; empty for a certified target
	if !catchUp.Live(after) {
		top, source = r.catchUpTop(ctx, after, target, expected)
	}
	if len(target) == 32 && !bytes.Equal(target, r.catchUpSeen) {
		defer func() { r.catchUpPrev, r.catchUpSeen = r.catchUpSeen, bytes.Clone(target) }()
	}
	// a third of the call walks; the rest admits, finalizes and advances the frontier
	until := started.Add(r.limits().Deadline / 3)
	if deadline, ok := ctx.Deadline(); ok {
		until = started.Add(time.Until(deadline) / 3)
	}
	joined, walked, err := catchUp.Walk(ctx, after, top, until)
	if err != nil {
		if source != "" && walked == 0 {
			// rev2 B2: a peer's tail is only its claim. A provider whose top the archive does not have is not asked for a while, so
			// that one faulty peer first in the provider order cannot hold the catch-up with fabricated tails, however often it varies them.
			r.catchUpRefuseProvider(source)
		}
		if source == "" && walked == 0 {
			// An earlier certified target the walk could not start from (most often one the catch-up has passed since: its chain runs
			// below the anchor) is not tried again; the staging joiner of bft-core#1071 lost a minute to one.
			r.catchUpForget(top)
		}
		return r.catchUpWaiting(ctx, target, "walking the archive", err)
	}
	if !joined {
		r.catchUpProgress(ctx, "archive catch-up: walking back", after.Number, walked, started)
		return fmt.Errorf("%w: catching up from the archive: %d blocks walked back towards height %d", ErrRecoveryUnavailable, walked, after.Number)
	}
	frontierWait, err := r.catchUpRoomFor(ctx, page, target)
	if err != nil {
		return err
	}
	entries, above, err := catchUp.Page(ctx, after, page)
	if err != nil || len(entries) == 0 {
		catchUp.Drop()
		return r.catchUpWaiting(ctx, target, "reading the planned page", errors.Join(err, errors.New("empty page")))
	}
	entries = withinBytes(entries, r.limits().Bytes)
	pageEntries := entries
	entries, err = r.fitJournalBytes(entries, target)
	if err != nil {
		if !keepsPlan(ctx, err) {
			catchUp.Drop()
		}
		return err
	}
	if len(entries) == 0 {
		// The journal has no byte room for even the first block of the page:
		// ask the frontier to free covered history, then try once more.
		if r.ArchiveCatchUp != nil {
			if advanceErr := r.ArchiveCatchUp.AdvanceFrontier(ctx, page); advanceErr != nil {
				return r.catchUpWaiting(ctx, target, "waiting for journal bytes", advanceErr)
			}
		}
		entries, err = r.fitJournalBytes(pageEntries, target)
		if err != nil {
			if !keepsPlan(ctx, err) {
				catchUp.Drop()
			}
			return err
		}
	}
	if len(entries) == 0 {
		return r.catchUpWaiting(ctx, target, "waiting for journal bytes", errors.New("the journal has no room for a page block"))
	}
	last := entries[len(entries)-1].Block
	if prefetch, ok := catchUp.(interface {
		PrefetchPage(context.Context, shardnode.BlockRef, int)
	}); ok && above > len(entries) {
		prefetch.PrefetchPage(ctx, shardnode.BlockRef{Number: last.Number, Hash: last.Hash, StateRoot: last.StateRoot}, page)
	}
	if err := r.admitFetched(ctx, after, last.Hash, entries, advance, "archive_catchup"); err != nil {
		// Any admitted prefix is durable. Keeping the plan avoids walking the archive again when the call ends or when verification is
		// waiting for the root log. A refusal of the data still drops the plan.
		if !keepsPlan(ctx, err) {
			catchUp.Drop()
		}
		return err
	}
	image, err := r.Store.LoadJournal(ctx, r.Context, r.JournalLimits)
	if err != nil {
		return fmt.Errorf("%w: verifying journal: %w", ErrRecoveryUnavailable, err)
	}
	c, ok := r.retainedChain(image)
	if !ok {
		return fmt.Errorf("%w: no retained certified chain after the page at %d", ErrRecoveryUnavailable, last.Number)
	}
	if _, err := r.recoverChain(ctx, c, false); err != nil {
		return err
	}
	// The frontier covers this page now (bft-core#1480), under its own rules and no more than the page: a block it cannot cover yet stays in
	// the journal and the worker's passes continue. Left to those passes (4 blocks every 2 s, 16 when the journal is more than half full) the
	// journal filled with the gap, and every full journal load, a cost proportional to what it holds, then cost more than the page it followed.
	// A frontier that has to wait (replica copies, stale work, the archive's binding, a busy worker) is not a catch-up error; a confirmed local
	// journal error (an untrusted or out-of-bounds durable record) keeps its class, the page staying admitted.
	if err := catchUp.AdvanceFrontierPage(ctx, len(entries)); err != nil {
		if confirmedLocalJournalError(err) {
			return fmt.Errorf("archive catch-up: frontier after the page at %d: %w", last.Number, err)
		}
		if r.Log != nil {
			r.Log.DebugContext(ctx, "archive catch-up: the frontier did not cover the page", slog.String("cause", err.Error()))
		}
	}
	left := above - len(entries)
	if left == 0 {
		catchUp.Drop()
	}
	r.catchUpProgress(ctx, "archive catch-up: page admitted", last.Number, left, started, slog.Duration("frontierWait", frontierWait))
	if bytes.Equal(last.Hash, target) {
		return nil
	}
	return fmt.Errorf("%w: catching up from the archive: at height %d, %d planned blocks above", ErrRecoveryUnavailable, last.Number, left)
}

// keepsPlan retains the archive walk when the call ends or the authenticated root log is unavailable. A proven refusal takes precedence.
func keepsPlan(ctx context.Context, err error) bool {
	if errors.Is(err, ErrRecoveryInvalid) || errors.Is(err, ErrRecoveryConflict) || errors.Is(err, ErrRecoveryIdentity) {
		return false
	}
	return ctx.Err() != nil || (errors.Is(err, ErrRecoveryUnavailable) && errors.Is(err, recordsfeed.ErrUnavailable))
}

// catchUpTop is the block the archive walk starts from (rev2 R1): the newest blocks are in the peers' hot journals and not archived yet,
// so a peer's journal tail (a zero ancestor) names the parent of its oldest retained entry, which two replicas hold. A peer's tail is
// unauthenticated: a provider whose top failed the walk at its first record is not asked for a while (catchUpRefuseProvider), and the
// next provider is. Without a tail, a certified target from an earlier call (archived by now, most likely), else the target. source
// is the provider whose tail named the top, empty for a certified target.
func (r *ExecutionRecovery) catchUpTop(ctx context.Context, after shardnode.BlockRef, target []byte, expected *types.UnicityCertificate) (top []byte, source peer.ID) {
	req := shardnode.JournalFetchRequest{TargetHash: target, AfterHash: make([]byte, 32)}
	if len(target) == 0 && expected != nil {
		req.HeldRound = expected.GetRoundNumber()
		req.HeldIdentity, _ = expected.InputRecord.Bytes()
	}
	limits := r.TransportLimits
	if limits.MaxBlocks == 0 {
		limits = shardnode.DefaultJournalTransportLimits()
	}
	asked := 0
	for _, provider := range r.providerList() {
		if asked >= 4 || ctx.Err() != nil {
			break
		}
		if r.catchUpRefusing(provider) {
			continue
		}
		asked++
		var entries []shardnode.JournalFetchEntry
		var err error
		if r.fetch != nil {
			entries, err = r.fetch(ctx, provider, req)
		} else if r.Host != nil {
			entries, err = shardnode.RequestJournalEntries(ctx, r.Host, provider, req, limits)
		} else {
			break
		}
		if err != nil || len(entries) == 0 || len(target) == 32 && !bytes.Equal(entries[len(entries)-1].Block.Hash, target) {
			continue
		}
		linked := true
		for i := 1; i < len(entries); i++ {
			linked = linked && bytes.Equal(entries[i].Block.ParentHash, entries[i-1].Block.Hash) && entries[i].Block.Number == entries[i-1].Block.Number+1
		}
		oldest := entries[0].Block
		// Only a locator: the walk verifies every record it reaches from here and admission verifies the tail again later.
		if linked && len(oldest.ParentHash) == 32 && oldest.Number > after.Number+1 {
			return bytes.Clone(oldest.ParentHash), provider
		}
	}
	// Certified targets of earlier calls: the one before this target, else the one before that.
	for _, earlier := range [][]byte{r.catchUpSeen, r.catchUpPrev} {
		if len(earlier) == 32 && !bytes.Equal(earlier, target) && !bytes.Equal(earlier, after.Hash) {
			return bytes.Clone(earlier), ""
		}
	}
	return target, ""
}

// catchUpForget drops top from the earlier targets catchUpTop offers (the current target is always offered last).
func (r *ExecutionRecovery) catchUpForget(top []byte) {
	if len(top) != 32 {
		return
	}
	if bytes.Equal(r.catchUpSeen, top) {
		r.catchUpSeen = nil
	}
	if bytes.Equal(r.catchUpPrev, top) {
		r.catchUpPrev = nil
	}
}

// catchUpRefusedFor is how long a provider whose tail named a top the archive walk could not start from is not asked.
const catchUpRefusedFor = time.Minute

func (r *ExecutionRecovery) catchUpRefuseProvider(provider peer.ID) {
	if r.catchUpRefused == nil {
		r.catchUpRefused = make(map[peer.ID]time.Time) // bounded by the providers: one entry each
	}
	r.catchUpRefused[provider] = time.Now()
}

func (r *ExecutionRecovery) catchUpRefusing(provider peer.ID) bool {
	at, ok := r.catchUpRefused[provider]
	return ok && time.Since(at) < catchUpRefusedFor
}

// withinBytes cuts a page at the recovery's byte budget, keeping at least one entry: admitFetched refuses a longer suffix with the
// terminal ErrRecoveryBudget (rev2 B1), and one entry is at most configuredprogress.MaxCandidateBytes, under any valid budget.
func withinBytes(entries []shardnode.JournalFetchEntry, budget int64) []shardnode.JournalFetchEntry {
	var total int64
	for i, e := range entries {
		total += int64(len(e.Block.Raw))
		if total > budget && i > 0 {
			return entries[:i]
		}
	}
	return entries
}

// catchUpRoomFor makes room in the journal for n more blocks before a catch-up admits them (an archive page, or the last stretch from
// a peer or the archive): admitting more than the journal holds would stop at its bounds, and that stop is terminal. Without room it
// advances the frontier, which frees the journal only for blocks two replicas hold verified copies of; the frontier's errors (replica
// copies, local finality, a concurrent pass) are never a recovery class (rev2 R2), and the call waits. Without a catch-up wired,
// nothing changes.
func (r *ExecutionRecovery) catchUpRoomFor(ctx context.Context, n int, target []byte) (time.Duration, error) {
	if r.ArchiveCatchUp == nil {
		return 0, nil
	}
	if room, err := r.catchUpRoom(ctx, n); err != nil || room {
		return 0, err
	}
	started := time.Now()
	advanceErr := r.ArchiveCatchUp.AdvanceFrontier(ctx, n)
	wait := time.Since(started) // includes waiting for a worker pass that holds the frontier
	if advanceErr != nil {
		return wait, r.catchUpWaiting(ctx, target, "waiting for archive copies", advanceErr)
	}
	if room, err := r.catchUpRoom(ctx, n); err != nil {
		return wait, err
	} else if !room {
		return wait, r.catchUpWaiting(ctx, target, "waiting for archive copies", fmt.Errorf("the journal has no room for %d more blocks", n))
	}
	return wait, nil
}

// catchUpHeadroom is what a catch-up leaves free in the journal: the live follower retains each proposal before it verifies it, and a
// journal at its limit stops the node for good (ErrBounds is terminal). A catch-up that fills the journal exactly leaves the next live
// candidate no slot (bft-core#843: the rejoined node's journal was full the moment the catch-up ended and never signed again).
func (r *ExecutionRecovery) catchUpHeadroom() int { return max(2, r.walkLimit()/4) }

// catchUpRoom reports whether the journal can take n more candidates and certificates and still keep the catch-up's headroom. A stretch
// whose own length plus the headroom exceeds a limit is held to that limit alone, as before: waiting for room it can never have would
// stop the catch-up.
func (r *ExecutionRecovery) catchUpRoom(ctx context.Context, n int) (bool, error) {
	// A stall leaves dead same-height proposals and superseded repeat certificates in the journal below its bounds; this check refuses
	// before any insertion could evict them, and only the frontier frees anything else, which cannot pass the stall's height without the
	// blocks this catch-up is fetching (bft-core#1019). Free them against durable progress first.
	if _, _, err := r.Store.EvictSuperseded(ctx, r.Context, r.JournalLimits); err != nil {
		return false, fmt.Errorf("%w: freeing superseded journal history: %w", ErrRecoveryUnavailable, err)
	}
	image, err := r.Store.LoadJournal(ctx, r.Context, r.JournalLimits)
	if err != nil {
		return false, fmt.Errorf("%w: verifying journal: %w", ErrRecoveryUnavailable, err)
	}
	withHeadroom := func(limit int) int {
		if n+r.catchUpHeadroom() > limit {
			return n
		}
		return n + r.catchUpHeadroom()
	}
	if r.JournalLimits.Observations > 0 && len(image.Observations)+withHeadroom(r.JournalLimits.Observations) > r.JournalLimits.Observations {
		return false, nil
	}
	return len(image.Candidates)+withHeadroom(r.walkLimit()) <= r.walkLimit(), nil
}

// catchUpWaiting is an availability stop of the catch-up: never a terminal or data class, logged once a minute per target (they repeat
// on every certificate).
func (r *ExecutionRecovery) catchUpWaiting(ctx context.Context, target []byte, what string, cause error) error {
	if r.Log != nil && (!bytes.Equal(r.catchUpWarned, target) || time.Since(r.catchUpWarnedAt) >= time.Minute) {
		r.catchUpWarned, r.catchUpWarnedAt = bytes.Clone(target), time.Now()
		r.Log.WarnContext(ctx, "archive catch-up waiting", slog.String("step", what), slog.String("target", fmt.Sprintf("%x", target)), slog.String("cause", cause.Error()))
	}
	return fmt.Errorf("%w: archive catch-up %s: %v", ErrRecoveryUnavailable, what, cause)
}

func (r *ExecutionRecovery) catchUpProgress(ctx context.Context, msg string, height uint64, left int, started time.Time, extra ...slog.Attr) {
	if r.Log != nil {
		attrs := append([]slog.Attr{slog.Uint64("height", height), slog.Int("blocks", left), slog.Duration("took", time.Since(started))}, extra...)
		r.Log.LogAttrs(ctx, slog.LevelInfo, msg, attrs...)
	}
}
