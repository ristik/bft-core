package configuredadmission

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// errBehindBase marks an execution client whose finalized block lies below the journal's retained base: the client lost what it had not
// saved (a SIGKILL of the execution client), while the frontier pruned the journal up to a block the archive holds. Neither is a conflict:
// the blocks in between are certified history in the archive, and recovery replays them (replayPrefix, bft-core#843).
var errBehindBase = errors.New("execution recovery: executor finalized block is below the retained base")

// errPrefixPaused marks a replay that stopped on the limits of one call after making progress.
var errPrefixPaused = errors.New("execution recovery: prefix replay paused at its call limit")

// replayPrefix brings an execution client whose finalized block f lies below the base of the journal chain c up to that base, from the
// archive: the certified blocks above f are fetched (the surviving finalized block is the join point, so a finalized block that the certified
// chain does not contain is proven by the walk and is a conflict), verified exactly as a fetched suffix is (verifyFetched: historical
// certificates, block binding, the client's Verify) and applied parent first. Nothing is written to the journal, whose floors and
// protections stay as they are; readiness stays off because the caller returns an error until the base is reached.
//
// Finality only advances: after each page the page's last block, certified and below the base, is committed, so a call that runs out of
// blocks, bytes or time leaves a client from which the next call resumes (ErrRecoveryUnavailable, never the terminal budget class).
func (r *ExecutionRecovery) replayPrefix(ctx context.Context, c recoveryChain, head, f shardnode.BlockRef) error {
	if r.FetchArchive == nil && r.ArchiveCatchUp == nil {
		return fmt.Errorf("%w: execution is at %d/%x, below the retained base %d/%x, and no archive is configured to replay the pruned history (a restored snapshot needs a compatible execution snapshot)", ErrRecoveryUnavailable, f.Number, f.Hash, c.base.Number, c.base.Hash)
	}
	if err := r.admitHead(ctx, head); err != nil {
		return err
	}
	if err := r.headIs(ctx, head); err != nil {
		return err
	}
	started := time.Now()
	if r.Log != nil {
		r.Log.InfoContext(ctx, "recovery: execution is below the retained base, replaying archived history",
			slog.Uint64("head", head.Number), slog.String("headHash", fmt.Sprintf("%x", head.Hash)), slog.Uint64("finalized", f.Number), slog.String("finalizedHash", fmt.Sprintf("%x", f.Hash)),
			slog.Uint64("base", c.base.Number), slog.String("baseHash", fmt.Sprintf("%x", c.base.Hash)), slog.Uint64("target", c.anchor.Number), slog.String("targetHash", fmt.Sprintf("%x", c.anchor.Hash)),
			slog.Uint64("replayStart", f.Number), slog.Int64("finalizedBelowHead", int64(head.Number)-int64(f.Number)), slog.Uint64("clientAccountingWindowHint", ClientAccountingWindowHint))
	}
	// What the client already holds above its finalized block: its canonical chain from the head down to f. A replay that starts at f needs the
	// parent accounting of f, which the client no longer has when the head is more than its window above f (bft-core#1502), but it needs only
	// the accounting of the head to import the block above the head. So the blocks the client holds are checked and not executed again.
	held, err := r.heldAbove(ctx, head, f)
	if err != nil {
		return err
	}
	l := r.limits()
	blocks, used, skipped := 0, int64(0), 0
	cur := f
	expHead, expFin := head, f // the pair the client has, as this replay left it
	forked := false            // the client's head is on a branch the certification did not take, above the common block `last`
	var releasePrefetch func()
	defer func() {
		if releasePrefetch != nil {
			releasePrefetch()
		}
	}()
	for cur.Number < c.base.Number {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%w: replaying archived history to height %d: %w", ErrRecoveryUnavailable, c.base.Number, err)
		}
		before := cur
		entries, source, err := r.prefixEntries(ctx, cur, c, started)
		if err != nil {
			return err
		}
		if r.Prefetch != nil {
			if releasePrefetch != nil {
				releasePrefetch() // the previous source's batch is done
			}
			releasePrefetch = r.Prefetch(ctx, entries)
		}
		fin, last := cur, cur
		pageHeld, pageImported := 0, false
		stop := ""
		for _, e := range entries {
			if err := ctx.Err(); err != nil {
				stop = err.Error()
				break
			}
			if blocks >= l.Blocks {
				stop = fmt.Sprintf("%d blocks replayed in one call", blocks)
				break
			}
			if err := checkEntryBounds(e); err != nil {
				return err
			}
			if used+int64(len(e.Block.Raw)) > l.Bytes && blocks > 0 {
				stop = fmt.Sprintf("%d bytes replayed in one call", used)
				break
			}
			if held != nil {
				ref, ok := held[e.Block.Number]
				if ok && equalRef(ref, shardnode.BlockRef{Number: e.Block.Number, Hash: e.Block.Hash, StateRoot: e.Block.StateRoot}) {
					if err := r.verifyHeld(ctx, last, e); err != nil {
						return err
					}
					last = ref
					skipped++
					pageHeld++
					blocks++
					used += int64(len(e.Block.Raw))
					continue
				}
				if ok {
					// The client's canonical block at this height is not the certified one: its head is on a branch the certification did not take.
					// Nothing more is skipped. The parent of this block, certified and held by the client at or above its finality, becomes its
					// head (read back exactly), and the head admitted is that parent, so that the import has its accounting.
					r.logSkipEnd(ctx, e.Block.Number, ref, e.Block)
					held = nil
					// If the common block still has accounting at the client (a shallow fork) the certified child is imported on it directly and
					// then selected with finality fixed, as before. Only when that import is answered SYNCING (and the binding was checked) is the head moved back.
					forked = !equalRef(expHead, last)
				}
			}
			b, _, err := r.verifyFetched(ctx, last, e)
			if err != nil && forked && errors.Is(err, errParentAccountingRefused) {
				if err := r.rewindForkedHead(ctx, expHead, expFin, last); err != nil {
					return err
				}
				expHead = last
				b, _, err = r.verifyFetched(ctx, last, e)
			}
			if err != nil {
				return err
			}
			forked = false
			next := shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}
			if err := r.pairWrite(ctx, expHead, expFin, next, fin, false); err != nil {
				return err
			}
			expHead, expFin = next, fin
			pageImported = true
			last = next
			blocks++
			used += int64(len(b.Raw))
		}
		if last.Number > cur.Number {
			// certified and covered by the archive, below the base: finality advances to the page's end and never retreats
			if pageHeld > 0 && !pageImported {
				// Commit would also make the older block the head: the head stays where the client has it, only its finality advances.
				if err := r.pairWrite(ctx, expHead, expFin, expHead, last, false); err != nil {
					return err
				}
				expFin = last
			} else {
				if err := r.pairWrite(ctx, expHead, expFin, last, last, true); err != nil {
					return err
				}
				expHead, expFin = last, last
			}
			cur = last
		}
		if stop != "" {
			return fmt.Errorf("%w: %w: replaying archived history from %s: at height %d of %d (%s)", ErrRecoveryUnavailable, errPrefixPaused, source, cur.Number, c.base.Number, stop)
		}
		if cur.Number == before.Number {
			// a source that returns nothing above where this iteration started would make the loop spin
			return fmt.Errorf("%w: the archive returned no history above %d/%x", ErrRecoveryUnavailable, cur.Number, cur.Hash)
		}
	}
	if !equalRef(cur, c.base) {
		return fmt.Errorf("%w: archived history ends at %d/%x, the retained base is %d/%x", ErrRecoveryConflict, cur.Number, cur.Hash, c.base.Number, c.base.Hash)
	}
	if r.ArchiveCatchUp != nil {
		r.ArchiveCatchUp.Drop()
	}
	if r.Log != nil {
		r.Log.InfoContext(ctx, "recovery: archived history replayed", slog.Uint64("finalized", cur.Number), slog.Int("blocks", blocks), slog.Int("heldNotExecuted", skipped), slog.Duration("took", time.Since(started)))
	}
	return nil
}

// prefixEntries returns the next verified stretch of certified history above cur towards the base: the whole stretch from the archive when
// one recovery can take it, else a page of the long catch-up's plan (#769). Its errors keep their class: missing history is
// ErrRecoveryUnavailable, a verified chain that does not contain cur is ErrRecoveryConflict.
func (r *ExecutionRecovery) prefixEntries(ctx context.Context, cur shardnode.BlockRef, c recoveryChain, started time.Time) ([]shardnode.JournalFetchEntry, string, error) {
	if r.FetchArchive != nil {
		entries, err := r.FetchArchive(ctx, cur, c.base.Hash)
		if err == nil {
			return entries, "the archive", nil
		}
		if r.ArchiveCatchUp == nil || !errors.Is(err, ErrRecoveryUnavailable) || errors.Is(err, shardnode.ErrCertifiedChainForksAnchor) {
			return nil, "", r.prefixError(cur, c.base, err)
		}
	}
	catchUp := r.ArchiveCatchUp
	if catchUp == nil {
		return nil, "", fmt.Errorf("%w: no archive source", ErrRecoveryUnavailable)
	}
	until := started.Add(r.limits().Deadline / 3)
	if deadline, ok := ctx.Deadline(); ok {
		until = started.Add(time.Until(deadline) / 3)
	}
	joined, walked, err := catchUp.Walk(ctx, cur, c.base.Hash, until)
	if err != nil {
		return nil, "", r.prefixError(cur, c.base, err)
	}
	if !joined {
		return nil, "", fmt.Errorf("%w: walking the archive back from the retained base %d/%x towards %d/%x: %d blocks walked", ErrRecoveryUnavailable, c.base.Number, c.base.Hash, cur.Number, cur.Hash, walked)
	}
	entries, _, err := catchUp.Page(ctx, cur, r.catchUpPageSize())
	if err != nil || len(entries) == 0 {
		catchUp.Drop()
		return nil, "", r.prefixError(cur, c.base, errors.Join(err, errors.New("empty page")))
	}
	return withinBytes(entries, r.limits().Bytes), "the archive catch-up plan", nil
}

// prefixError classifies an archive failure while replaying the prefix: the walk of a verified chain that passes the surviving finalized
// block's height without containing it proves a conflict; everything else is history that is not available (yet), kept with its cause.
func (r *ExecutionRecovery) prefixError(cur, base shardnode.BlockRef, err error) error {
	switch {
	case errors.Is(err, shardnode.ErrCertifiedChainForksAnchor):
		return fmt.Errorf("%w: the executor's finalized %d/%x is not on the certified chain to the retained base %d/%x: %w", ErrRecoveryConflict, cur.Number, cur.Hash, base.Number, base.Hash, err)
	case errors.Is(err, ErrRecoveryConflict):
		return err
	}
	return fmt.Errorf("%w: archived history above %d/%x towards the retained base %d/%x: %w", ErrRecoveryUnavailable, cur.Number, cur.Hash, base.Number, base.Hash, err)
}

// admitHead has the restarted execution client's canonical head admitted from this node's own verification before anything is imported on
// it: a client that restarted holds tokens it restored from disk but has not admitted, and refuses every import (SYNCING, "parent accounting
// token is not retained") until the node does this; the shard node did it only at its own start, so a client that restarted alone stayed stuck
// (bft-core#843, a ureth-only kill). It is not skipped for a head this coordinator moved the client to: a client killed after saving exactly
// that head restarts unadmitted at it, and nothing here can tell that from a client that did not restart. The admission is a few reads, once
// per replay. Executors with no paired execution client are not asked. A failure leaves signing off and retries: the cause is kept.
func (r *ExecutionRecovery) admitHead(ctx context.Context, head shardnode.BlockRef) error {
	a, ok := r.Executor.(HeadAdmitter)
	if !ok || !a.PairEnabled() || head.Number == 0 {
		return nil
	}
	if err := a.AdmitHead(ctx); err != nil {
		return fmt.Errorf("%w: restart admission of the execution client's head %d/%x: %w", ErrRecoveryUnavailable, head.Number, head.Hash, err)
	}
	if r.Log != nil {
		// The adapter admits the client's latest block, whatever the argument is: log both, because the argument is where the replay stands
		// (bft-core#1502: "head admitted 3465" while the client's head, and the block that was admitted, was 3505).
		attrs := []any{slog.Uint64("head", head.Number), slog.String("headHash", fmt.Sprintf("%x", head.Hash))}
		if cur, err := r.Executor.Head(ctx); err == nil {
			attrs = append(attrs, slog.Uint64("clientLatest", cur.Number), slog.String("clientLatestHash", fmt.Sprintf("%x", cur.Hash)), slog.Bool("admittedIsArgument", equalRef(cur, head)))
		}
		r.Log.InfoContext(ctx, "recovery: execution client's head admitted", attrs...)
	}
	return nil
}

// heldWalkPerCall bounds the header reads of one recovery call; heldWalkMax bounds the distance that is walked at all. A walk that does not
// finish in one call is kept (r.walk) and goes on in the next one, as long as the head and the finalized block are the same: bounded work with
// durable progress, instead of silently starting the replay at the finalized block, which is where the client cannot import (bft-core#1502).
const (
	heldWalkPerCall = 2048
	heldWalkMax     = 1 << 20
)

type heldWalk struct {
	head, f shardnode.BlockRef
	cur     shardnode.BlockRef
	refs    map[uint64]shardnode.BlockRef
}

// heldAbove returns the client's canonical blocks above its finalized block f, by height, walked from its head by parent links. It is empty
// when the head is not above f. The finalized block must be on the walk: the client's finalized block is always an ancestor of its head, and a
// client that says otherwise is not recovered from here (ErrRecoveryIdentity).
func (r *ExecutionRecovery) heldAbove(ctx context.Context, head, f shardnode.BlockRef) (map[uint64]shardnode.BlockRef, error) {
	if head.Number <= f.Number {
		return map[uint64]shardnode.BlockRef{}, nil
	}
	if head.Number-f.Number > heldWalkMax {
		return nil, fmt.Errorf("%w: the execution client's head %d is %d blocks above its finalized block %d: too far to check automatically, its state has to be restored or resynchronized", ErrRecoveryUnavailable, head.Number, head.Number-f.Number, f.Number)
	}
	r.walkMu.Lock()
	defer r.walkMu.Unlock()
	w := r.walk
	if w == nil || !equalRef(w.head, head) || !equalRef(w.f, f) {
		w = &heldWalk{head: head, f: f, cur: head, refs: make(map[uint64]shardnode.BlockRef)}
		r.walk = w
	}
	for steps := 0; w.cur.Number > f.Number; steps++ {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("%w: walking the execution client's chain: %w", ErrRecoveryUnavailable, err)
		}
		if steps >= r.perCallWalk() {
			return nil, fmt.Errorf("%w: walking the execution client's chain from its head %d down to its finalized block %d: at %d, continuing in the next call", ErrRecoveryUnavailable, head.Number, f.Number, w.cur.Number)
		}
		w.refs[w.cur.Number] = w.cur
		ref, parent, err := r.Executor.Header(ctx, w.cur.Hash)
		if err != nil {
			return nil, fmt.Errorf("%w: missing executor header %x: %w", ErrRecoveryUnavailable, w.cur.Hash, err)
		}
		if !equalRef(ref, w.cur) {
			r.walk = nil
			return nil, fmt.Errorf("%w: executor header identity changed at %x", ErrRecoveryIdentity, w.cur.Hash)
		}
		next, _, err := r.Executor.Header(ctx, parent)
		if err != nil {
			return nil, fmt.Errorf("%w: missing executor parent header %x: %w", ErrRecoveryUnavailable, parent, err)
		}
		w.cur = next // the cursor moves only on success: a failed read leaves the walk where it was verified
	}
	r.walk = nil
	if !equalRef(w.cur, f) {
		return nil, fmt.Errorf("%w: the executor's finalized block %d/%x is not an ancestor of its head %d/%x", ErrRecoveryIdentity, f.Number, f.Hash, head.Number, head.Hash)
	}
	return w.refs, nil
}

func (r *ExecutionRecovery) logSkipEnd(ctx context.Context, number uint64, held shardnode.BlockRef, certified shardnode.Block) {
	if r.Log != nil {
		r.Log.WarnContext(ctx, "recovery: the execution client's canonical block is not the certified one, replaying from the last agreeing block",
			slog.Uint64("height", number), slog.String("clientHash", fmt.Sprintf("%x", held.Hash)), slog.String("certifiedHash", fmt.Sprintf("%x", certified.Hash)))
	}
}

// ClientAccountingWindowHint is how many blocks the execution client nominally keeps parent accounting for: its head and the 15 blocks below
// it (ureth ACCOUNTING_WINDOW, crates/unicity/payload/src/recovery.rs). It is a hint: which parent tokens are usable is the client's own
// business, and a genesis parent needs none.
const ClientAccountingWindowHint = 16

// prefixDiagEvery is the least time between two logged refusals of a prefix replay: the node loop retries every second.
const prefixDiagEvery = 30 * time.Second

// prefixRefused adds the numbers of a refused prefix replay to its error, so that the operator status (the recovery detail) and the log show
// where it started and why it did not go on. The heights are those sampled when the replay began: a refusal can come after the replay moved
// the client's head and finality, and then they are old. The window is a hint, the recovery target is what the journal certifies, not the latest
// observation. The error class is unchanged (%w); a terminal error keeps its text, so that the stop counter, which tells causes apart by text,
// does not count one cause twice. The log line is rate limited.
func (r *ExecutionRecovery) prefixRefused(ctx context.Context, c recoveryChain, head, f shardnode.BlockRef, err error) error {
	if errors.Is(err, errPrefixPaused) {
		return err // a page that ended on the call's limits, with progress made: not a refusal
	}
	distance := "n/a"
	outside := false
	if head.Number >= f.Number {
		below := head.Number - f.Number
		distance = fmt.Sprintf("%d", below)
		outside = below >= ClientAccountingWindowHint
	}
	if r.Log != nil {
		now := time.Now().UnixNano()
		if last := r.prefixDiagAt.Load(); now-last >= int64(prefixDiagEvery) && r.prefixDiagAt.CompareAndSwap(last, now) {
			r.Log.WarnContext(ctx, "recovery: the replay of archived history was refused",
				slog.Uint64("headAtStart", head.Number), slog.Uint64("finalizedAtStart", f.Number), slog.String("finalizedBelowHeadAtStart", distance),
				slog.Uint64("clientAccountingWindowHint", ClientAccountingWindowHint), slog.Bool("startOutsideWindowHint", outside),
				slog.Uint64("journalBase", c.base.Number), slog.Uint64("recoveryTarget", c.anchor.Number), slog.Any("error", err))
		}
	}
	if r.Terminal(err) {
		return err
	}
	return fmt.Errorf("%w (sampled at the start of the replay: client head %d, finalized %d, %s below the head, window hint %d; journal base %d, recovery target %d)",
		err, head.Number, f.Number, distance, ClientAccountingWindowHint, c.base.Number, c.anchor.Number)
}

// headIs reads the client's head back after an admission, which covers the client's latest block whatever the argument was: it has to be the
// block the replay was planned from.
func (r *ExecutionRecovery) headIs(ctx context.Context, want shardnode.BlockRef) error {
	now, err := r.Executor.Head(ctx)
	if err != nil {
		return fmt.Errorf("%w: executor head RPC after admission: %w", ErrRecoveryUnavailable, err)
	}
	if !equalRef(now, want) {
		return fmt.Errorf("%w: the execution client's head changed from %d/%x to %d/%x during its admission", ErrRecoveryUnavailable, want.Number, want.Hash, now.Number, now.Hash)
	}
	return nil
}

// admitExact admits the client's head, which must be ref.
func (r *ExecutionRecovery) admitExact(ctx context.Context, ref shardnode.BlockRef) error {
	if err := r.admitHead(ctx, ref); err != nil {
		return err
	}
	return r.headIs(ctx, ref)
}

func (r *ExecutionRecovery) perCallWalk() int {
	if r.walkLimitForTest > 0 {
		return r.walkLimitForTest
	}
	return heldWalkPerCall
}

// rewindForkedHead moves the client's head from a branch the certification did not take back to the common certified block, which has to be at or
// above its finality, and admits it. The client may answer VALID for an ancestor and keep its head: the read-back then fails and recovery says that
// the client has to be restored, instead of trying the same again. The advice is a report: the caller retries on its next call, and an ignored
// write may be tried again then.
func (r *ExecutionRecovery) rewindForkedHead(ctx context.Context, expHead, expFin, common shardnode.BlockRef) error {
	if common.Number < expFin.Number {
		return fmt.Errorf("%w: the client's head %d/%x is on a branch the certification did not take and its common block %d is below its finalized block %d: the client has to be restored", ErrRecoveryConflict, expHead.Number, expHead.Hash, common.Number, expFin.Number)
	}
	if err := r.pairWrite(ctx, expHead, expFin, common, expFin, false); err != nil {
		if errors.Is(err, errWriteIgnored) {
			// the client answered VALID for the ancestor and a complete read-back shows its old head and finality: it does not rewind
			return fmt.Errorf("%w: the client's head %d/%x is on a branch the certification did not take, its common block %d/%x was refused the import (SYNCING) and the client does not rewind to it (the client has to be restored): %w", ErrRecoveryUnavailable, expHead.Number, expHead.Hash, common.Number, common.Hash, err)
		}
		return err // drift, transport or read-back uncertainty: the plan is sampled again
	}
	return r.admitExact(ctx, common)
}
