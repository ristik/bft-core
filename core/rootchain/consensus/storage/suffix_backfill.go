package storage

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"go.etcd.io/bbolt"

	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

/*
Suffix backfill (PR 2 of the checkpoint voting design, "follow the suffix" and "bounded backfill").

A checkpoint follower advances by asking a root peer for its committed state. The peer's commit QC authenticates the head it names and every
block of the pending branch above it, and the recovery executes the head, so the follower's committed state is the peer's at every install.
What the message does not carry is the committed ancestry between the follower's last executed round and that head: a root prunes each
committed block at the next commit, so no peer retains the blocks a lagging follower was carried over, and no request in the root protocol
serves a round range. Those rounds are therefore not executed here.

The observer's duty does not need the blocks. It needs the one input a live root derives from every committed block: the observed EVM
shard's certified block at that root round, in commit order and with repeats (observationsOf). That input is what the archive's duty-input
object carries and what the observer's durable queue consumes. So a jump is closed the way a boundary is: by replaying the rounds it passed
over. The rounds are bounded on both sides by positions this root proves itself - the first is the round after the last block it executed, the
last is the head the jump installed - every round in between carries its own shard certificate, and the set may not skip one
(validateReplayInputs). Within that range a replay therefore cannot omit an observation or substitute one, which is what makes it a
reconstruction of the observer's history rather than a peer's assertion about it.

What this record is, and is not: it states that the observations of (Below, To] were reconstructed from a certified replay and staged in the
observer's queue, or retained or acknowledged by the checkpoint follower's held-back observer. CheckpointReplayGap still records the
rounds reached over unexecuted blocks, and ContiguousRound still stops at them. Only the observer's duty reads this record, to know that
the history it needs for those rounds was reconstructed.
*/
type SuffixReplay struct {
	_                 struct{} `cbor:",toarray"`
	BelowEpoch, Below uint64   // the position the replay starts after: the last round this root executed, or the one it reconstructed to
	ToEpoch, To       uint64   // the last position the replay covers: the head the jump installed, or the head of the install that continued it
	// Pending is a reconstructed run that does not yet join the one above: a gap deeper than one replay is reconstructed from the head down,
	// each chunk ending exactly at a position the chunk above proved committed (its first observation's certified parent), so every chunk is
	// judged against an authenticated end. Until it joins (Below, To] it is staged but not reachable: the observer's reach is the joined run.
	Pending *SuffixSegment `cbor:",omitempty"`
	// Tails are the outgoing tails of the old epochs a run crossed: each one the rounds after the position the run continued from (its
	// epoch's sealed snapshot S_e, or a position at or past it) up to the next epoch's anchor. The crossing run was judged against S_e from the
	// follower's verified activation, and that position was consumed or queued when the run was recorded, so the observer reaches the next
	// epoch only through it. A tail is reported as frozen once the observer's cursor has passed that position (ReplayStatus); until then it is
	// inside the gap, which keeps the duty backfilling.
	Tails []UnverifiedReplay `cbor:",omitempty"`

	// Local are disjoint runs of observations retained by normal local commits
	// while a previous gap is open. They are read from their own durable record.
	// Only runs joined to the main prefix are reachable by the observer.
	Local []SuffixSegment `cbor:"-" json:"-"`
}

// SuffixSegment is a reconstructed run (Below, To] that is not joined to the main one yet.
type SuffixSegment struct {
	_                 struct{} `cbor:",toarray"`
	BelowEpoch, Below uint64
	ToEpoch, To       uint64
}

// SuffixRange is a range of rounds to reconstruct, (BelowEpoch, Below] .. (ToEpoch, To], both ends inclusive at To: the observer's history
// for the rounds after Below, up to and including To.
type SuffixRange struct {
	BelowEpoch, Below uint64
	ToEpoch, To       uint64
}

var keySuffixReplay = []byte("checkpoint/suffix-replay")
var keyLocalObservationRuns = []byte("checkpoint/local-observation-runs")

// ErrSuffixReplay is the refusal of a reconstruction that does not name the range it covers.
var ErrSuffixReplay = errors.New("the suffix replay does not name the rounds it covers")

// recordSuffixReplayTx merges a staged replay into the store, in the transaction that stages its observations: a crash cannot leave the
// observations staged without the fact that they reconstruct the rounds a jump passed over, nor the record without them.
//
// Every staged run is judged against authenticated ends, so two runs that meet or overlap are runs of the one committed chain and join. A
// run that continues the main one at its end, or ends where it starts, extends it; one that does neither is the pending run, joined to the
// main one once the chunks below it reach it. A run that meets neither replaces the pending one: its chunks were staged, and staging them
// again is idempotent.
func recordSuffixReplayTx(meta metadataBucket, rec SuffixReplay) error {
	if !posBefore(rec.BelowEpoch, rec.Below, rec.ToEpoch, rec.To) {
		return fmt.Errorf("%w: (%d,%d)..(%d,%d) is not a range", ErrSuffixReplay, rec.BelowEpoch, rec.Below, rec.ToEpoch, rec.To)
	}
	prior, err := readSuffixReplay(meta)
	if err != nil {
		return err
	}
	if err := crossingAccountedTx(meta, prior, rec.Tails); err != nil {
		return err
	}
	run := SuffixSegment{BelowEpoch: rec.BelowEpoch, Below: rec.Below, ToEpoch: rec.ToEpoch, To: rec.To}
	var merged SuffixReplay
	switch {
	case prior == nil:
		merged = SuffixReplay{BelowEpoch: run.BelowEpoch, Below: run.Below, ToEpoch: run.ToEpoch, To: run.To}
	default:
		main := SuffixSegment{BelowEpoch: prior.BelowEpoch, Below: prior.Below, ToEpoch: prior.ToEpoch, To: prior.To}
		pending := prior.Pending
		if joined, ok := joinSegments(main, run); ok {
			main = joined
		} else if pending != nil {
			if joined, ok := joinSegments(*pending, run); ok {
				pending = &joined
			} else {
				pending = &run
			}
		} else {
			pending = &run
		}
		if pending != nil {
			if joined, ok := joinSegments(main, *pending); ok {
				main, pending = joined, nil
			}
		}
		merged = SuffixReplay{BelowEpoch: main.BelowEpoch, Below: main.Below, ToEpoch: main.ToEpoch, To: main.To, Pending: pending, Tails: prior.Tails}
	}
	for _, tail := range rec.Tails {
		if !slices.ContainsFunc(merged.Tails, func(t UnverifiedReplay) bool { return t.FromEpoch == tail.FromEpoch }) {
			merged.Tails = append(merged.Tails, tail)
		}
	}
	if prior != nil {
		joinLocalRuns(&merged, prior.Local)
	}
	raw, err := basetypes.Cbor.Marshal(merged)
	if err != nil {
		return err
	}
	return meta.Put(keySuffixReplay, raw)
}

// crossingAccountedTx refuses a run that crosses an epoch switch unless the observer has accounted for the position it continues from: the
// old epoch's sealed snapshot S_e (or a later position of that epoch the run continues from). Every legal block of the old epoch after S_e is
// an empty handoff-suffix block that repeats S_e's shard state, so its tail can be left out of the observer's history only when the observer
// sees S_e itself: the cursor stands at or past it (consumed), or an observation of exactly that position is queued (it is consumed before
// anything of the next epoch, which the queue orders after it). A crossing recorded before is accepted again, so restaging is idempotent after
// the observer has moved on. Anything else is refused, and the duty stays backfilling: the observer would otherwise enter the next epoch
// without having seen the end of the old one.
//
// "At or past" is position order, (epoch, round), as consumedCrossings reads it: a cursor in a later epoch passed S_e. That holds because the
// cursor only ever moves by acknowledging the queue in position order, and every queued position is a round this store executed, a round a
// judged reconstruction staged, or a jump's head, which the reach holds back until a reconstruction covers the rounds below it (the head and
// its gap record are one transaction). A position a jump passed over is never in the queue, and the cursor cannot pass it before the
// reconstruction that stages it. It does not hold for a store that was not started from a checkpoint, or whose gap names no epoch: neither
// is held back (observationReachTx), so its cursor may stand past rounds it never saw. There only the cursor's own epoch counts, as before
// (observerHeldBackTx).
func crossingAccountedTx(meta metadataBucket, prior *SuffixReplay, tails []UnverifiedReplay) error {
	if len(tails) == 0 {
		return nil
	}
	cur, err := readObservationCursor(meta)
	if err != nil {
		return err
	}
	held, err := observerHeldBackTx(meta)
	if err != nil {
		return err
	}
	var queued map[[2]uint64][32]byte
	for _, tail := range tails {
		if tail.FromRound == 0 || tail.FromEpoch != tail.ToEpoch {
			return fmt.Errorf("%w: the tail (%d,%d)..(%d,%d) names no position it follows", ErrSuffixReplay,
				tail.FromEpoch, tail.FromRound, tail.ToEpoch, tail.ToRound)
		}
		after := tail.FromRound - 1
		if prior != nil && slices.Contains(prior.Tails, tail) {
			continue
		}
		if cur.Set && cur.ID.Epoch == tail.FromEpoch && cur.ID.Round >= after {
			continue
		}
		if cur.Set && held && posBefore(tail.FromEpoch, after, cur.ID.Epoch, cur.ID.Round) {
			continue // consumed on the way into a later epoch
		}
		if queued == nil {
			if queued, err = queuedObservationPositions(meta); err != nil {
				return err
			}
		}
		if _, ok := queued[[2]uint64{tail.FromEpoch, after}]; ok {
			continue
		}
		return fmt.Errorf("%w: the run enters epoch %d from (%d,%d), which the observer has neither consumed nor queued", ErrSuffixReplay,
			tail.FromEpoch+1, tail.FromEpoch, after)
	}
	return nil
}

// observerHeldBackTx reports whether this store's observer is held back over the rounds its jumps passed over (observationReachTx): a store
// started from a checkpoint that records a gap naming its epoch. Only there does a cursor position vouch for every position between the gap's
// start and the cursor. A store with no gap record stages no reconstruction, and it is answered as not held back, so nothing is assumed of it.
func observerHeldBackTx(meta metadataBucket) (bool, error) {
	if meta.Get(checkpointEntryKey) == nil {
		return false, nil
	}
	tx := meta.Tx()
	safety := tx.Bucket(bucketSafety)
	if safety == nil {
		return false, nil
	}
	raw := safety.Get(replayPositionKey)
	if raw == nil {
		return false, nil
	}
	gap, err := decodeReplayGap(raw)
	if err != nil {
		return false, err
	}
	return gap != nil && gap.BelowEpoch != 0, nil
}

// posBefore reports whether position (ae, ar) is strictly before (be, br).
func posBefore(ae, ar, be, br uint64) bool {
	return ae < be || (ae == be && ar < br)
}

// joinSegments joins two runs that meet or overlap: (a.Below, a.To] and (b.Below, b.To] with neither starting past the other's end.
func joinSegments(a, b SuffixSegment) (SuffixSegment, bool) {
	if posBefore(a.ToEpoch, a.To, b.BelowEpoch, b.Below) || posBefore(b.ToEpoch, b.To, a.BelowEpoch, a.Below) {
		return SuffixSegment{}, false
	}
	out := a
	if posBefore(b.BelowEpoch, b.Below, out.BelowEpoch, out.Below) {
		out.BelowEpoch, out.Below = b.BelowEpoch, b.Below
	}
	if posBefore(out.ToEpoch, out.To, b.ToEpoch, b.To) {
		out.ToEpoch, out.To = b.ToEpoch, b.To
	}
	return out, true
}

// OwedReplay names the range this store still owes the observer: from the round after the reconstruction covers, or after the round the gap
// starts at when no reconstruction continues it, up to the head an install is about to commit. gapEpoch is the epoch gap.Below was committed
// in, which the caller resolves (a gap recorded before it named the epoch has it only in the observer's cursor); zero means the start of the
// range cannot be named and nothing is owed, rather than guessed.
//
// The range is decided from the reconstruction and the authenticated observation prefix, never from the last installed round: a failed attempt leaves the record where it was, so the
// next install retries the whole range still owed instead of skipping the rounds the failure left behind. A gap nothing has reconstructed is
// owed in full on every install, whether a jump or a head one round above the last installed one is what hands it over, because the rounds
// between the gap and the head are the observer's history either way. A round installed one at a time above what a reconstruction covers is
// owed again for the same reason.
func OwedReplay(replay *SuffixReplay, gap *CheckpointReplayGap, gapEpoch, belowEpoch, below, headEpoch, headRound uint64) (SuffixRange, bool) {
	fromEpoch, from := belowEpoch, below+1
	switch {
	case replay != nil && (gap == nil || sameGapStart(replay, gap)):
		fromEpoch, from = replay.ToEpoch, replay.To+1
	case gap != nil:
		if gapEpoch == 0 {
			return SuffixRange{}, false
		}
		fromEpoch, from = gapEpoch, gap.Below+1
	case headRound <= below+1:
		// No gap and an adjacent install: the round it installs is executed here, so nothing is owed.
		return SuffixRange{}, false
	}
	if headEpoch < fromEpoch || (headEpoch == fromEpoch && headRound < from) {
		return SuffixRange{}, false
	}
	return SuffixRange{BelowEpoch: fromEpoch, Below: from - 1, ToEpoch: headEpoch, To: headRound}, true
}

// sameGapStart reports whether a reconstruction continues from the gap's own start: the same position, epoch and round. The round alone does
// not name it - two epochs' rounds overlap when an old epoch's sealed end lies at or past the next epoch's anchor round. A gap recorded before
// it named its epoch is compared by round.
func sameGapStart(replay *SuffixReplay, gap *CheckpointReplayGap) bool {
	return replay.Below == gap.Below && (gap.BelowEpoch == 0 || replay.BelowEpoch == gap.BelowEpoch)
}

func readSuffixReplay(meta metadataBucket) (*SuffixReplay, error) {
	raw := meta.Get(keySuffixReplay)
	var out SuffixReplay
	if raw != nil {
		if err := basetypes.Cbor.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("reading the suffix replay: %w", err)
		}
	}
	local, err := readLocalRuns(meta)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		if len(local) == 0 {
			return nil, nil
		}
		// With no reconstruction, the only covered position is the one
		// before the first jump. Local runs above it remain disjoint.
		held, err := observerHeldBackTx(meta)
		if err != nil || !held {
			return nil, err
		}
		gap, err := decodeReplayGap(meta.Tx().Bucket(bucketSafety).Get(replayPositionKey))
		if err != nil {
			return nil, err
		}
		out.BelowEpoch, out.Below, out.ToEpoch, out.To = gap.BelowEpoch, gap.Below, gap.BelowEpoch, gap.Below
	}
	if err := extendReplayThroughCursor(meta, &out); err != nil {
		return nil, err
	}
	joinLocalRuns(&out, local)
	return &out, nil
}

// extendReplayThroughCursor accounts for the live history consumed after a gap was reconstructed.
// Only a checkpoint follower with a named gap has a queue that was held back at every unproved
// round. Its cursor can pass the replay's end only once the gap was covered, and then only by
// acknowledging the observations of subsequent commits in order. An ordinary root's cursor can
// pass an unresolved gap, so it is never evidence of this coverage. Likewise do not infer coverage
// for an unfinished import or an archive with an unproved range.
//
// The calculation also repairs a home written before this accounting was introduced: a subsequent
// jump can have extended the physical gap without extending the replay record, but it cannot have
// moved the held-back observer's already acknowledged cursor over the new hole.
func extendReplayThroughCursor(meta metadataBucket, replay *SuffixReplay) error {
	held, err := observerHeldBackTx(meta)
	if err != nil || !held {
		return err
	}
	if !replayFormatMarked(meta) || meta.Get(checkpointImportKey) != nil ||
		meta.Get(replayProofGapKey) != nil || meta.Get(keyUnverifiedReplay) != nil {
		return nil
	}
	gap, err := decodeReplayGap(meta.Tx().Bucket(bucketSafety).Get(replayPositionKey))
	if err != nil {
		return err
	}
	if gap.LastEpoch == 0 || !sameGapStart(replay, gap) {
		return nil
	}
	cursor, err := readObservationCursor(meta)
	if err != nil {
		return err
	}
	if !cursor.Set || cursor.ID.Epoch == 0 || !posBefore(replay.ToEpoch, replay.To, cursor.ID.Epoch, cursor.ID.Round) {
		return nil
	}
	replay.ToEpoch, replay.To = cursor.ID.Epoch, cursor.ID.Round
	if replay.Pending != nil {
		main := SuffixSegment{BelowEpoch: replay.BelowEpoch, Below: replay.Below, ToEpoch: replay.ToEpoch, To: replay.To}
		if joined, ok := joinSegments(main, *replay.Pending); ok {
			replay.ToEpoch, replay.To, replay.Pending = joined.ToEpoch, joined.To, nil
		}
	}
	return nil
}

// persistObservedReplayTx preserves the observer's proven progress in the same transaction
// as a new gap. Physical replay position and jump count remain independent of it.
func persistObservedReplayTx(meta metadataBucket) error {
	if meta == nil || meta.Get(checkpointEntryKey) == nil {
		return nil
	}
	replay, err := readSuffixReplay(meta)
	if err != nil || replay == nil {
		return err
	}
	if !posBefore(replay.BelowEpoch, replay.Below, replay.ToEpoch, replay.To) && replay.Pending == nil {
		return nil // no main or pending reconstruction to persist yet
	}
	raw, err := basetypes.Cbor.Marshal(replay)
	if err != nil {
		return err
	}
	if bytes.Equal(raw, meta.Get(keySuffixReplay)) {
		return nil
	}
	return meta.Put(keySuffixReplay, raw)
}

// readLocalRuns reads only records made in the normal root commit transaction.
// In particular, an install's carried head or a staged foreign replay cannot
// manufacture local execution coverage. The queue retains the inputs of these
// runs until they are acknowledged, at which point its held-back cursor can
// account for them instead.
func readLocalRuns(meta metadataBucket) ([]SuffixSegment, error) {
	raw := meta.Get(keyLocalObservationRuns)
	if raw == nil {
		return nil, nil
	}
	var runs []SuffixSegment
	if err := basetypes.Cbor.Unmarshal(raw, &runs); err != nil {
		return nil, fmt.Errorf("reading the local observation runs: %w", err)
	}
	for _, run := range runs {
		if run.BelowEpoch == 0 || run.ToEpoch != run.BelowEpoch || run.Below >= run.To {
			return nil, fmt.Errorf("%w: invalid local observation run %+v", ErrSuffixReplay, run)
		}
	}
	return runs, nil
}

// recordLocalRunsTx records the parent links of the observations actually
// retained by a normal commit. Skipped observations past the gated window
// remain owed. Only joins within an epoch are recorded here; an epoch crossing
// still needs the verified sealed snapshot and anchor.
func recordLocalRunsTx(meta metadataBucket, reach obsReach, obs []ObservationInput) error {
	held, err := observerHeldBackTx(meta)
	if err != nil || !held {
		return err
	}
	cursor, err := readObservationCursor(meta)
	if err != nil {
		return err
	}
	runs, err := readLocalRuns(meta)
	if err != nil {
		return err
	}
	runs = slices.DeleteFunc(runs, func(run SuffixSegment) bool {
		return cursor.Set && !posBefore(cursor.ID.Epoch, cursor.ID.Round, run.ToEpoch, run.To)
	})
	for _, o := range obs {
		if o.RootEpoch == 0 || o.ParentRound == 0 || o.ParentRound >= o.RootRound || reach.skips(o) ||
			cursor.Set && !posBefore(cursor.ID.Epoch, cursor.ID.Round, o.RootEpoch, o.RootRound) {
			continue
		}
		run := SuffixSegment{BelowEpoch: o.RootEpoch, Below: o.ParentRound, ToEpoch: o.RootEpoch, To: o.RootRound}
		if len(runs) > 0 {
			last := &runs[len(runs)-1]
			if joined, ok := joinSegments(*last, run); ok {
				*last = joined
				continue
			}
		}
		runs = append(runs, run)
	}
	prior := meta.Get(keyLocalObservationRuns)
	if len(runs) == 0 {
		if prior == nil {
			return nil
		}
		return meta.Delete(keyLocalObservationRuns)
	}
	raw, err := basetypes.Cbor.Marshal(runs)
	if err != nil {
		return err
	}
	if bytes.Equal(raw, prior) {
		return nil
	}
	return meta.Put(keyLocalObservationRuns, raw)
}

// joinLocalRuns attaches retained observations only where their authenticated
// parent position meets the reconstructed prefix or its pending run. The
// disjoint remainder can guide the backfill planner, but cannot open the gate.
func joinLocalRuns(replay *SuffixReplay, runs []SuffixSegment) {
	if len(runs) == 0 {
		return
	}
	main := SuffixSegment{BelowEpoch: replay.BelowEpoch, Below: replay.Below, ToEpoch: replay.ToEpoch, To: replay.To}
	local := slices.Clone(runs)
	for {
		joined := false
		local = slices.DeleteFunc(local, func(run SuffixSegment) bool {
			if merged, ok := joinSegments(main, run); ok {
				main, joined = merged, true
				return true
			}
			if replay.Pending != nil {
				if merged, ok := joinSegments(*replay.Pending, run); ok {
					replay.Pending, joined = &merged, true
					return true
				}
			}
			return false
		})
		if replay.Pending != nil {
			if merged, ok := joinSegments(main, *replay.Pending); ok {
				main, replay.Pending, joined = merged, nil, true
			}
		}
		if !joined {
			break
		}
	}
	replay.BelowEpoch, replay.Below, replay.ToEpoch, replay.To = main.BelowEpoch, main.Below, main.ToEpoch, main.To
	replay.Local = local
}

// DiscardSuffixRun drops one run of the record: the pending run, or the main one (the pending run, when there is one, takes its place). The
// observations stay staged: staging them again is idempotent, and only the claim that they reconstruct a run goes. A reconstruction does this
// with a run its plan cannot continue from, so that no recorded state blocks it for good; the observer's reach shrinks to what the record
// still covers, which only holds it back.
func (db BoltDB) DiscardSuffixRun(pending bool) error {
	return db.updateReplica(func(_ *bbolt.Tx, meta metadataBucket) error {
		rec, err := readSuffixReplay(meta)
		if err != nil || rec == nil {
			return err
		}
		switch {
		case pending:
			rec.Pending = nil
		case rec.Pending != nil:
			p := *rec.Pending
			rec.BelowEpoch, rec.Below, rec.ToEpoch, rec.To, rec.Pending = p.BelowEpoch, p.Below, p.ToEpoch, p.To, nil
		default:
			return meta.Delete(keySuffixReplay)
		}
		raw, err := basetypes.Cbor.Marshal(rec)
		if err != nil {
			return err
		}
		return meta.Put(keySuffixReplay, raw)
	})
}

// DiscardSuffixRun drops one run of the store's record, when the store keeps one.
func (x *BlockStore) DiscardSuffixRun(pending bool) error {
	store, ok := x.storage.(interface{ DiscardSuffixRun(bool) error })
	if !ok {
		return nil
	}
	return store.DiscardSuffixRun(pending)
}

// SuffixReplay reads the reconstruction this store staged, if it staged one.
func (db BoltDB) SuffixReplay() (*SuffixReplay, error) {
	var out *SuffixReplay
	err := db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return nil
		}
		var err error
		out, err = readSuffixReplay(meta)
		return err
	})
	return out, err
}

// SuffixReplay exposes the reconstruction of the store, when the store keeps one.
func (x *BlockStore) SuffixReplay() (*SuffixReplay, error) {
	store, ok := x.storage.(interface {
		SuffixReplay() (*SuffixReplay, error)
	})
	if !ok {
		return nil, nil
	}
	return store.SuffixReplay()
}

// SuffixBackfillStatus is the follower's progress at closing the rounds a QC jump passed over, in the terms the observer's duty reads:
// which rounds the jump left unexecuted, how many of them a certified replay covered, and how many the observer has consumed. The gap is
// closed for the duty only when every round of it has been consumed, and consumed here means acknowledged in order: the queue hands the
// observer one observation per committed round, oldest first, so a cursor inside the range is a range accounted for round by round.
//
// Every end is a position, an epoch with a round: the range can cross epoch switches, and two epochs' rounds are not ordered (an old epoch's
// sealed end can lie at or past the next epoch's anchor round), so a round alone says nothing about how far the range got.
type SuffixBackfillStatus struct {
	FromEpoch uint64 `json:"fromEpoch,omitempty"`
	From      uint64 `json:"fromRound"`
	ToEpoch   uint64 `json:"toEpoch,omitempty"`
	To        uint64 `json:"toRound"`
	// Replayed is the last position a certified replay staged; zero when nothing was reconstructed (no source could cover the range, or the
	// follower has not tried yet).
	ReplayedEpoch uint64 `json:"replayedEpoch,omitempty"`
	Replayed      uint64 `json:"replayedThrough,omitempty"`
	// Consumed is the last position of the range the observer has acknowledged. It never runs past Replayed: a head consumed without the
	// rounds below it is exactly the gap, not its reconstruction.
	ConsumedEpoch uint64 `json:"consumedEpoch,omitempty"`
	Consumed      uint64 `json:"consumedThrough,omitempty"`
	// State is "pending" (nothing replayed), "replayed" (staged, not fully consumed) or "complete" (every round consumed).
	State string `json:"state"`
	// CursorEpoch and CursorRound are the position the observer has acknowledged through, which may lie past the range: Consumed alone
	// cannot say that the observer already stands in a later epoch.
	CursorEpoch uint64 `json:"cursorEpoch,omitempty"`
	CursorRound uint64 `json:"cursorRound,omitempty"`
}

// Complete reports whether the rounds the jump passed over were reconstructed and consumed in full: the one condition under which the
// observer's history is whole again.
func (s *SuffixBackfillStatus) Complete() bool {
	return s != nil && s.To > 0 && s.Consumed > 0 && !posBefore(s.ConsumedEpoch, s.Consumed, s.ToEpoch, s.To)
}

// Next is the first round of the range the observer still owes, in ConsumedEpoch (or FromEpoch, when it consumed nothing of the range): the
// round after the position it consumed, or From.
func (s *SuffixBackfillStatus) Next() uint64 {
	if s == nil {
		return 0
	}
	if s.Consumed == 0 {
		return s.From
	}
	return s.Consumed + 1
}

// SuffixBackfill reports the rounds this store's QC jumps passed over and how far the reconstruction of them got. A store that never
// jumped has none, and a store that jumped and replayed nothing reports the gap with no progress: the duty that needs the history stays
// backfilling on the whole range.
func (x *BlockStore) SuffixBackfill() *SuffixBackfillStatus {
	gap := x.CheckpointReplayGap()
	if gap == nil {
		return nil
	}
	topEpoch, top := gap.top()
	fromEpoch := gap.BelowEpoch
	// A record written before it named the epoch it started in has both ends in one epoch it does not name: it is read by round, as it was
	// written (epoch() drops the epoch of every position compared with it).
	epochless := fromEpoch == 0
	epoch := func(e uint64) uint64 {
		if epochless {
			return 0
		}
		return e
	}
	// The range is the positions after Below through the top: one position when an anchor install owes only its sealed snapshot, which it
	// records although it is adjacent (the install queues no observation of it).
	if !posBefore(fromEpoch, gap.Below, epoch(topEpoch), top) {
		return nil
	}
	status := &SuffixBackfillStatus{FromEpoch: fromEpoch, From: gap.Below + 1, ToEpoch: epoch(topEpoch), To: top, State: "pending"}
	replay, err := x.SuffixReplay()
	if err != nil || replay == nil || !sameGapStart(replay, gap) {
		// No reconstruction, or one that starts somewhere else than the gap: the rounds between the first jump and that start were never
		// reconstructed, and no run of rounds above them accounts for them.
		return status
	}
	replayEpoch := epoch(replay.ToEpoch)
	status.ReplayedEpoch, status.Replayed = replayEpoch, replay.To
	if posBefore(status.ToEpoch, top, replayEpoch, replay.To) {
		status.ReplayedEpoch, status.Replayed = status.ToEpoch, top
	}
	if !posBefore(fromEpoch, gap.Below, status.ReplayedEpoch, status.Replayed) {
		status.ReplayedEpoch, status.Replayed = 0, 0
		return status
	}
	status.State = "replayed"
	cursor, err := x.ObservationCursor()
	if err != nil || !cursor.Set {
		return status
	}
	status.CursorEpoch, status.CursorRound = cursor.ID.Epoch, cursor.ID.Round
	// by position: the cursor at or past the record's end has consumed all of it, whatever epoch it stands in; inside the range it is how far
	// the observer got
	switch cursorEpoch := epoch(cursor.ID.Epoch); {
	case !posBefore(cursor.ID.Epoch, cursor.ID.Round, replay.ToEpoch, replay.To):
		status.ConsumedEpoch, status.Consumed = status.ReplayedEpoch, status.Replayed
	case posBefore(fromEpoch, gap.Below, cursorEpoch, cursor.ID.Round):
		status.ConsumedEpoch, status.Consumed = cursorEpoch, cursor.ID.Round
		if posBefore(status.ReplayedEpoch, status.Replayed, cursorEpoch, cursor.ID.Round) {
			status.ConsumedEpoch, status.Consumed = status.ReplayedEpoch, status.Replayed
		}
	}
	if status.Complete() {
		status.State = "complete"
	}
	return status
}

// ObservationCursor reports the last observation the observer acknowledged, without reading the queue.
func (x *BlockStore) ObservationCursor() (ObservationCursor, error) {
	pending, cursor, err := x.PendingObservations(0)
	if err != nil {
		return ObservationCursor{}, err
	}
	if len(pending) != 0 {
		return ObservationCursor{}, errors.New("the queue read more than the cursor")
	}
	return cursor, nil
}

// ObservedShard names the shard whose certified blocks this store queues and exports, when one is designated: the shard an observer's
// duty inputs belong to.
func (x *BlockStore) ObservedShard() (basetypes.PartitionShardID, bool) {
	key := x.observed.Load()
	if key == nil {
		return basetypes.PartitionShardID{}, false
	}
	return *key, true
}

// StageSuffixReplay stages the certified observations that reconstruct the rounds (below, to] a QC jump passed over, and the record that
// says so, in one transaction of the observer's queue.
func (x *BlockStore) StageSuffixReplay(belowEpoch, below, toEpoch, to uint64, in []ObservationInput) (int, error) {
	stager, ok := x.storage.(interface {
		StageSuffixReplay(belowEpoch, below, toEpoch, to uint64, in []ObservationInput) (int, error)
	})
	if !ok {
		return 0, ErrNoAtomicObservationCommit
	}
	return stager.StageSuffixReplay(belowEpoch, below, toEpoch, to, in)
}
