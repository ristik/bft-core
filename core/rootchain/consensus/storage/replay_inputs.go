package storage

import (
	"bytes"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// Historical duty replay (PR 2 of the checkpoint voting design). A checkpoint-started root inherits no observer memory: the VR observer and
// the custody reconciliation need every certified EVM block the boundary's parent chain committed, in commit order and with repeats, and the
// authenticated state at H does not carry them. The archive therefore carries a bounded set of them (the duty replay inputs), and the
// importer stages that set in the same durable queue the live observer consumes, ahead of the first live entry. The observer then sees the
// history exactly as an incumbent did. What the archive does not carry cannot be asserted by anyone: the backlog is reported by range, and
// voting stays closed on it.

// MaxReplayInputs bounds one staged replay: the deepest boundary an operator can backfill in one go. A longer history is reported as
// backfilling with the range still missing, never truncated silently.
const MaxReplayInputs = 4096

var (
	// ErrReplayBounds reports inputs that cannot be one bounded, ordered replay.
	ErrReplayBounds = errors.New("the duty replay inputs are out of bounds")
	// ErrReplayGap reports inputs that skip a committed round: an omitted middle observation would make the replay prove less than the
	// chain did, so it is refused rather than replayed. Committed rounds are not consecutive numbers (a round that ends by timeout commits
	// no block): the chain is the parent links, so a gap is an observation whose parent is not the previous one.
	ErrReplayGap = errors.New("the duty replay inputs skip a committed round")
	// ErrObservationPosition reports an observation whose root position (epoch, round, parent round, time) is not what the certificate of
	// its own root block certifies: the parent links of a set are judged only where a quorum signed them.
	ErrObservationPosition = errors.New("the observation's root position is not proven by its block's certificate")
	// ErrReplayApplied reports inputs that name a position the observer has already acknowledged or passed: replaying them would feed
	// the observer an observation out of commit order.
	ErrReplayApplied = errors.New("the duty replay inputs precede the acknowledged observation cursor")
)

var (
	// ErrObservationUnproven reports an observation no certificate proves: an archive that carries it cannot show it happened on the
	// committed chain.
	ErrObservationUnproven = errors.New("the observation carries no certificate that proves it")
	// ErrObservationProof reports an observation whose own certificate does not prove it.
	ErrObservationProof = errors.New("the observation's certificate does not prove it")
)

// ReplayInputs is the bounded set of historical observations an archive carries, in commit order with repeats, plus the position it reaches.
type ReplayInputs struct {
	_      struct{} `cbor:",toarray"`
	Epoch  uint64
	Round  uint64
	Inputs []ObservationInput
}

// Encode is the canonical encoding of a replay input set.
func (r ReplayInputs) Encode() ([]byte, error) { return basetypes.Cbor.Marshal(r) }

// maxObservationBytes bounds the encoded size of one observation with headroom over its widest form (two 32-byte hashes and seven
// integers, the shard certificate it carries - an input record, a technical record and a unicity certificate with its tree paths and
// quorum signatures - and the quorum certificate of its root block, with one signature per member of a large committee), so a set that
// cannot be bounded is refused before its CBOR is allocated: decoding an oversized object to count its elements would allocate what the
// bound exists to refuse.
const maxObservationBytes = 8 << 10

// The bound above is a set's (MaxReplayInputs observations, 32 MiB), not one observation's: an observation carries its root block's QC with
// one signature per signer, so a large committee's observations are larger than 8 KiB. observationOverhead and signerBytes estimate one
// observation with headroom (the shard certificate and paths, and per signer its identifier, signature and encoding), and ReplayChunkFor is
// how many observations of a committee of that size fit the set bound: the live reconstruction asks for no more per export, so a large
// committee pages in smaller chunks instead of failing on the bound. An archive's object is bounded the same way by its importer.
const (
	observationOverhead = 2 << 10
	signerBytes         = 160
)

// ReplayChunkFor is how many observations one replay set may carry when the root committee has signers members: MaxReplayInputs, or fewer
// when that many would not fit the set's byte bound.
func ReplayChunkFor(signers int) int {
	per := observationOverhead + signerBytes*max(signers, 1)
	return max(1, min(MaxReplayInputs, MaxReplayInputs*maxObservationBytes/per))
}

// DecodeReplayInputs decodes and validates a replay input set.
func DecodeReplayInputs(raw []byte) (ReplayInputs, error) {
	var r ReplayInputs
	if len(raw) > MaxReplayInputs*maxObservationBytes {
		return r, fmt.Errorf("%w: %d bytes are more than %d observations of %d bytes", ErrReplayBounds, len(raw), MaxReplayInputs, maxObservationBytes)
	}
	if err := basetypes.Cbor.Unmarshal(raw, &r); err != nil {
		return r, fmt.Errorf("%w: %v", ErrReplayBounds, err)
	}
	if err := r.Validate(); err != nil {
		return r, err
	}
	return r, nil
}

// Unproven counts the observations the set carries without a shard certificate. They are not refused: an archive may hand over a range it
// cannot prove, and the importer reports that range instead of staging it. The count is what tells an operator that the export will not
// replay that part of the history.
func (r ReplayInputs) Unproven() int {
	unproven := 0
	for _, o := range r.Inputs {
		if o.Proof == nil {
			unproven++
		}
	}
	return unproven
}

// Validate is the set's own check: a bounded, ordered, gapless run of certified observations whose last entry is the position the set
// names. An exported set is validated the same way as an imported one, so an export that the importer would refuse fails at the source.
func (r ReplayInputs) Validate() error {
	if err := validateReplayInputs(r.Inputs); err != nil {
		return err
	}
	last := r.Inputs[len(r.Inputs)-1]
	if r.Epoch != last.RootEpoch || r.Round != last.RootRound {
		return fmt.Errorf("%w: the set names (%d,%d), its last input (%d,%d)", ErrReplayBounds, r.Epoch, r.Round, last.RootEpoch, last.RootRound)
	}
	return nil
}

// validateReplayInputs requires a bounded set of complete observations, strictly ordered by (epoch, round) and contiguous within an epoch:
// each observation's parent round is the previous observation's round, as the observer's own run requires (schedule.Observer: a run is
// unbroken only while each block is the child of the previously observed one). A gap is the one thing a replay may not do: it would let a
// missing observation pass as replayed. Rounds that ended by timeout commit no block and are skipped by the parent links, never by the
// set. This is the set's own consistency; that the links are the chain's is JudgeReplayRange's, from each block's certificate.
func validateReplayInputs(in []ObservationInput) error {
	if len(in) == 0 {
		return fmt.Errorf("%w: no inputs", ErrReplayBounds)
	}
	if len(in) > MaxReplayInputs {
		return fmt.Errorf("%w: %d inputs are more than the %d one replay stages", ErrReplayBounds, len(in), MaxReplayInputs)
	}
	states := make(map[[32]byte][32]byte, len(in))
	proofs := make(map[[32]byte]*ObservationProof, len(in))
	for i, o := range in {
		if o.RootEpoch == 0 || o.BlockHash == ([32]byte{}) || o.StateRoot == ([32]byte{}) {
			return fmt.Errorf("%w: input %d does not name a certified block", ErrReplayBounds, i)
		}
		// One EVM block may appear at two root positions (two boundaries can freeze the same block), but it always carries the same
		// certified state: a second state root for one block is a substitution, not a repeat.
		if seen, ok := states[o.BlockHash]; ok && seen != o.StateRoot {
			return fmt.Errorf("%w: block %x carries state root %x and %x", ErrReplayBounds, o.BlockHash, seen, o.StateRoot)
		}
		states[o.BlockHash] = o.StateRoot
		if o.ParentRound >= o.RootRound {
			return fmt.Errorf("%w: (%d,%d) names parent round %d", ErrReplayBounds, o.RootEpoch, o.RootRound, o.ParentRound)
		}
		if o.Proof != nil {
			if err := o.Proof.check(o); err != nil {
				return err
			}
			if prev, ok := proofs[o.BlockHash]; ok && !sameCertifiedRecord(prev, o.Proof) {
				// A repeat is the same certified block: each repeat proves it by its own round's tree, but the input record is the same.
				// Two different records for one block are two observations of it.
				return fmt.Errorf("%w: block %x is observed twice with different certified records", ErrReplayBounds, o.BlockHash)
			}
			proofs[o.BlockHash] = o.Proof
		}
		if i == 0 {
			continue
		}
		prev := in[i-1]
		switch {
		case o.RootEpoch < prev.RootEpoch:
			return fmt.Errorf("%w: epoch %d follows %d", ErrReplayBounds, o.RootEpoch, prev.RootEpoch)
		case o.RootEpoch == prev.RootEpoch && o.RootRound == prev.RootRound:
			return fmt.Errorf("%w: (%d,%d) appears twice with different blocks", ErrReplayBounds, o.RootEpoch, o.RootRound)
		case o.RootEpoch == prev.RootEpoch && o.RootRound < prev.RootRound:
			return fmt.Errorf("%w: round %d follows %d", ErrReplayBounds, o.RootRound, prev.RootRound)
		case o.RootEpoch == prev.RootEpoch && o.ParentRound != prev.RootRound:
			// the committed block at (epoch, ParentRound) is not in the set, or the set's previous one is not this block's parent
			return fmt.Errorf("%w: (%d,%d) is the child of round %d, the set's previous observation is round %d", ErrReplayGap,
				o.RootEpoch, o.RootRound, o.ParentRound, prev.RootRound)
		}
	}
	return nil
}

// StageObservations queues historical observations ahead of the live ones in one transaction. Staging the same set twice adds nothing (an
// interrupted import resumes), and a set that precedes the acknowledged cursor is refused: the observer would see it out of order.
func (x *BoltDB) StageObservations(in []ObservationInput) (int, error) {
	return x.stageObservations(nil, in)
}

// StageSuffixReplay stages the certified observations of a suffix backfill and, in the same transaction, the fact that they reconstruct the
// rounds a QC jump passed over. The two are one write because either alone is a lie: staged observations without the record leave the
// observer's duty reading the jump as unreconstructed, and the record without the observations would let a consumed head pass the range off
// as reconstructed. The caller has already verified every observation against its shard certificate.
func (db BoltDB) StageSuffixReplay(belowEpoch, below, toEpoch, to uint64, in []ObservationInput) (int, error) {
	if toEpoch < belowEpoch || (toEpoch == belowEpoch && to <= below) {
		return 0, fmt.Errorf("%w: (%d,%d)..(%d,%d) is not a range", ErrSuffixReplay, belowEpoch, below, toEpoch, to)
	}
	if len(in) == 0 {
		return 0, fmt.Errorf("%w: no observations for (%d,%d)..(%d,%d)", ErrSuffixReplay, belowEpoch, below, toEpoch, to)
	}
	// The run covers (below, to] of one epoch's observations: its last is the position to, and its first is the certified child of below
	// (timeout rounds between commit nothing). A run that crosses an epoch switch continues from a position of the epoch before (the old
	// epoch's sealed snapshot S_e, or a position at or past it): its first observation is the child of its own epoch's anchor, and the rounds
	// between are the old epoch's outgoing tail, recorded with the run. The caller judged the crossing (JudgeReplayRange, with S_e and the
	// anchor from the verified activation); the store refuses it unless the observer has accounted for the position it continues from.
	first, last := in[0], in[len(in)-1]
	// Whether the run crosses is a matter of epochs alone: the anchor's round is not ordered against the old epoch's (a seal at or past the
	// anchor's round makes the two epochs' rounds overlap).
	crossing := belowEpoch+1 == toEpoch
	if first.RootEpoch != toEpoch || last.RootEpoch != toEpoch || last.RootRound != to ||
		(belowEpoch != toEpoch || first.ParentRound != below) && !crossing {
		return 0, fmt.Errorf("%w: the set covers (%d,%d)..(%d,%d) after round %d, the range is (%d,%d]..(%d,%d)", ErrSuffixReplay,
			first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound, first.ParentRound, belowEpoch, below, toEpoch, to)
	}
	rec := &SuffixReplay{BelowEpoch: belowEpoch, Below: below, ToEpoch: toEpoch, To: to}
	if crossing {
		// the tail may be empty (the position is the old epoch's last round), but the position still has to be accounted for
		rec.Tails = []UnverifiedReplay{OutgoingTail(belowEpoch, below, first.ParentRound+1)}
	}
	return db.stageObservations(rec, in)
}

func (x *BoltDB) stageObservations(replay *SuffixReplay, in []ObservationInput) (int, error) {
	if len(in) == 0 {
		return 0, nil
	}
	if err := validateReplayInputs(in); err != nil {
		return 0, err
	}
	added := 0
	err := x.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		if err := admitForeignReplay(meta); err != nil {
			return err
		}
		if replay != nil {
			if err := recordSuffixReplayTx(meta, *replay); err != nil {
				return err
			}
		}
		cur, err := readObservationCursor(meta)
		if err != nil {
			return err
		}
		queued, err := queuedObservationPositions(meta)
		if err != nil {
			return err
		}
		for _, o := range in {
			// The cursor is a position, not a key: once (epoch, round) is acknowledged, no block hash makes that round new again. Ordering
			// by hash here would let a set stage a second observation of one position and feed the observer that round twice.
			if cur.Set && !observationPositionAfter(o, cur) {
				// A reconstruction may name rounds at or below the cursor: the jumps in a failed attempt install their heads, and the
				// observer acknowledges those, so the cursor can stand above rounds no source had reconstructed. They are not put back in
				// the queue - that would feed the observer a round twice - but they are retained in the history, where the record's claim
				// can be read back: what a reconstruction covers, the store keeps.
				if replay != nil {
					entry, err := basetypes.Cbor.Marshal(o)
					if err != nil {
						return fmt.Errorf("serializing an observation: %w", err)
					}
					if existing := meta.Get(obsHistoryKey(o.ID())); existing != nil {
						var seen ObservationInput
						if err := basetypes.Cbor.Unmarshal(existing, &seen); err != nil {
							return fmt.Errorf("reading a retained observation: %w", err)
						}
						if seen.StateRoot != o.StateRoot || seen.BlockHash != o.BlockHash {
							return fmt.Errorf("%w: (%d,%d) is retained with another block", ErrReplayBounds, o.RootEpoch, o.RootRound)
						}
						continue
					}
					if err := meta.Put(obsHistoryKey(o.ID()), entry); err != nil {
						return err
					}
					if err := retainObservationHistoryTx(meta); err != nil {
						return err
					}
					continue
				}
				return fmt.Errorf("%w: (%d,%d) at or below the acknowledged (%d,%d)", ErrReplayApplied,
					o.RootEpoch, o.RootRound, cur.ID.Epoch, cur.ID.Round)
			}
			// One observation per committed round: a second one at the same position would feed the observer that round again, whatever
			// block hash it names.
			if block, taken := queued[[2]uint64{o.RootEpoch, o.RootRound}]; taken && block != o.BlockHash {
				return fmt.Errorf("%w: (%d,%d) is already queued with block %x", ErrReplayBounds, o.RootEpoch, o.RootRound, block)
			}
			queued[[2]uint64{o.RootEpoch, o.RootRound}] = o.BlockHash
			key := obsKey(o.ID())
			if existing := meta.Get(key); existing != nil {
				var seen ObservationInput
				if err := basetypes.Cbor.Unmarshal(existing, &seen); err != nil {
					return fmt.Errorf("reading a queued observation: %w", err)
				}
				if seen.StateRoot != o.StateRoot || seen.BlockHash != o.BlockHash {
					return fmt.Errorf("%w: (%d,%d) is already queued with another block", ErrReplayBounds, o.RootEpoch, o.RootRound)
				}
				continue
			}
			raw, err := basetypes.Cbor.Marshal(o)
			if err != nil {
				return fmt.Errorf("serializing an observation: %w", err)
			}
			if err := meta.Put(key, raw); err != nil {
				return err
			}
			added++
		}
		return nil
	})
	return added, err
}

// observationPositionAfter reports whether an observation is strictly after the acknowledged cursor by (epoch, round) alone: a position is
// acknowledged as a position, whatever block hash names it.
func observationPositionAfter(o ObservationInput, cur ObservationCursor) bool {
	return o.RootEpoch > cur.ID.Epoch || (o.RootEpoch == cur.ID.Epoch && o.RootRound > cur.ID.Round)
}

// queuedObservationPositions indexes the queue by position: one observation per committed round, so the position, not the key, is what a
// second observation of it collides with.
func queuedObservationPositions(meta *bbolt.Bucket) (map[[2]uint64][32]byte, error) {
	out := map[[2]uint64][32]byte{}
	c := meta.Cursor()
	for k, v := c.Seek(keyObsPrefix); bytes.HasPrefix(k, keyObsPrefix); k, v = c.Next() {
		var seen ObservationInput
		if err := basetypes.Cbor.Unmarshal(v, &seen); err != nil {
			return nil, fmt.Errorf("reading a queued observation: %w", err)
		}
		out[[2]uint64{seen.RootEpoch, seen.RootRound}] = seen.BlockHash
	}
	return out, nil
}

// UnverifiedReplay is a range an archive handed over that the import could not verify round by round: it is withheld from the observer's
// queue (an unproven observation is not certified history) and reported by range, so the backlog — and every duty that reads it — stays
// backfilling until a proof-carrying export can stage it.
type UnverifiedReplay struct {
	_                    struct{} `cbor:",toarray"`
	FromEpoch, FromRound uint64
	ToEpoch, ToRound     uint64
	Count                int
}

// keyUnverifiedReplay is where the withheld range lives: one marker per store, replaced by a later, covering delivery.
var keyUnverifiedReplay = []byte("vr/obs-unverified-window")

// keyReplayFormat marks a store whose replay state this binary's rules wrote: a follower bound fresh by this binary, whose import and every
// later reconstruction were judged by the certified-parent rules (JudgeReplayRange), or a store that held no replay state when this binary
// first admitted foreign replay into it. A store holding foreign replay without it was replayed by an older binary: what its observer
// consumed from that replay (its cursor, its sources, its awaited witnesses) was never judged, so it does not run, and no later replay may
// stamp it (that would clear the classification and keep the unjudged state): such a follower is re-imported into a fresh store.
var keyReplayFormat = []byte("vr/replay-format")

// replayFormat is the mark's value. Format 3 is not enough: binaries from #1597 on wrote it, among them one whose import bound a follower and
// staged a whole archive without judging it, and one whose suffix staging stamped an existing follower without looking at its entry, cursor
// or earlier sources. A format-3 store can therefore hold exactly the unjudged state the mark is meant to exclude. Format 4 is written only by
// a binary that judges the whole history: at a follower's fresh binding, and at admission into a store with no older replay state.
const replayFormat = 4

// ErrLegacyReplay refuses a store an older binary replayed into or started from a checkpoint: foreign replay into it, and running it.
var ErrLegacyReplay = errors.New("the store holds duty replay an older binary staged without certified parent links: re-import into a fresh store")

func replayFormatMarked(meta *bbolt.Bucket) bool {
	v := meta.Get(keyReplayFormat)
	return len(v) == 1 && v[0] == replayFormat
}

// replayFormatTx is the store's replay format, judged from what it holds: nil when this binary's rules wrote every replay state the store
// has, and ErrLegacyReplay when an older binary may have. A store is legacy when it carries
//   - an observation queue entry under a round-only key, from before observations named their epoch (checked whatever the mark says, so a
//     store an older binary queued into after this one marked it is refused too, and the observer, which refuses the key, never meets it);
//   - a format mark of another version (format 3 included: see replayFormat);
//   - foreign replay without the mark (a withheld range, a frozen tail, a suffix record, an unproved range);
//   - a checkpoint follower's entry without the mark: every follower this binary binds is marked in the same write (markCheckpointFollowerTx),
//     and an unmarked one was imported by an older binary, whose observer may have consumed archive replay that nothing judged - its queue,
//     cursor and derived sources look the same as judged ones, and queue entries it staged have no QC to judge them by now.
//
// Testnet generations need no backward compatibility, so nothing here migrates: such a store is refused, and re-imported into a fresh one.
// A store that never imported or reconstructed anything (a genesis-started root) has none of these and is not touched. Startup, admission
// and the duty's legacy status all apply this one rule, so none of them accepts a store another refuses.
func replayFormatTx(meta *bbolt.Bucket) error {
	c := meta.Cursor()
	for k, _ := c.Seek(keyObsPrefix); bytes.HasPrefix(k, keyObsPrefix); k, _ = c.Next() {
		if len(k) == len(keyObsPrefix)+8 {
			return fmt.Errorf("%w (an observation queued under a round-only key)", ErrLegacyReplay)
		}
	}
	if v := meta.Get(keyReplayFormat); v != nil {
		if !replayFormatMarked(meta) {
			return fmt.Errorf("%w (replay format %x, this binary writes %d)", ErrLegacyReplay, v, replayFormat)
		}
		return nil
	}
	if foreignReplayHeld(meta) {
		return fmt.Errorf("%w (foreign replay without a format mark)", ErrLegacyReplay)
	}
	if meta.Get(checkpointEntryKey) != nil {
		return fmt.Errorf("%w (a checkpoint-started store without a replay format mark)", ErrLegacyReplay)
	}
	return nil
}

// CheckReplayFormat refuses a store an older binary replayed into or started from a checkpoint (replayFormatTx). A root runs no store it
// refuses: the root node checks it before anything else reads the store, and the consensus manager again when it is built.
func (db BoltDB) CheckReplayFormat() error {
	return db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return nil
		}
		return replayFormatTx(meta)
	})
}

// foreignReplayHeld reports whether the store records foreign replay it can still recognize as such: a withheld range, a frozen tail, a
// suffix reconstruction's record or an unproved archive range. A QC jump's gap record is not foreign replay: every root that recovers by a
// jump writes one, and it says only that rounds were not executed here.
func foreignReplayHeld(meta *bbolt.Bucket) bool {
	return meta.Get(keyUnverifiedReplay) != nil || meta.Get(keyFrozenTails) != nil || meta.Get(keySuffixReplay) != nil ||
		meta.Get(replayProofGapKey) != nil
}

// admitForeignReplay is the first step of every transaction that writes foreign replay: a legacy store (replayFormatTx) is refused before
// anything is written, and any other store is marked in the same transaction.
func admitForeignReplay(meta *bbolt.Bucket) error {
	if err := replayFormatTx(meta); err != nil {
		return err
	}
	return meta.Put(keyReplayFormat, []byte{replayFormat})
}

// keyFrozenTails lists the outgoing tails of old epochs the replay covered after an accounted sealed snapshot S_e. Every legal descendant of
// S_e in its epoch is an empty handoff-suffix block that repeats S_e's shard state (block_executor: a committed control admits only empty
// payloads and copies the states), so a tail after an accounted S_e can neither create a publication nor hide an owed witness: it is
// reported, and exempt from VR completeness. A tail whose S_e the observer did not account for is an ordinary withheld range.
var keyFrozenTails = []byte("vr/obs-frozen-tails")

// MarkFrozenTail records one frozen tail (idempotent).
func (x *BoltDB) MarkFrozenTail(u UnverifiedReplay) error {
	if u.Count < 0 || u.FromEpoch == 0 || u.FromRound == 0 || u.ToEpoch != u.FromEpoch || u.ToRound < u.FromRound {
		return fmt.Errorf("%w: (%d,%d)..(%d,%d) is not an epoch's tail", ErrReplayBounds, u.FromEpoch, u.FromRound, u.ToEpoch, u.ToRound)
	}
	return x.updateRootBoundary(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		if err := admitForeignReplay(meta); err != nil {
			return err
		}
		tails, err := readFrozenTails(meta)
		if err != nil {
			return err
		}
		for _, t := range tails {
			if t.FromEpoch == u.FromEpoch && t.FromRound == u.FromRound && t.ToRound == u.ToRound {
				return nil
			}
		}
		raw, err := basetypes.Cbor.Marshal(append(tails, u))
		if err != nil {
			return err
		}
		return meta.Put(keyFrozenTails, raw)
	})
}

func readFrozenTails(meta *bbolt.Bucket) (out []UnverifiedReplay, err error) {
	if raw := meta.Get(keyFrozenTails); raw != nil {
		err = basetypes.Cbor.Unmarshal(raw, &out)
	}
	return out, err
}

// FrozenTails reads the recorded frozen tails.
func (x *BoltDB) FrozenTails() (out []UnverifiedReplay, err error) {
	err = x.db.View(func(tx *bbolt.Tx) error {
		if meta := tx.Bucket(bucketMetadata); meta != nil {
			out, err = readFrozenTails(meta)
			return err
		}
		return nil
	})
	return out, err
}

// ReplayLegacy reports whether an older binary replayed into this store or started it from a checkpoint (replayFormatTx).
func (x *BoltDB) ReplayLegacy() (legacy bool) {
	_ = x.db.View(func(tx *bbolt.Tx) error {
		if meta := tx.Bucket(bucketMetadata); meta != nil {
			legacy = replayFormatTx(meta) != nil
		}
		return nil
	})
	return legacy
}

// MarkUnverifiedReplay records a withheld range in one transaction. It is a report, not history: nothing it names is staged. Count is the
// number of observations the source supplied in it, which may be none: a gap of the range is one whatever the source sent.
func (x *BoltDB) MarkUnverifiedReplay(u UnverifiedReplay) error {
	if u.Count < 0 || u.FromEpoch == 0 || u.ToEpoch < u.FromEpoch || (u.ToEpoch == u.FromEpoch && u.ToRound < u.FromRound) {
		return fmt.Errorf("%w: (%d,%d)..(%d,%d) is not a range to report", ErrReplayBounds, u.FromEpoch, u.FromRound, u.ToEpoch, u.ToRound)
	}
	raw, err := basetypes.Cbor.Marshal(u)
	if err != nil {
		return err
	}
	return x.updateRootBoundary(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		if err := admitForeignReplay(meta); err != nil {
			return err
		}
		return meta.Put(keyUnverifiedReplay, raw)
	})
}

// UnverifiedReplay reads the withheld range, if one is recorded.
func (x *BoltDB) UnverifiedReplay() (u UnverifiedReplay, ok bool, err error) {
	err = x.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return nil
		}
		raw := meta.Get(keyUnverifiedReplay)
		if raw == nil {
			return nil
		}
		if err := basetypes.Cbor.Unmarshal(raw, &u); err != nil {
			return err
		}
		ok = true
		return nil
	})
	return u, ok, err
}

// MarkUnverifiedReplay and UnverifiedReplay expose the withheld range of the store.
func (x *BlockStore) MarkUnverifiedReplay(u UnverifiedReplay) error {
	store, ok := x.storage.(interface {
		MarkUnverifiedReplay(UnverifiedReplay) error
	})
	if !ok {
		return errors.New("the store keeps no observation queue")
	}
	return store.MarkUnverifiedReplay(u)
}

// UnverifiedReplay reads the withheld range of the store, if the store keeps one.
func (x *BlockStore) UnverifiedReplay() (UnverifiedReplay, bool, error) {
	store, ok := x.storage.(interface {
		UnverifiedReplay() (UnverifiedReplay, bool, error)
	})
	if !ok {
		return UnverifiedReplay{}, false, nil
	}
	return store.UnverifiedReplay()
}

// MarkFrozenTail records a frozen tail in the store, when the store keeps an observation queue.
func (x *BlockStore) MarkFrozenTail(u UnverifiedReplay) error {
	store, ok := x.storage.(interface{ MarkFrozenTail(UnverifiedReplay) error })
	if !ok {
		return errors.New("the store keeps no observation queue")
	}
	return store.MarkFrozenTail(u)
}

// ReplayStatus is the observer's backlog: what was staged, and what is still unacknowledged or could not be verified.
type ReplayStatus struct {
	Staged    bool   `json:"staged"`
	FromEpoch uint64 `json:"fromEpoch,omitempty"`
	From      uint64 `json:"fromRound,omitempty"`
	ToEpoch   uint64 `json:"toEpoch,omitempty"`
	To        uint64 `json:"toRound,omitempty"`
	Remaining int    `json:"remaining"`
	// Unverified are the ranges an archive delivered that could not be verified round by round: withheld, never staged.
	Unverified []UnverifiedReplay `json:"unverified,omitempty"`
	// FrozenTails are old epochs' outgoing tails after an accounted sealed snapshot (keyFrozenTails): reported, not outstanding.
	FrozenTails []UnverifiedReplay `json:"frozenTails,omitempty"`
	// Legacy says the store holds foreign replay that an older binary staged without the certified-parent judgment (keyReplayFormat).
	Legacy bool `json:"legacy,omitempty"`
}

// ObservationBacklog reports up to max unacknowledged observations and the cursor of the last acknowledged one.
func (x *BlockStore) ObservationBacklog(max int) ([]ObservationInput, ObservationCursor, error) {
	return x.PendingObservations(max)
}

// ReplayStatus reports the observer's backlog at the committed position. Staged is true when observations are queued, From and To name the
// rounds of the front and the tail of the backlog, and Remaining counts them (bounded by max plus one).
func (x *BlockStore) ReplayStatus(max int) (ReplayStatus, error) {
	status := ReplayStatus{}
	pending, _, err := x.ObservationBacklog(max)
	if err == nil && len(pending) > 0 {
		front, tail := pending[0], pending[len(pending)-1]
		status = ReplayStatus{Staged: true, FromEpoch: front.RootEpoch, From: front.RootRound, ToEpoch: tail.RootEpoch, To: tail.RootRound,
			Remaining: len(pending)}
	}
	// A withheld range is outstanding whether or not anything is staged: it is history this observer has not been given, and the duty that
	// reads the backlog must not call itself reconstructed over it.
	if u, ok, uerr := x.UnverifiedReplay(); uerr == nil && ok {
		status.Unverified = []UnverifiedReplay{u}
	}
	if store, ok := x.storage.(interface {
		FrozenTails() ([]UnverifiedReplay, error)
		ReplayLegacy() bool
	}); ok {
		if tails, terr := store.FrozenTails(); terr == nil {
			status.FrozenTails = tails
		}
		status.Legacy = store.ReplayLegacy()
	}
	status.FrozenTails = append(status.FrozenTails, x.consumedCrossings()...)
	return status, nil
}

// consumedCrossings are the old epochs' tails a live reconstruction crossed (SuffixReplay.Tails) whose preceding position the observer has
// consumed: frozen now. One it has not consumed yet is not reported here; it lies inside the replay gap, which keeps the duty backfilling.
func (x *BlockStore) consumedCrossings() []UnverifiedReplay {
	rec, err := x.SuffixReplay()
	if err != nil || rec == nil || len(rec.Tails) == 0 {
		return nil
	}
	cur, err := x.ObservationCursor()
	if err != nil || !cur.Set {
		return nil
	}
	var out []UnverifiedReplay
	for _, tail := range rec.Tails {
		if !posBefore(cur.ID.Epoch, cur.ID.Round, tail.FromEpoch, tail.FromRound-1) {
			out = append(out, tail)
		}
	}
	return out
}

// VerifyObservationPosition checks that an observation's root position is the one the certificate of its own root block certifies: verify
// is the caller's verification of a quorum certificate by the rule of the certificate's epoch (its trust base and signing configuration),
// and the certificate's vote info must be the observation's round, epoch, parent round and time. A verified QC of round r proves that a
// block at (epoch, r) whose parent is that round was certified; at most one block per round can be, so the round names the block.
func VerifyObservationPosition(o ObservationInput, verify func(*rctypes.QuorumCert) error) error {
	qc := o.QC
	if qc == nil || qc.VoteInfo == nil {
		return fmt.Errorf("%w: observation (%d,%d) carries no certificate of its root block", ErrObservationPosition, o.RootEpoch, o.RootRound)
	}
	vi := qc.VoteInfo
	if vi.Timestamp == 0 {
		// both signing schemes leave a zero timestamp out of the signed vote info: such a certificate proves no time
		return fmt.Errorf("%w: observation (%d,%d): its certificate signs no time", ErrObservationPosition, o.RootEpoch, o.RootRound)
	}
	if vi.RoundNumber != o.RootRound || vi.Epoch != o.RootEpoch || vi.ParentRoundNumber != o.ParentRound || vi.Timestamp != o.RootUCTime {
		return fmt.Errorf("%w: observation (%d,%d) says parent %d at time %d, its certificate (%d,%d) parent %d at time %d", ErrObservationPosition,
			o.RootEpoch, o.RootRound, o.ParentRound, o.RootUCTime, vi.Epoch, vi.RoundNumber, vi.ParentRoundNumber, vi.Timestamp)
	}
	if verify == nil {
		return fmt.Errorf("%w: no verifier for the certificate of epoch %d", ErrObservationPosition, o.RootEpoch)
	}
	if err := verify(qc); err != nil {
		return fmt.Errorf("%w: observation (%d,%d): %v", ErrObservationPosition, o.RootEpoch, o.RootRound, err)
	}
	return nil
}

// SegmentEnd is the authenticated committed position a replay set's segment of one epoch has to reach exactly: the block at Round (an
// activation's sealed snapshot, the installed head). Only the position is taken from the authentication; the block's parent is what the
// observation of it certifies with its own QC, never what a snapshot's unauthenticated block data says.
type SegmentEnd struct {
	Round uint64
}

// ReplayGap is an old epoch's outgoing tail: the rounds after the committed position After (the epoch's sealed snapshot S_e, or the trusted
// position the range continues from when that is at or past S_e) up to the next epoch's anchor. It is frozen, and exempt from VR
// completeness, only once the observer has accounted for After (MarkFrozenTail); otherwise it is an ordinary withheld range.
type ReplayGap struct {
	UnverifiedReplay
	After ObservationID
}

// ReplayRange is what the judge of a replay set holds authenticated about the range the set covers.
type ReplayRange struct {
	// Below is the committed position the set continues from (the last round the follower executed or already reconstructed). Nil for a
	// set with no trusted predecessor, an archive: the observer starts unprimed, so the set's first observation only primes it.
	Below *ObservationID
	// Starts is the authenticated start round of every epoch the set enters.
	Starts map[uint64]uint64
	// Ends is the authenticated committed end of every epoch the set covers: the sealed snapshot of the activation that closed an old
	// epoch, and the boundary or installed head of the final one.
	Ends map[uint64]SegmentEnd
	// Final is the epoch the range ends in.
	Final uint64
	// Target is the observed shard. When set, every observation that carries an inclusion proof is held to it: its shard state has to be
	// the target shard's leaf of its own block's unicity tree (verifyObservationInclusion). An observation without a proof is the caller's
	// to report or refuse.
	Target *ObservationProofTarget
}

// JudgeReplayRange proves a replay set is the committed chain over its range, and returns the observations that may be staged and, as
// explicit gaps, the parts of the range no authenticated end covers. Every observation's position, parent and time are certified by its
// own block's certificate (VerifyObservationPosition), so each link within an epoch is a certified parent link; following them back from
// a committed end walks exactly the committed chain, so a set that drops a committed block or inserts one the chain did not commit is
// refused. The rules:
//
//   - the set continues from Below (its first observation is Below's certified child, whatever timeout rounds lie between) or, with no
//     Below, starts where it starts;
//   - its epochs step by one, and the first observation of every epoch it enters is the child of that epoch's anchor (start-1);
//   - each epoch's segment contains its committed end exactly, and the final epoch's segment ends there;
//   - what follows an old epoch's end up to the next epoch's start (its outgoing tail) has no committed end that anything authenticates: a
//     source can truncate it or end it on a certified orphan. It is a gap of the range, recorded from the trusted bounds whether or not the
//     source supplied any of it; its observations are never staged, so the observer's run breaks at the next epoch's head and nothing in
//     the tail can become, or date, a publication.
func JudgeReplayRange(set []ObservationInput, verify func(*rctypes.QuorumCert) error, rng ReplayRange) (accepted []ObservationInput, gaps []ReplayGap, err error) {
	if err := validateReplayInputs(set); err != nil {
		return nil, nil, err
	}
	first, last := set[0], set[len(set)-1]
	if rng.Below != nil {
		b := *rng.Below
		switch {
		case first.RootEpoch == b.Epoch:
			if first.ParentRound != b.Round {
				return nil, nil, fmt.Errorf("%w: the set continues from (%d,%d), its first observation (%d,%d) is the child of round %d", ErrReplayGap,
					b.Epoch, b.Round, first.RootEpoch, first.RootRound, first.ParentRound)
			}
		case first.RootEpoch == b.Epoch+1:
			end, ok := rng.Ends[b.Epoch]
			if !ok || b.Round < end.Round {
				return nil, nil, fmt.Errorf("%w: the set enters epoch %d from (%d,%d), before epoch %d's committed end", ErrReplayGap,
					first.RootEpoch, b.Epoch, b.Round, b.Epoch)
			}
		default:
			return nil, nil, fmt.Errorf("%w: the set starts in epoch %d, it continues from (%d,%d)", ErrReplayGap, first.RootEpoch, b.Epoch, b.Round)
		}
	}
	if last.RootEpoch != rng.Final {
		return nil, nil, fmt.Errorf("%w: the set ends in epoch %d, the range in epoch %d", ErrReplayGap, last.RootEpoch, rng.Final)
	}
	for i, o := range set {
		if err := VerifyObservationPosition(o, verify); err != nil {
			return nil, nil, err
		}
		if rng.Target != nil && o.Proof != nil {
			if err := verifyObservationInclusion(o, *rng.Target); err != nil {
				return nil, nil, err
			}
		}
		if i == 0 || o.RootEpoch == set[i-1].RootEpoch {
			continue
		}
		if o.RootEpoch != set[i-1].RootEpoch+1 {
			return nil, nil, fmt.Errorf("%w: the set steps from epoch %d to %d", ErrReplayGap, set[i-1].RootEpoch, o.RootEpoch)
		}
		if err := enteredAtAnchor(o, rng.Starts); err != nil {
			return nil, nil, err
		}
	}
	if b := rng.Below; b != nil && first.RootEpoch == b.Epoch+1 {
		if err := enteredAtAnchor(first, rng.Starts); err != nil {
			return nil, nil, err
		}
		// the range crosses from Below straight into the next epoch: the rest of Below's epoch is its tail, from the trusted bounds
		if tail := OutgoingTail(b.Epoch, b.Round, rng.Starts[first.RootEpoch]); !tail.Empty() {
			gaps = append(gaps, ReplayGap{UnverifiedReplay: tail, After: ObservationID{Epoch: b.Epoch, Round: b.Round}})
		}
	}
	// segment by segment: the part up to the epoch's committed end is accepted when it contains that end; the rest of an old epoch is a gap
	for lo := 0; lo < len(set); {
		epoch := set[lo].RootEpoch
		hi := lo
		for hi < len(set) && set[hi].RootEpoch == epoch {
			hi++
		}
		end, ok := rng.Ends[epoch]
		if !ok {
			return nil, nil, fmt.Errorf("%w: no committed end of epoch %d is authenticated", ErrReplayGap, epoch)
		}
		cut := lo
		for cut < hi && set[cut].RootRound <= end.Round {
			cut++
		}
		switch {
		case cut > lo && set[cut-1].RootRound != end.Round:
			return nil, nil, fmt.Errorf("%w: epoch %d's observations end at round %d, its committed end is round %d", ErrReplayGap,
				epoch, set[cut-1].RootRound, end.Round)
		case cut == lo && (lo > 0 || rng.Below != nil):
			// an entered or continued segment begins at a committed position before its end, so it cannot lie wholly past it; only a set
			// with no trusted predecessor may begin inside an old epoch's tail
			return nil, nil, fmt.Errorf("%w: epoch %d's observations start after its committed end, round %d", ErrReplayGap, epoch, end.Round)
		}
		accepted = append(accepted, set[lo:cut]...)
		if epoch == rng.Final {
			if cut < hi {
				return nil, nil, fmt.Errorf("%w: observation (%d,%d) is after the range's end, round %d", ErrReplayBounds, epoch, set[cut].RootRound, end.Round)
			}
		} else {
			// the outgoing tail, from the trusted bounds: after the end, through the next epoch's anchor round (which the entry rule required)
			// or the epoch's last observation in the set, whichever is later - the two epochs' rounds are not ordered
			tail := OutgoingTail(epoch, end.Round, rng.Starts[epoch+1])
			if hi > cut {
				tail.ToRound = max(tail.ToRound, set[hi-1].RootRound)
			}
			tail.Count = hi - cut
			if !tail.Empty() {
				gaps = append(gaps, ReplayGap{UnverifiedReplay: tail, After: ObservationID{Epoch: epoch, Round: end.Round}})
			}
		}
		lo = hi
	}
	return accepted, gaps, nil
}

// OutgoingTail is the outgoing tail of an old epoch after the position (epoch, after) a crossing continues from, into an epoch that starts at
// round next: the epoch's rounds from after+1 through the next epoch's anchor round next-1. The anchor is a position of the next epoch, so its
// round is not ordered against the old epoch's: when the old epoch's sealed end lies at or past it (the 2-chain that seals the handoff lagged
// its fixed activation), the tail names no round of its own, and it is empty (ToRound = after) - the position still has to be accounted for.
func OutgoingTail(epoch, after, next uint64) UnverifiedReplay {
	to := after
	if next > 0 {
		to = max(after, next-1)
	}
	return UnverifiedReplay{FromEpoch: epoch, FromRound: after + 1, ToEpoch: epoch, ToRound: to}
}

// Empty reports whether a tail names no round: its position was the old epoch's last one before the next epoch's anchor round, or at or
// past it.
func (u UnverifiedReplay) Empty() bool {
	return u.ToEpoch == u.FromEpoch && u.ToRound < u.FromRound
}

// enteredAtAnchor is the entry rule: the first observation of an epoch is the child of the epoch's anchor, the slot (start-1) its tree is
// rooted at.
func enteredAtAnchor(o ObservationInput, starts map[uint64]uint64) error {
	start, ok := starts[o.RootEpoch]
	if !ok || start == 0 {
		return fmt.Errorf("%w: the set enters epoch %d and its start is not authenticated", ErrReplayGap, o.RootEpoch)
	}
	if o.ParentRound != start-1 {
		return fmt.Errorf("%w: epoch %d starts at round %d, its first observation (%d,%d) is the child of round %d", ErrReplayGap,
			o.RootEpoch, start, o.RootEpoch, o.RootRound, o.ParentRound)
	}
	return nil
}
