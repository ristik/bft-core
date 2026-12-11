package storage

import (
	"bytes"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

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
	// chain did, so it is refused rather than replayed.
	ErrReplayGap = errors.New("the duty replay inputs skip a committed round")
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
// integers plus the shard certificate it carries: an input record, a technical record and a unicity certificate with its tree paths and
// quorum signatures), so a set that cannot be bounded is refused before its CBOR is allocated: decoding an oversized object to count its
// elements would allocate what the bound exists to refuse.
const maxObservationBytes = 4 << 10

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

// validateReplayInputs requires a bounded set of complete observations, strictly ordered by (epoch, round) and contiguous within an epoch.
// A gap is the one thing a replay may not do: it would let a missing observation pass as replayed.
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
		if o.Proof != nil {
			if err := o.Proof.check(o); err != nil {
				return err
			}
			if prev, ok := proofs[o.BlockHash]; ok && !sameCertifiedRecord(prev, o.Proof) {
				// A repeat is the same certified block: the certificate may be resealed by the round that repeated it, but it must certify
				// the same input record. Two different records for one block are two observations of it.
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
		case o.RootEpoch == prev.RootEpoch && o.RootRound != prev.RootRound+1:
			return fmt.Errorf("%w: [%d,%d] of epoch %d", ErrReplayGap, prev.RootRound+1, o.RootRound-1, o.RootEpoch)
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
	first, last := in[0], in[len(in)-1]
	if first.RootEpoch != belowEpoch || first.RootRound != below+1 || last.RootEpoch != toEpoch || last.RootRound != to {
		return 0, fmt.Errorf("%w: the set covers (%d,%d)..(%d,%d), the range is (%d,%d)..(%d,%d)", ErrSuffixReplay,
			first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound, belowEpoch, below+1, toEpoch, to)
	}
	return db.stageObservations(&SuffixReplay{BelowEpoch: belowEpoch, Below: below, ToEpoch: toEpoch, To: to}, in)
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

// MarkUnverifiedReplay records a withheld range in one transaction. It is a report, not history: nothing it names is staged.
func (x *BoltDB) MarkUnverifiedReplay(u UnverifiedReplay) error {
	if u.Count <= 0 {
		return fmt.Errorf("%w: no unverified observations to report", ErrReplayBounds)
	}
	raw, err := basetypes.Cbor.Marshal(u)
	if err != nil {
		return err
	}
	return x.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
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

// ReplayStatus is the observer's backlog: what was staged, and what is still unacknowledged or could not be verified.
type ReplayStatus struct {
	Staged    bool   `json:"staged"`
	From      uint64 `json:"fromRound,omitempty"`
	To        uint64 `json:"toRound,omitempty"`
	Remaining int    `json:"remaining"`
	// Unverified are the ranges an archive delivered that could not be verified round by round: withheld, never staged.
	Unverified []UnverifiedReplay `json:"unverified,omitempty"`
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
		status = ReplayStatus{Staged: true, From: pending[0].RootRound, To: pending[len(pending)-1].RootRound, Remaining: len(pending)}
	}
	// A withheld range is outstanding whether or not anything is staged: it is history this observer has not been given, and the duty that
	// reads the backlog must not call itself reconstructed over it.
	if u, ok, uerr := x.UnverifiedReplay(); uerr == nil && ok {
		status.Unverified = []UnverifiedReplay{u}
	}
	return status, nil
}
