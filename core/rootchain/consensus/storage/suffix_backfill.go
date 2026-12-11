package storage

import (
	"errors"
	"fmt"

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
observer's queue, not that those blocks were executed. The store keeps that distinction durably - CheckpointReplayGap still says the rounds
were reached over unexecuted blocks, and ContiguousRound still stops at them - and only the observer's duty reads this record, to know that
the history it needs for those rounds was reconstructed.
*/
type SuffixReplay struct {
	_     struct{} `cbor:",toarray"`
	Below uint64   // the committed round the replay starts after: the last round this root executed
	To    uint64   // the last round the replay covers: the head the jump installed
}

var keySuffixReplay = []byte("checkpoint/suffix-replay")

// ErrSuffixReplay is the refusal of a reconstruction that does not name the range it covers.
var ErrSuffixReplay = errors.New("the suffix replay does not name the rounds it covers")

// recordSuffixReplayTx merges a staged replay into the store, in the transaction that stages its observations: a crash cannot leave the
// observations staged without the fact that they reconstruct the rounds a jump passed over, nor the record without them.
func recordSuffixReplayTx(meta *bbolt.Bucket, below, to uint64) error {
	if to <= below {
		return fmt.Errorf("%w: [%d,%d] is not a range", ErrSuffixReplay, below, to)
	}
	prior, err := readSuffixReplay(meta)
	if err != nil {
		return err
	}
	merged := SuffixReplay{Below: below, To: to}
	if prior != nil {
		switch {
		case below == prior.To:
			// The replay continues exactly where the covered range ends: one reconstruction, extended.
			merged = SuffixReplay{Below: prior.Below, To: to}
		case below > prior.To:
			// The rounds between the covered range and this replay were installed one at a time, above the head of the last jump: a
			// contiguous install stages its own observation, so the history is whole across them and the reconstruction continues. A jump in
			// that window would have either extended this record or, when its reconstruction failed, cleared it (ClearSuffixReplay), so a
			// record that is still here never spans an unreconstructed jump.
			merged = SuffixReplay{Below: prior.Below, To: to}
		case below >= prior.Below && below < prior.To:
			// The replay overlaps the covered range: it is the same reconstruction, staged again or staged further.
			merged = SuffixReplay{Below: prior.Below, To: max(prior.To, to)}
		}
		// Anything else starts below the covered range: those rounds were not reconstructed, so the record may not claim them. It is
		// replaced rather than merged, and the gap's whole range stays reported as not reconstructed (SuffixBackfill).
	}
	raw, err := basetypes.Cbor.Marshal(merged)
	if err != nil {
		return err
	}
	return meta.Put(keySuffixReplay, raw)
}

func readSuffixReplay(meta *bbolt.Bucket) (*SuffixReplay, error) {
	raw := meta.Get(keySuffixReplay)
	if raw == nil {
		return nil, nil
	}
	var out SuffixReplay
	if err := basetypes.Cbor.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("reading the suffix replay: %w", err)
	}
	return &out, nil
}

// ClearSuffixReplay forgets the reconstruction: a range that could not be reconstructed leaves nothing that a later replay could extend
// across, so the record says so by not being there. The observations already staged stay in the queue (the observer consumes what it was
// given); what is withdrawn is the claim that the gap's rounds are accounted for.
func (db BoltDB) ClearSuffixReplay() error {
	return db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return nil
		}
		return meta.Delete(keySuffixReplay)
	})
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
type SuffixBackfillStatus struct {
	From uint64 `json:"fromRound"`
	To   uint64 `json:"toRound"`
	// Replayed is the last round a certified replay staged; zero when nothing was reconstructed (no source could cover the range, or the
	// follower has not tried yet).
	Replayed uint64 `json:"replayedThrough,omitempty"`
	// Consumed is the last round of the range the observer has acknowledged. It never runs past Replayed: a head consumed without the
	// rounds below it is exactly the gap, not its reconstruction.
	Consumed uint64 `json:"consumedThrough,omitempty"`
	// State is "pending" (nothing replayed), "replayed" (staged, not fully consumed) or "complete" (every round consumed).
	State string `json:"state"`
}

// Complete reports whether the rounds the jump passed over were reconstructed and consumed in full: the one condition under which the
// observer's history is whole again.
func (s *SuffixBackfillStatus) Complete() bool { return s != nil && s.To > 0 && s.Consumed >= s.To }

// Next is the first round of the range the observer still owes, or From when nothing has been replayed.
func (s *SuffixBackfillStatus) Next() uint64 {
	if s == nil || s.Consumed < s.From {
		if s == nil {
			return 0
		}
		return s.From
	}
	return s.Consumed + 1
}

// ClearSuffixReplay forgets the reconstruction of the rounds a jump passed over, when the store keeps one.
func (x *BlockStore) ClearSuffixReplay() error {
	stager, ok := x.storage.(interface{ ClearSuffixReplay() error })
	if !ok {
		return nil
	}
	return stager.ClearSuffixReplay()
}

// SuffixBackfill reports the rounds this store's QC jumps passed over and how far the reconstruction of them got. A store that never
// jumped has none, and a store that jumped and replayed nothing reports the gap with no progress: the duty that needs the history stays
// backfilling on the whole range.
func (x *BlockStore) SuffixBackfill() *SuffixBackfillStatus {
	gap := x.CheckpointReplayGap()
	if gap == nil || gap.Round <= gap.Below+1 {
		return nil
	}
	status := &SuffixBackfillStatus{From: gap.Below + 1, To: gap.Round, State: "pending"}
	replay, err := x.SuffixReplay()
	if err != nil || replay == nil || replay.Below != gap.Below {
		// No reconstruction, or one that starts above the gap: the rounds between the first jump and that start were never reconstructed,
		// and no run of rounds above them accounts for them.
		return status
	}
	status.Replayed = min(replay.To, status.To)
	if status.Replayed < status.From {
		status.Replayed = 0
		return status
	}
	status.State = "replayed"
	cursor, err := x.ObservationCursor()
	if err != nil || !cursor.Set {
		return status
	}
	consumed := status.From - 1
	if cursor.ID.Round > consumed {
		consumed = cursor.ID.Round
	}
	status.Consumed = min(consumed, status.Replayed)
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
func (x *BlockStore) StageSuffixReplay(below, to uint64, in []ObservationInput) (int, error) {
	stager, ok := x.storage.(interface {
		StageSuffixReplay(below, to uint64, in []ObservationInput) (int, error)
	})
	if !ok {
		return 0, ErrNoAtomicObservationCommit
	}
	return stager.StageSuffixReplay(below, to, in)
}
