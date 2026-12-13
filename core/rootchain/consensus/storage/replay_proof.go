package storage

import (
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// The durable record of a replay the archive could not prove (PR 3 prerequisite, review #1581 P2-1). A replay observation is staged only
// when the shard certificate it carries verifies; one that arrives without a certificate is not staged, because the observer would then see
// a round no authenticated evidence shows the chain committed. What is left out is a fact about the follower's history, so it is recorded
// rather than forgotten: the reporting duties stay backfilling on the range until the missing observations arrive with their certificates,
// and a restart does not turn an incomplete replay into a complete one.

var replayProofGapKey = []byte("checkpoint/replay-proof-gap")

// replayProofStore is the store capability behind the replay proof record, asserted on the persistent store rather than the concrete type so
// a proxy that forwards it keeps working.
type replayProofStore interface {
	RecordReplayProofGap(ReplayProofGap) error
	ReadReplayProofGap() (*ReplayProofGap, error)
}

var _ replayProofStore = BoltDB{}

// ReplayProofGap is the range of a replay the archive handed over without proof, as root positions: the observations from (FromEpoch,
// FromRound) to (ToEpoch, ToRound) were left out of the observer's queue.
type ReplayProofGap struct {
	_         struct{} `cbor:",toarray"`
	FromEpoch uint64   `json:"fromEpoch"`
	FromRound uint64   `json:"fromRound"`
	ToEpoch   uint64   `json:"toEpoch"`
	ToRound   uint64   `json:"toRound"`
}

func (g *ReplayProofGap) String() string {
	if g == nil {
		return ""
	}
	return fmt.Sprintf("(%d,%d)..(%d,%d)", g.FromEpoch, g.FromRound, g.ToEpoch, g.ToRound)
}

// RecordReplayProofGap records the range an import could not prove, in the same store the observations are staged into. It keeps the
// earliest range already recorded: a second import of a later range does not make the first one proved.
func (db BoltDB) RecordReplayProofGap(gap ReplayProofGap) error {
	return db.updateRootBoundary(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		if err := admitForeignReplay(meta); err != nil {
			return err
		}
		if raw := meta.Get(replayProofGapKey); raw != nil {
			var prior ReplayProofGap
			if err := basetypes.Cbor.Unmarshal(raw, &prior); err != nil {
				return fmt.Errorf("reading the replay proof gap: %w", err)
			}
			if prior.FromEpoch < gap.FromEpoch || (prior.FromEpoch == gap.FromEpoch && prior.FromRound <= gap.FromRound) {
				return nil
			}
		}
		raw, err := basetypes.Cbor.Marshal(gap)
		if err != nil {
			return err
		}
		return meta.Put(replayProofGapKey, raw)
	})
}

// ReadReplayProofGap returns the recorded range, or nil when every staged observation was proved.
func (db BoltDB) ReadReplayProofGap() (*ReplayProofGap, error) {
	var gap *ReplayProofGap
	err := db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("metadata bucket not found")
		}
		raw := meta.Get(replayProofGapKey)
		if raw == nil {
			return nil
		}
		var g ReplayProofGap
		if err := basetypes.Cbor.Unmarshal(raw, &g); err != nil {
			return fmt.Errorf("reading the replay proof gap: %w", err)
		}
		gap = &g
		return nil
	})
	return gap, err
}

// RecordReplayProofGap records the unproven range on the store the manager reports from.
func (x *BlockStore) RecordReplayProofGap(gap ReplayProofGap) error {
	db, ok := x.storage.(replayProofStore)
	if !ok {
		return errors.New("the persistent store keeps no replay record")
	}
	return db.RecordReplayProofGap(gap)
}

// ReplayProofGap reports the recorded unproven range, nil when there is none or the store keeps no record.
func (x *BlockStore) ReplayProofGap() *ReplayProofGap {
	db, ok := x.storage.(replayProofStore)
	if !ok {
		return nil
	}
	gap, err := db.ReadReplayProofGap()
	if err != nil {
		return nil
	}
	return gap
}
