package storage

import (
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-go-base/types"
)

var replayPositionKey = []byte("checkpoint/replay-position")

/*
CheckpointReplayGap is the durable record of the first time a store installed a
head over rounds it never executed. A checkpoint follower starts at a verified
boundary and is then handed a peer's committed head by its commit QC; the QC
authenticates the head, not the blocks between the follower's position and it,
and the recovery state message carries no way to ask for that range. What the
store did execute is still known exactly: everything up to Below, and the head
itself. Contiguous progress therefore stops at Below, for good, until a message
proves the missing chain, and the fact survives a restart: a store that
reopened and forgot the gap would report the whole installed range as replayed.

Gaps counts how often the store has jumped. Below is the lowest position the
first jump left unexecuted, so it never moves.
*/
type CheckpointReplayGap struct {
	_     struct{} `cbor:",toarray"`
	Below uint64   // the round the first jump left unexecuted from; never moves
	Round uint64   // the highest round a jump installed
	Gaps  uint64   // how many times the store has jumped
	Last  uint64   // the round the most recent jump stood at, so a repeated install counts once
}

// MergeCheckpointReplayGap returns the record after an install of Round over blocks the store did not execute, where Below is the round it
// stood at. Installing the round immediately above Below is contiguous progress and changes nothing; once a gap is recorded a later adjacent
// install does not clear it, and the first unexecuted round is the one that stays named. The bolt store and a store that keeps no record both
// use this, so a report does not depend on where the store lives.
func MergeCheckpointReplayGap(prior *CheckpointReplayGap, below, round uint64) *CheckpointReplayGap {
	if round <= below+1 {
		return prior
	}
	if prior == nil {
		return &CheckpointReplayGap{Below: below, Round: round, Gaps: 1, Last: below}
	}
	if prior.Last == below && prior.Round >= round {
		return prior
	}
	return &CheckpointReplayGap{Below: prior.Below, Round: max(prior.Round, round), Gaps: prior.Gaps + 1, Last: below}
}

// RecordCheckpointReplayGap records a recovery that installed Round over blocks this store did not execute, where Below is the round it stood
// at. Installing the round immediately above Below is contiguous progress and records nothing.
func (db BoltDB) RecordCheckpointReplayGap(below, round uint64) (*CheckpointReplayGap, error) {
	if round <= below+1 {
		return db.ReadCheckpointReplayGap()
	}
	var out *CheckpointReplayGap
	err := db.db.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return errNoSafetyBucket
		}
		var prior *CheckpointReplayGap
		if raw := b.Get(replayPositionKey); raw != nil {
			var recorded CheckpointReplayGap
			if err := types.Cbor.Unmarshal(raw, &recorded); err != nil {
				return fmt.Errorf("reading the recorded replay gap: %w", err)
			}
			prior = &recorded
		}
		gap := MergeCheckpointReplayGap(prior, below, round)
		if gap == nil {
			return nil
		}
		if gap.Gaps == ^uint64(0) {
			return errors.New("replay gap count overflow")
		}
		encoded, err := types.Cbor.Marshal(gap)
		if err != nil {
			return err
		}
		if err := b.Put(replayPositionKey, encoded); err != nil {
			return err
		}
		out = gap
		return nil
	})
	return out, err
}

// ReadCheckpointReplayGap returns the recorded gap, or nil when this store has
// only ever advanced over blocks it executed: then its committed round is its
// contiguous round.
func (db BoltDB) ReadCheckpointReplayGap() (*CheckpointReplayGap, error) {
	var out *CheckpointReplayGap
	err := db.db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return nil
		}
		raw := b.Get(replayPositionKey)
		if raw == nil {
			return nil
		}
		var gap CheckpointReplayGap
		if err := types.Cbor.Unmarshal(raw, &gap); err != nil {
			return fmt.Errorf("reading the recorded replay gap: %w", err)
		}
		out = &gap
		return nil
	})
	return out, err
}

// replayGapStore is the durable half of the replay position, implemented by the
// bolt store. The in-memory stores of the storage tests keep no gap: they never
// reopen, so there is nothing to survive.
type replayGapStore interface {
	ReadCheckpointReplayGap() (*CheckpointReplayGap, error)
	RecordCheckpointReplayGap(below, round uint64) (*CheckpointReplayGap, error)
}

// CheckpointReplayGap reports the gap this store recorded, if it can keep one.
func (x *BlockStore) CheckpointReplayGap() *CheckpointReplayGap {
	s, ok := x.storage.(replayGapStore)
	if !ok {
		return nil
	}
	gap, err := s.ReadCheckpointReplayGap()
	if err != nil {
		x.log.Warn("reading the checkpoint replay position", "error", err)
		return nil
	}
	return gap
}

// RecordCheckpointReplay records a recovery that installed round over blocks the store did not execute, so the position survives a reopen.
// A store that keeps no record says so, and the caller holds the record for the life of the process instead.
func (x *BlockStore) RecordCheckpointReplay(below, round uint64) (*CheckpointReplayGap, bool) {
	s, ok := x.storage.(replayGapStore)
	if !ok {
		return nil, false
	}
	gap, err := s.RecordCheckpointReplayGap(below, round)
	if err != nil {
		x.log.Error("recording the checkpoint replay position", "error", err)
		return nil, false
	}
	return gap, true
}
