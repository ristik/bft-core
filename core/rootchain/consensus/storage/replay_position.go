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
// at. Installing the round immediately above Below is contiguous progress and records nothing. The recovery path does not use this: it commits
// the head and the position together (WriteRootReplay), and this entry point is for a store that records a position on its own.
func (db BoltDB) RecordCheckpointReplayGap(below, round uint64) (*CheckpointReplayGap, error) {
	if round <= below+1 {
		return db.ReadCheckpointReplayGap()
	}
	var out *CheckpointReplayGap
	err := db.db.Update(func(tx *bbolt.Tx) error {
		gap, err := mergeReplayGapTxResult(tx, below, round)
		if err != nil {
			return err
		}
		out = gap
		return nil
	})
	return out, err
}

// replayGapFault lets a test fail the replay write inside the root transaction, after the block has been written: the transaction then rolls
// back both, which is the window an unatomic implementation would leave open. No build sets it.
var replayGapFault func() error

// mergeReplayGapTx merges the position into the same transaction as the root block.
func mergeReplayGapTx(tx *bbolt.Tx, below, round uint64) error {
	_, err := mergeReplayGapTxResult(tx, below, round)
	return err
}

func mergeReplayGapTxResult(tx *bbolt.Tx, below, round uint64) (*CheckpointReplayGap, error) {
	if round <= below+1 {
		return nil, nil
	}
	if replayGapFault != nil {
		if err := replayGapFault(); err != nil {
			return nil, err
		}
	}
	b := tx.Bucket(bucketSafety)
	if b == nil {
		return nil, errNoSafetyBucket
	}
	var prior *CheckpointReplayGap
	if raw := b.Get(replayPositionKey); raw != nil {
		var recorded CheckpointReplayGap
		if err := types.Cbor.Unmarshal(raw, &recorded); err != nil {
			return nil, fmt.Errorf("reading the recorded replay gap: %w", err)
		}
		prior = &recorded
	}
	gap := MergeCheckpointReplayGap(prior, below, round)
	if gap == nil {
		return nil, nil
	}
	if gap.Gaps == ^uint64(0) {
		return nil, errors.New("replay gap count overflow")
	}
	encoded, err := types.Cbor.Marshal(gap)
	if err != nil {
		return nil, err
	}
	if err := b.Put(replayPositionKey, encoded); err != nil {
		return nil, err
	}
	return gap, nil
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

// replayGapStore is the durable half of the replay position, implemented by the bolt store.
type replayGapStore interface {
	ReadCheckpointReplayGap() (*CheckpointReplayGap, error)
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
