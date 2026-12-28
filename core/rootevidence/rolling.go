package rootevidence

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"log/slog"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
)

const (
	// The separate reserve never competes with the rolling window.
	PairReserve = 16 << 20
	maxRollStep = 256
)

var (
	keyClean    = []byte("m/clean")
	keyRolling  = []byte("m/rolling")
	roundPrefix = []byte("r/")
	ErrOldRound = errors.New("vote precedes the retained rounds")
)

// The round index contains only unpaired slots. Paired records remain in the
// existing slot and event indexes so old journal readers can still scan them.
type rollingState struct {
	Oldest    uint64
	Through   uint64
	Dropped   uint64
	PairBytes uint64
	UsedBytes uint64
	// Upgrade an existing journal in bounded pages. New writes index themselves.
	LegacyCursor []byte
	LegacyEnd    uint64
	remaining    int // work left in this transaction, never persisted
}

type rollingJournal struct {
	db       *boltdb.BoltDB
	state    atomic.Pointer[rollingState]
	reserve  uint64
	poisoned atomic.Bool
}

// CheckJournalFile runs in an isolated process. bbolt.Check starts its own
// goroutine, so recovery in its caller cannot contain a panic in that goroutine.
func CheckJournalFile(path string) (bool, error) {
	// The writer always loads the freelist, even after a clean shutdown.
	// Load it here too, before the clean shortcut and before tx.Check can
	// panic in a goroutine whose deferred close looks like success.
	db, err := bolt.Open(path, 0600, &bolt.Options{
		ReadOnly: true, PreLoadFreelist: true, Timeout: 3 * time.Second,
	})
	if err != nil {
		return errors.Is(err, bolt.ErrInvalid) || errors.Is(err, bolt.ErrChecksum), err
	}
	defer db.Close()
	var damaged bool
	err = db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte("default"))
		if bucket != nil && len(bucket.Get(keyClean)) != 0 {
			return nil
		}
		var first error
		for err := range tx.Check() {
			if first == nil {
				first = err
			}
		}
		damaged = first != nil
		return first
	})
	return damaged, err
}

// JournalCheck returns whether the file is damaged. An unavailable check or
// a lock failure must never cause the existing file to be renamed.
type JournalCheck func(context.Context, string) (bool, error)

func newRollingJournal(budget uint64) *Journal {
	if budget == 0 {
		budget = DefaultBudget
	}
	r := &rollingJournal{reserve: PairReserve}
	r.state.Store(&rollingState{})
	return &Journal{budget: budget, rolling: r}
}

// OpenRollingJournal is the synchronous entry point for fixtures and tools.
// Running roots use NewRollingObserver so recovery runs in the worker.
func OpenRollingJournal(path string, budget uint64, log *slog.Logger) (*Journal, error) {
	j := newRollingJournal(budget)
	if err := j.openRolling(context.Background(), path, log, nil); err != nil {
		return nil, err
	}
	return j, nil
}

func (j *Journal) openRolling(ctx context.Context, path string, log *slog.Logger, check JournalCheck) error {
	if log == nil {
		log = slog.Default()
	}
	var damaged bool
	var err error
	if info, statErr := os.Stat(path); statErr == nil && info.Size() > 0 && check != nil {
		damaged, err = check(ctx, path)
	} else if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err == nil && !damaged {
		damaged, err = j.openStore(path)
	}
	if !damaged {
		return err
	}
	saved := fmt.Sprintf("%s.corrupt-%d", path, time.Now().UnixNano())
	if moveErr := os.Rename(path, saved); moveErr != nil {
		return errors.Join(err, moveErr)
	}
	log.Warn("damaged evidence journal set aside, starting a fresh journal", "saved", saved, "error", err)
	_, err = j.openStore(path)
	return err
}

func (j *Journal) openStore(path string) (damaged bool, err error) {
	defer j.recoverStore(&err)
	db, err := boltdb.NewUnsynced(path)
	if err != nil {
		return errors.Is(err, bolt.ErrInvalid) || errors.Is(err, bolt.ErrChecksum), err
	}
	loaded, err := NewJournal(db, j.budget)
	var state rollingState
	if err == nil {
		var found bool
		found, err = db.Read(keyRolling, &state)
		if !found && err == nil {
			state.LegacyEnd, err = loaded.NextSeq()
			if state.LegacyEnd != 0 {
				state.LegacyCursor = []byte("s/")
			}
		}
	}
	if err == nil {
		state.UsedBytes, err = loaded.Used()
	}
	if err != nil {
		if closeErr := db.Close(); closeErr != nil {
			return false, errors.Join(err, closeErr)
		}
		var ioErr syscall.Errno
		return !errors.As(err, &ioErr), err
	}
	// Invalidate the clean mark durably before any unsynced journal writes.
	if err = db.Delete(keyClean); err == nil {
		err = db.Sync()
	}
	if err != nil {
		return false, errors.Join(err, db.Close())
	}
	j.db, j.rolling.db = db, db
	j.rolling.state.Store(&state)
	j.conflicts.Store(loaded.Conflicts())
	j.budgetRefusals.Store(loaded.BudgetRefusals())
	return false, nil
}

// A panicking bbolt call may have left a lock held. Do not retry, close or
// mark that handle clean. The next process will check the unclean file.
func (j *Journal) recoverStore(err *error) {
	if value := recover(); value != nil {
		j.rolling.poisoned.Store(true)
		*err = fmt.Errorf("evidence store panic: %v", value)
	}
}

// Close syncs the journal before publishing a clean shutdown marker.
func (j *Journal) Close() (err error) {
	defer j.recoverStore(&err)
	db := j.rolling.db
	if db == nil || j.rolling.poisoned.Load() {
		return nil
	}
	if err = db.Sync(); err == nil {
		if err = db.Write(keyClean, true); err == nil {
			err = db.Sync()
		}
	}
	return errors.Join(err, db.Close())
}

func (j *Journal) OldestRound() uint64 {
	if j.rolling == nil {
		return 0
	}
	return j.rolling.state.Load().Oldest
}

func (j *Journal) PairBytes() uint64 {
	if j.rolling == nil {
		return 0
	}
	return j.rolling.state.Load().PairBytes
}

func (j *Journal) DroppedRounds() uint64 {
	if j.rolling == nil {
		return 0
	}
	return j.rolling.state.Load().Dropped
}

func pairKey(s Slot) []byte {
	key := binary.BigEndian.AppendUint64([]byte("p/"), s.Round)
	return append(key, s.Author...)
}

func roundKey(s Slot) []byte {
	key := binary.BigEndian.AppendUint64([]byte("r/"), s.Round)
	return append(key, s.Author...)
}

// indexLegacy walks at most one page per worker step. Only pre-upgrade pairs
// need accounting. A single promoted during the upgrade already paid its reserve.
func (s *rollingState) indexLegacy(tx *boltdb.Tx) error {
	for range maxRollStep {
		var rec SlotRecord
		key, err := tx.Seek([]byte("s/"), s.LegacyCursor, &rec)
		if err != nil {
			return err
		}
		if key == nil {
			s.LegacyCursor = nil
			break
		}
		s.LegacyCursor = append(key, 0)
		if rec.Paired() {
			if rec.PairSeq <= s.LegacyEnd {
				s.PairBytes += recordSize(&rec)
				if err := tx.Write(pairKey(Slot{rec.Author, rec.Epoch, rec.Round}), key); err != nil {
					return err
				}
			}
		} else if rec.FirstSeq <= s.LegacyEnd {
			if err := tx.Write(roundKey(Slot{rec.Author, rec.Epoch, rec.Round}), key); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *rollingState) first(tx *boltdb.Tx) (uint64, error) {
	var key []byte
	index, err := tx.Seek(roundPrefix, roundPrefix, &key)
	if err != nil || index == nil {
		return 0, err
	}
	if len(index) < 10 {
		return 0, errors.New("invalid evidence round index")
	}
	return binary.BigEndian.Uint64(index[2:]), nil
}

// Drop only complete rounds. The upper bound covers all supported committees.
// A larger or malformed round is left intact rather than partially discarded.
func (s *rollingState) dropOldest(tx *boltdb.Tx, before uint64, used *uint64) error {
	round, err := s.first(tx)
	if err != nil {
		return err
	}
	if round == 0 || round >= before || s.LegacyCursor != nil {
		return ErrBudget
	}
	prefix := binary.BigEndian.AppendUint64([]byte("r/"), round)
	var indexes, slots [][]byte
	for start := prefix; ; {
		var slot []byte
		key, err := tx.Seek(prefix, start, &slot)
		if err != nil {
			return err
		}
		if key == nil {
			break
		}
		if len(indexes) == s.remaining {
			return ErrBudget
		}
		indexes = append(indexes, key)
		slots = append(slots, slot)
		start = append(key, 0)
	}
	floor, err := readCounter(tx, keyFloor)
	if err != nil {
		return err
	}
	for i, slot := range slots {
		var rec SlotRecord
		found, err := tx.Read(slot, &rec)
		if err != nil {
			return err
		}
		if !found || rec.Paired() || rec.Round != round {
			return errors.New("inconsistent evidence round index")
		}
		for _, key := range [][]byte{indexes[i], slot, seqKey(rec.FirstSeq)} {
			if err := tx.Delete(key); err != nil {
				return err
			}
		}
		*used -= min(*used, recordSize(&rec))
		floor = max(floor, rec.FirstSeq)
	}
	s.remaining -= len(slots)
	if err := tx.Write(keyBytes, *used); err != nil {
		return err
	}
	s.Through = round
	s.Dropped++
	return tx.Write(keyFloor, floor)
}

func (j *Journal) saveRolling(tx keyvaluedb.DBTransaction, state *rollingState) error {
	oldest, err := state.first(tx.(*boltdb.Tx))
	if err != nil {
		return err
	}
	state.Oldest = oldest
	state.remaining = 0
	state.UsedBytes, err = readCounter(tx, keyBytes)
	if err != nil {
		return err
	}
	return tx.Write(keyRolling, state)
}

func (j *Journal) admit(tx keyvaluedb.DBTransaction, state *rollingState, o *Observation, rec *SlotRecord, size uint64, used *uint64, found, pairFirst bool) error {
	index := roundKey(o.Slot())
	if found {
		pairSize := recordSize(rec) + size
		if state.PairBytes+pairSize > j.rolling.reserve {
			return ErrBudget
		}
		state.PairBytes += pairSize
		if err := tx.Delete(index); err != nil {
			return err
		}
		return tx.Write(pairKey(o.Slot()), slotKey(o.Slot()))
	}
	if o.Round <= state.Through || o.Round < state.Oldest {
		return ErrOldRound
	}
	var existing []byte
	for _, key := range [][]byte{index, pairKey(o.Slot())} {
		if ok, err := tx.Read(key, &existing); err != nil {
			return err
		} else if ok {
			return ErrOldRound // one author cannot occupy multiple slots in this round
		}
	}
	if pairFirst {
		return nil
	}
	if size > j.budget {
		return ErrBudget
	}
	for *used-min(*used, state.PairBytes)+size > j.budget {
		if err := state.dropOldest(tx.(*boltdb.Tx), o.Round, used); err != nil {
			return err
		}
	}
	return tx.Write(index, slotKey(o.Slot()))
}

// writeBatch commits at most one ordinary batch per tick. The worker has
// already handled conflicts, including those between two unflushed votes.
func (j *Journal) writeBatch(batch []*Observation, cursor *certificateScan) (kept uint64, err error) {
	defer j.recoverStore(&err)
	j.m.Lock()
	defer j.m.Unlock()
	state := *j.rolling.state.Load()
	state.remaining = maxRollStep
	if len(batch) == 0 && state.LegacyCursor == nil && (cursor == nil || !cursor.dirty) {
		return 0, nil
	}
	tx, err := j.db.StartTx()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if cursor != nil && cursor.dirty {
		if err := tx.Write(cursor.cursorKey, cursor.after); err != nil {
			return 0, err
		}
	}
	if state.LegacyCursor != nil {
		if err := state.indexLegacy(tx.(*boltdb.Tx)); err != nil {
			return 0, err
		}
	}
	var refused uint64
	for _, vote := range batch {
		result, err := j.recordObservation(tx, vote, &state, false)
		if errors.Is(err, ErrBudget) {
			refused++
			continue
		}
		if errors.Is(err, ErrOldRound) {
			continue
		}
		if err != nil {
			return 0, err
		}
		if result == Stored {
			kept++
		}
	}
	if refused != 0 {
		count := j.BudgetRefusals() + refused
		if err := tx.Write(keyBudgetRefusals, count); err != nil {
			return 0, err
		}
	}
	_, err = j.commitObservation(tx, Stored, &state)
	if err != nil {
		return 0, err
	}
	if cursor != nil {
		cursor.dirty = false
	}
	if refused != 0 {
		j.budgetRefusals.Add(refused)
		return kept, ErrBudget
	}
	return kept, nil
}
