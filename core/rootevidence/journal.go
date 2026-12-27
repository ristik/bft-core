package rootevidence

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sync"
	"sync/atomic"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
)

// Export limits: a page is clamped to them before anything is read or allocated.
const (
	MaxPageRecords = 64
	MaxPageBytes   = 256 << 10
	// DefaultBudget covers a four-week epoch of 21 authors at the sampled rate
	// in the validator handbook. It bounds encoded bytes rather than disk allocation.
	DefaultBudget uint64 = 32 << 30
)

// ErrBudget is returned when a new record would exceed the journal's budget. A rolling journal uses a separate reserve for pairs.
var ErrBudget = errors.New("rootevidence: journal budget exhausted")

// Result is what Record did with an observation.
type Result int

const (
	// Stored is the first statement of a slot.
	Stored Result = iota + 1
	// Duplicate is a statement already held (the same preimage, possibly another signature encoding).
	Duplicate
	// Paired is the first different statement of a slot: the pair now exists.
	Paired
	// AlreadyPaired is a further variant of a slot that already has its pair; it adds no new offence and is not kept.
	AlreadyPaired
)

// SlotRecord is what the journal holds for a slot: the first authenticated statement and, once one arrives, the first different one.
type SlotRecord struct {
	_        struct{} `cbor:",toarray"`
	Author   string
	Key      []byte
	Epoch    uint64
	Round    uint64
	First    Statement
	Second   *Statement
	FirstSeq uint64 // the event sequence of the first statement
	PairSeq  uint64 // the event sequence of the pair, 0 while there is none
}

// Paired reports whether the slot holds two different statements.
func (r *SlotRecord) Paired() bool { return r.Second != nil }

// Page is one bounded export. NextSeq is the cursor to pass back and More says the page stopped at a limit.
// Gap marks pruned events in the requested range or any budget refusal in the journal's history.
// A refused vote has no event sequence, so BudgetRefusals applies to every cursor.
type Page struct {
	OldestSeq      uint64
	NextSeq        uint64
	Records        []*SlotRecord
	More           bool
	Gap            bool
	BudgetRefusals uint64 // cumulative for this journal, independent of the export cursor
	prunedGap      bool
}

// Journal holds authenticated statements. The running observer batches ordinary votes and syncs new pairs.
type Journal struct {
	db             keyvaluedb.KeyValueDB
	budget         uint64
	rolling        *rollingJournal
	m              sync.Mutex
	budgetRefusals atomic.Uint64
	conflicts      atomic.Uint64
}

var (
	keyConflicts      = []byte("m/conflicts")
	keySeq            = []byte("m/seq")
	keyBytes          = []byte("m/bytes")
	keyFloor          = []byte("m/floor") // the highest event sequence ever pruned
	keyBudgetRefusals = []byte("m/budget-refusals")
)

// NewJournal opens the journal on db. budget is the local size budget in bytes (0 selects DefaultBudget).
func NewJournal(db keyvaluedb.KeyValueDB, budget uint64) (*Journal, error) {
	if db == nil {
		return nil, errors.New("rootevidence: no database")
	}
	if budget == 0 {
		budget = DefaultBudget
	}
	var refusals uint64
	if _, err := db.Read(keyBudgetRefusals, &refusals); err != nil {
		return nil, fmt.Errorf("reading evidence budget refusals: %w", err)
	}
	var conflicts uint64
	if _, err := db.Read(keyConflicts, &conflicts); err != nil {
		return nil, fmt.Errorf("reading evidence conflict count: %w", err)
	}
	j := &Journal{db: db, budget: budget}
	j.conflicts.Store(conflicts)
	j.budgetRefusals.Store(refusals)
	return j, nil
}

// Conflicts counts first pair transitions recorded since conflict reporting was enabled.
// Like budget refusals, it survives restart and subsequent removal of the slot.
func (j *Journal) Conflicts() uint64 { return j.conflicts.Load() }

// BudgetRefusals is the cumulative number of budget refusals durably recorded by this journal.
func (j *Journal) BudgetRefusals() uint64 { return j.budgetRefusals.Load() }

// Budget is the effective cap on encoded bytes, including when a caller selects the default.
func (j *Journal) Budget() uint64 { return j.budget }

func slotKey(s Slot) []byte {
	k := make([]byte, 0, 18+len(s.Author))
	k = append(k, 's', '/')
	k = binary.BigEndian.AppendUint64(k, s.Epoch)
	k = binary.BigEndian.AppendUint64(k, s.Round)
	return append(k, s.Author...)
}

func seqKey(seq uint64) []byte { return binary.BigEndian.AppendUint64([]byte("q/"), seq) }

func readCounter(tx keyvaluedb.DBTransaction, key []byte) (uint64, error) {
	var v uint64
	if _, err := tx.Read(key, &v); err != nil {
		return 0, err
	}
	return v, nil
}

// Record commits the observation. The slot's first statement, the pair, the event index and the size account are written in one transaction;
// replaying an observation is idempotent.
func (j *Journal) Record(o *Observation) (Result, error) {
	return j.recordWithCertificate(o, nil, true)
}

// recordWithCertificate commits both halves together. A received vote still has
// priority when only it fits. A pair derived entirely from certificates is atomic.
func (j *Journal) recordWithCertificate(o, other *Observation, received bool) (result Result, err error) {
	if j.rolling != nil {
		defer j.recoverStore(&err)
	}
	j.m.Lock()
	defer j.m.Unlock()
	tx, err := j.db.StartTx()
	if err != nil {
		return 0, err
	}
	var state *rollingState
	if j.rolling != nil {
		next := *j.rolling.state.Load()
		next.remaining = maxRollStep
		state = &next
	}
	defer tx.Rollback() //nolint:errcheck // also releases the transaction on error
	res, err := j.recordObservation(tx, o, state, other != nil)
	if received && errors.Is(err, ErrBudget) {
		return res, j.commitBudgetRefusal(tx)
	}
	if err != nil {
		return res, err
	}
	if other == nil || res == Paired || res == AlreadyPaired {
		if res == Duplicate || res == AlreadyPaired {
			return res, nil
		}
		return j.commitObservation(tx, res, state)
	}
	pair, err := j.recordObservation(tx, other, state, false)
	if err != nil {
		if received && errors.Is(err, ErrBudget) {
			if state != nil && res == Stored {
				// Neither half of a new pair may leak into the single-vote budget.
				if err := tx.Rollback(); err != nil {
					return 0, err
				}
				tx, err = j.db.StartTx()
				if err != nil {
					return 0, err
				}
				defer tx.Rollback() //nolint:errcheck
			}
			return res, j.commitBudgetRefusal(tx)
		}
		return 0, err
	}
	if res == Duplicate && pair == Duplicate {
		return res, nil
	}
	return j.commitObservation(tx, pair, state)
}

func (j *Journal) commitObservation(tx keyvaluedb.DBTransaction, res Result, state *rollingState) (Result, error) {
	if state != nil {
		if err := j.saveRolling(tx, state); err != nil {
			return 0, err
		}
	}
	if res != Paired {
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		if state != nil {
			j.rolling.state.Store(state)
		}
		return res, nil
	}
	count := j.conflicts.Load() + 1
	if err := tx.Write(keyConflicts, count); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	j.conflicts.Store(count)
	if state != nil {
		j.rolling.state.Store(state)
		return res, j.rolling.db.Sync()
	}
	return res, nil
}

func (j *Journal) recordObservation(tx keyvaluedb.DBTransaction, o *Observation, state *rollingState, pairFirst bool) (Result, error) {
	raw, err := types.Cbor.Marshal(o)
	if err != nil {
		return 0, err
	}
	if len(raw) > MaxStatementBytes {
		return 0, ErrTooLarge
	}
	return j.record(tx, o, uint64(len(raw)), state, pairFirst)
}

// commitBudgetRefusal records just the coverage loss. It neither consumes
// evidence space nor changes the event sequence of the refused observation.
func (j *Journal) commitBudgetRefusal(tx keyvaluedb.DBTransaction) error {
	n, err := readCounter(tx, keyBudgetRefusals)
	if err != nil {
		return errors.Join(ErrBudget, err)
	}
	n += min(1, math.MaxUint64-n)
	if err := tx.Write(keyBudgetRefusals, n); err != nil {
		return errors.Join(ErrBudget, err)
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(ErrBudget, err)
	}
	j.budgetRefusals.Store(n)
	return ErrBudget
}

// deferCertificateEvent saves the outstanding check, advances the new-event
// cursor, and records the existing budget coverage marker in one transaction.
func (j *Journal) deferCertificateEvent(cursor, pending []byte, seq uint64) (err error) {
	if j.rolling != nil {
		defer j.recoverStore(&err)
	}
	j.m.Lock()
	defer j.m.Unlock()
	tx, err := j.db.StartTx()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if j.rolling == nil {
		if err := tx.Write(pending, true); err != nil {
			return err
		}
	}
	if err := tx.Write(cursor, seq); err != nil {
		return err
	}
	if err := j.commitBudgetRefusal(tx); err != ErrBudget {
		return err
	}
	return nil
}

func (j *Journal) record(tx keyvaluedb.DBTransaction, o *Observation, size uint64, state *rollingState, pairFirst bool) (Result, error) {
	key := slotKey(o.Slot())
	var rec SlotRecord
	found, err := tx.Read(key, &rec)
	if err != nil {
		return 0, err
	}
	seq, err := readCounter(tx, keySeq)
	if err != nil {
		return 0, err
	}
	used, err := readCounter(tx, keyBytes)
	if err != nil {
		return 0, err
	}
	d := o.S.Digest()
	if found {
		if !bytes.Equal(rec.Key, o.Key) {
			return 0, fmt.Errorf("rootevidence: key of %s in epoch %d differs from the held one", o.Author, o.Epoch)
		}
		if d == rec.First.Digest() || (rec.Second != nil && d == rec.Second.Digest()) {
			return Duplicate, nil
		}
		if rec.Second != nil {
			return AlreadyPaired, nil
		}
	}
	if state != nil {
		if err := j.admit(tx, state, o, &rec, size, &used, found, pairFirst); err != nil {
			return 0, err
		}
	} else if used+size > j.budget {
		return 0, ErrBudget
	}
	seq++
	if found {
		st := o.S
		rec.Second, rec.PairSeq = &st, seq
	} else {
		rec = SlotRecord{Author: o.Author, Key: o.Key, Epoch: o.Epoch, Round: o.Round, First: o.S, FirstSeq: seq}
	}
	for _, w := range []struct {
		k []byte
		v any
	}{{key, &rec}, {seqKey(seq), key}, {keySeq, seq}, {keyBytes, used + size}} {
		if err := tx.Write(w.k, w.v); err != nil {
			return 0, err
		}
	}
	if found {
		return Paired, nil
	}
	return Stored, nil
}

// Get returns the record of a slot.
func (j *Journal) Get(s Slot) (record *SlotRecord, err error) {
	if j.rolling != nil {
		defer j.recoverStore(&err)
	}
	var rec SlotRecord
	found, err := j.db.Read(slotKey(s), &rec)
	if err != nil || !found {
		return nil, err
	}
	return &rec, nil
}

// Export returns the records of the events after afterSeq, at most limit of them (clamped to MaxPageRecords) and MaxPageBytes. A slot appears
// at each of its events with its state at the time of the read; a consumer merges by slot.
func (j *Journal) Export(afterSeq uint64, limit int) (*Page, error) {
	if limit <= 0 || limit > MaxPageRecords {
		limit = MaxPageRecords
	}
	next, err := j.NextSeq()
	if err != nil {
		return nil, err
	}
	page := &Page{NextSeq: afterSeq}
	first := true
	size := 0
	// An iterator holds a bolt read transaction until it is closed, and a second read begun while it is open
	// deadlocks if a writer is waiting to remap the file (the waiting writer blocks new readers, and it waits for
	// the open one). So the keys are collected first, the iterator is closed, and only then are records read.
	type entry struct {
		seq uint64
		key []byte
		err error // a malformed index value is reported only if the exporter reaches this entry
	}
	from := uint64(0) // the iterator starts after this sequence
	for done := false; !done; {
		var batch []entry
		exhausted := true
		it := j.db.Find(seqKey(from))
		for ; it.Valid(); it.Next() {
			k := it.Key()
			if !bytes.HasPrefix(k, []byte("q/")) || len(k) != 10 {
				break
			}
			seq := binary.BigEndian.Uint64(k[2:])
			if first {
				page.OldestSeq, first = seq, false
			}
			if seq <= afterSeq {
				continue
			}
			if len(batch) > limit {
				exhausted = false
				break
			}
			var sk []byte
			err := it.Value(&sk)
			batch = append(batch, entry{seq, bytes.Clone(sk), err})
		}
		if err := it.Close(); err != nil {
			return nil, err
		}
		if exhausted {
			done = true
		} else {
			from = batch[len(batch)-1].seq + 1
		}
		for _, e := range batch {
			if len(page.Records) >= limit {
				page.More = true
				done = true
				break
			}
			if e.err != nil {
				return nil, e.err
			}
			var rec SlotRecord
			if found, err := j.db.Read(e.key, &rec); err != nil {
				return nil, err
			} else if !found {
				continue
			}
			raw, err := types.Cbor.Marshal(&rec)
			if err != nil {
				return nil, err
			}
			if size+len(raw) > MaxPageBytes && len(page.Records) > 0 {
				page.More = true
				done = true
				break
			}
			size += len(raw)
			page.Records = append(page.Records, &rec)
			page.NextSeq = e.seq
		}
	}
	if first {
		page.OldestSeq = next + 1 // nothing is held
	}
	var floor uint64
	if _, err := j.db.Read(keyFloor, &floor); err != nil {
		return nil, err
	}
	page.prunedGap = afterSeq < floor
	page.BudgetRefusals = j.BudgetRefusals()
	page.Gap = page.prunedGap || page.BudgetRefusals != 0
	if page.prunedGap {
		page.NextSeq = max(page.NextSeq, page.OldestSeq-1)
	}
	if !page.More && !page.prunedGap {
		page.NextSeq = max(page.NextSeq, next)
	}
	return page, nil
}

// NextSeq is the highest event sequence assigned so far (monotone across restarts).
func (j *Journal) NextSeq() (uint64, error) {
	var v uint64
	if _, err := j.db.Read(keySeq, &v); err != nil {
		return 0, err
	}
	return v, nil
}

// Used is the sum of the record encodings held, the quantity the budget bounds.
func (j *Journal) Used() (uint64, error) {
	if j.rolling != nil {
		return j.rolling.state.Load().UsedBytes, nil
	}
	var v uint64
	if _, err := j.db.Read(keyBytes, &v); err != nil {
		return 0, err
	}
	return v, nil
}

// Delete removes a slot and its events. It is the pruning primitive: the caller (Prune) decides, from certified state, that no obligation
// needs the record any more.
func (j *Journal) Delete(s Slot) error {
	j.m.Lock()
	defer j.m.Unlock()
	tx, err := j.db.StartTx()
	if err != nil {
		return err
	}
	var rec SlotRecord
	found, err := tx.Read(slotKey(s), &rec)
	if err != nil || !found {
		_ = tx.Rollback()
		return err
	}
	used, err := readCounter(tx, keyBytes)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	size := recordSize(&rec)
	for _, seq := range []uint64{rec.FirstSeq, rec.PairSeq} {
		if seq != 0 {
			if err := tx.Delete(seqKey(seq)); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
	}
	if err := tx.Delete(slotKey(s)); err != nil {
		_ = tx.Rollback()
		return err
	}
	floor, err := readCounter(tx, keyFloor)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	for _, w := range []struct {
		k []byte
		v uint64
	}{{keyBytes, used - min(used, size)}, {keyFloor, max(floor, rec.FirstSeq, rec.PairSeq)}} {
		if err := tx.Write(w.k, w.v); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// recordSize is the account of a slot record: what Record added for its statements.
func recordSize(r *SlotRecord) uint64 {
	n := uint64(0)
	o := Observation{Author: r.Author, Key: r.Key, Epoch: r.Epoch, Round: r.Round, S: r.First}
	if raw, err := types.Cbor.Marshal(&o); err == nil {
		n += uint64(len(raw))
	}
	if r.Second != nil {
		o.S = *r.Second
		if raw, err := types.Cbor.Marshal(&o); err == nil {
			n += uint64(len(raw))
		}
	}
	return n
}
