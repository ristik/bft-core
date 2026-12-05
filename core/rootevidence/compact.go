package rootevidence

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// CutReader reads an immutable retained cut by its authenticated coordinates.
type CutReader interface {
	GetCut(storage.CutKey) (storage.DurableCut, error)
}

// ErrCertificateUnavailable means a compacted vote could not be reconstructed from any supplied cut history.
var ErrCertificateUnavailable = errors.New("rootevidence: compacted vote certificate unavailable")

// compactSlot pins an already verified observation's complete encoding. The
// signed fields and signatures are rebuilt from the cut and checked against it.
// Its array arity differs from SlotRecord so readers without support fail closed.
type compactSlot struct {
	_                      struct{} `cbor:",toarray"`
	Author                 string
	Key                    []byte
	Epoch, Round, FirstSeq uint64
	Cut                    storage.CutKey
	Which                  uint8
	Config                 votesig.Config
	ObservationHash        [32]byte
}

func (r compactSlot) slot() Slot { return Slot{r.Author, r.Epoch, r.Round} }

func (r compactSlot) observation(reader CutReader) (*Observation, error) {
	cut, err := reader.GetCut(r.Cut)
	if err != nil {
		return nil, err
	}
	if r.Which > 1 {
		return nil, ErrCertificateUnavailable
	}
	v, err := certificateVote(cut.Certificates()[r.Which], r.Author)
	if err != nil {
		return nil, err
	}
	pv, seal, committing, err := rctypes.DomainBoundStatement(r.Config, v.VoteInfo, v.LedgerCommitInfo, len(v.SealSignature) != 0)
	if err != nil {
		return nil, err
	}
	o, err := normalize(v, &abdrc.SignedStatement{PV: pv, SealBytes: seal, Committing: committing, Key: r.Key})
	if err != nil {
		return nil, err
	}
	raw, err := types.Cbor.Marshal(o)
	if err != nil {
		return nil, err
	}
	if r.slot() != o.Slot() || sha256.Sum256(raw) != r.ObservationHash {
		return nil, ErrCertificateUnavailable
	}
	return o, nil
}

// WithCutReaders supplies snapshots for export and reconstruction. Configure it
// before sharing the journal with the observer or collection.
func (j *Journal) WithCutReaders(readers ...CutReader) *Journal {
	j.cutReaders = readers
	j.compacting = false
	return j
}

// WithCompaction enables removal of covered originals after both checked holders
// independently reproduce the exact original vote. Call it before starting the observer.
func (j *Journal) WithCompaction(primary storage.BoltDB, backup storage.IndependentCutSnapshot) *Journal {
	j.WithCutReaders(primary)
	if backup.ReadbackFor(primary) {
		j.cutReaders = append(j.cutReaders, backup)
		j.compacting = true
	}
	return j
}

type diskSlot struct {
	full    SlotRecord
	ref     *compactSlot
	charged uint64
}

func (r *diskSlot) UnmarshalCBOR(raw []byte) error {
	if err := types.Cbor.Unmarshal(raw, &r.full); err == nil {
		return nil
	}
	var ref compactSlot
	if err := types.Cbor.Unmarshal(raw, &ref); err != nil {
		return err
	}
	r.ref, r.charged = &ref, uint64(len(raw))
	return nil
}

func (j *Journal) fullRecord(row *diskSlot) (*SlotRecord, error) {
	if row.ref == nil {
		return &row.full, nil
	}
	for _, reader := range j.cutReaders {
		o, err := row.ref.observation(reader)
		if err == nil {
			return &SlotRecord{Author: o.Author, Key: o.Key, Epoch: o.Epoch, Round: o.Round,
				First: o.S, FirstSeq: row.ref.FirstSeq}, nil
		}
	}
	return nil, fmt.Errorf("%w: epoch %d round %d author %s", ErrCertificateUnavailable, row.ref.Epoch, row.ref.Round, row.ref.Author)
}

// compact replaces a standalone observation only after independently reconstructing
// its exact encoding from each holder. Replacing the row and usage are atomic.
func (j *Journal) compact(o *Observation, ref storage.CutCertificateRef, cfg votesig.Config) error {
	if !j.compacting {
		return nil
	}
	j.m.Lock()
	defer j.m.Unlock()
	key := slotKey(o.Slot())
	var row diskSlot
	found, err := j.db.Read(key, &row)
	if err != nil || !found || row.ref != nil || row.full.Paired() {
		return err
	}
	held := &Observation{Author: row.full.Author, Key: row.full.Key, Epoch: row.full.Epoch, Round: row.full.Round, S: row.full.First}
	if !held.SameEvidence(o) {
		return nil
	}
	raw, err := types.Cbor.Marshal(held)
	if err != nil {
		return err
	}
	link := compactSlot{Author: held.Author, Key: held.Key, Epoch: held.Epoch, Round: held.Round, FirstSeq: row.full.FirstSeq,
		Cut: ref.Cut, Which: ref.Index, Config: cfg, ObservationHash: sha256.Sum256(raw)}
	for _, reader := range j.cutReaders {
		if _, err := link.observation(reader); err != nil {
			return nil // a missing or different independent copy leaves the original in place
		}
	}
	compressed, err := types.Cbor.Marshal(&link)
	if err != nil || len(compressed) >= len(raw) {
		return err
	}
	return j.replaceSlot(key, &link, uint64(len(raw)), uint64(len(compressed)))
}

func (j *Journal) replaceSlot(key []byte, value any, oldSize, newSize uint64) error {
	tx, err := j.db.StartTx()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	used, err := readCounter(tx, keyBytes)
	if err != nil {
		return err
	}
	if err = tx.Write(key, value); err != nil {
		return err
	}
	if err = tx.Write(keyBytes, used-min(used, oldSize)+newSize); err != nil {
		return err
	}
	return tx.Commit()
}

// Materialize removes certificate references by expanding their exact votes into
// normal records. Run it before retiring the last cut copy used by this journal.
func (j *Journal) Materialize(ctx context.Context) (int, error) {
	var done int
	cursor := []byte("s/")
	for ctx.Err() == nil {
		var keys [][]byte
		it := j.db.Find(cursor)
		for ; it.Valid() && bytes.HasPrefix(it.Key(), []byte("s/")) && len(keys) < MaxPageRecords; it.Next() {
			keys = append(keys, bytes.Clone(it.Key()))
		}
		if err := it.Close(); err != nil {
			return done, err
		}
		if len(keys) == 0 {
			return done, nil
		}
		for _, key := range keys {
			changed, err := j.materializeOne(key)
			if err != nil {
				return done, err
			}
			if changed {
				done++
			}
		}
		cursor = append(keys[len(keys)-1], 0)
	}
	return done, ctx.Err()
}

func (j *Journal) materializeOne(key []byte) (bool, error) {
	j.m.Lock()
	defer j.m.Unlock()
	var row diskSlot
	found, err := j.db.Read(key, &row)
	if err != nil || !found || row.ref == nil {
		return false, err
	}
	rec, err := j.fullRecord(&row)
	if err != nil {
		return false, err
	}
	return true, j.replaceSlot(key, rec, row.charged, recordSize(rec))
}

func (j *Journal) readRecord(db interface {
	Read([]byte, any) (bool, error)
}, key []byte) (*SlotRecord, uint64, error) {
	var row diskSlot
	found, err := db.Read(key, &row)
	if err != nil || !found {
		return nil, 0, err
	}
	rec, err := j.fullRecord(&row)
	return rec, row.charged, err
}
