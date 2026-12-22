package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

const (
	cutEnvelopeVersion = byte(1)
	cutArrayHeader     = byte(0x84) // DurableCut is a four-item CBOR array.
	cutEnvelopeHeader  = 1 + sha256.Size + 1
)

var (
	cutControlPrefix  = []byte("p85/control-blob/")
	errCutLayoutAhead = errors.New("root replica has an interned-cut layout not enabled in the durable store")
)

// enableCutInterning fences the old executable in the synced durable store
// before enabling references in its replica. The root is still starting and
// cannot sign. An interrupted upgrade leaves the old rows readable, and the
// next open completes the replica marker before starting its chain session.
// Offline imports continue to use legacy rows until opened as a root writer.
func (db BoltDB) enableCutInterning() error {
	for _, store := range []*bbolt.DB{db.boundary, db.db} {
		if err := markCutInterning(store); err != nil {
			return err
		}
	}
	return nil
}

func markCutInterning(store *bbolt.DB) error {
	var enabled bool
	if err := store.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		var err error
		enabled, err = cutInterningEnabled(meta)
		return err
	}); err != nil || enabled {
		return err
	}
	if err := store.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		version, err := readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		return writeUint64(meta, keyDbVersion, version|internedCutVersionBit)
	}); err != nil {
		return fmt.Errorf("enabling cut control interning: %w", err)
	}
	return nil
}

func cutInterningEnabled(meta metadataBucket) (bool, error) {
	if meta == nil {
		return false, errors.New("missing root metadata bucket")
	}
	version, err := readUint64(meta, keyDbVersion)
	return version&internedCutVersionBit != 0, err
}

// cutControlKey commits the exact encoded control item, independently of any
// protocol commitment. The prefix also puts blobs in the tracked metadata
// bucket, so a newly referenced blob projects with the cut that names it.
func cutControlKey(control []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("unicity/root-cut-control/v1\x00"))
	_, _ = h.Write(control)
	return h.Sum(bytes.Clone(cutControlPrefix))
}

func isInternedCut(raw []byte) bool {
	return len(raw) != 0 && raw[0] == cutEnvelopeVersion
}

func putCutControl(meta metadataBucket, key, control []byte) error {
	if old := meta.Get(key); old != nil {
		if !bytes.Equal(old, control) {
			return fmt.Errorf("%w: conflicting control blob", ErrCutCorrupt)
		}
		return nil
	}
	return meta.Put(key, control)
}

func putProjectedCutControl(meta metadataBucket, key, control []byte) error {
	enabled, err := cutInterningEnabled(meta)
	if err != nil {
		return err
	}
	if !enabled || len(control) == 0 || !bytes.Equal(key, cutControlKey(control)) {
		return fmt.Errorf("%w: invalid projected control blob", ErrCutCorrupt)
	}
	return putCutControl(meta, key, control)
}

// internCut replaces only the raw first array item. The original CBOR array
// header and trailing items are retained byte-for-byte; no protocol value is
// re-encoded. The caller has already marshalled and validated the cut.
func internCut(meta metadataBucket, raw []byte) ([]byte, error) {
	enabled, err := cutInterningEnabled(meta)
	if err != nil || !enabled {
		return raw, err
	}
	if len(raw) < 2 || raw[0] != cutArrayHeader {
		return nil, fmt.Errorf("%w: invalid cut encoding", ErrCutCorrupt)
	}
	decoder := cbor.NewDecoder(bytes.NewReader(raw[1:]))
	if err := decoder.Skip(); err != nil {
		return nil, fmt.Errorf("%w: invalid control item: %v", ErrCutCorrupt, err)
	}
	controlEnd := 1 + decoder.NumBytesRead()
	control := raw[1:controlEnd]
	key := cutControlKey(control)
	if err := putCutControl(meta, key, control); err != nil {
		return nil, err
	}
	envelope := make([]byte, 0, cutEnvelopeHeader+len(raw)-controlEnd)
	envelope = append(envelope, cutEnvelopeVersion)
	envelope = append(envelope, key[len(cutControlPrefix):]...)
	envelope = append(envelope, raw[0])
	return append(envelope, raw[controlEnd:]...), nil
}

// resolveCutControl checks both the storage layout and the referenced bytes.
// A missing blob is corruption of a retained cut, never an unavailable cut.
func resolveCutControl(meta metadataBucket, raw []byte) (key, control []byte, err error) {
	enabled, err := cutInterningEnabled(meta)
	if err != nil {
		return nil, nil, err
	}
	if !enabled || !isInternedCut(raw) || len(raw) <= cutEnvelopeHeader || raw[cutEnvelopeHeader-1] != cutArrayHeader {
		return nil, nil, fmt.Errorf("%w: invalid control reference", ErrCutCorrupt)
	}
	key = append(bytes.Clone(cutControlPrefix), raw[1:1+sha256.Size]...)
	control = meta.Get(key)
	if len(control) == 0 || !bytes.Equal(key, cutControlKey(control)) {
		return nil, nil, fmt.Errorf("%w: missing or mismatched control blob", ErrCutCorrupt)
	}
	return key, control, nil
}

// materializeCut restores the original legacy cut encoding, including the
// exact original control item. Legacy rows remain readable without conversion.
func materializeCut(meta metadataBucket, raw []byte) ([]byte, error) {
	if !isInternedCut(raw) {
		return raw, nil
	}
	_, control, err := resolveCutControl(meta, raw)
	if err != nil {
		return nil, err
	}
	decoder := cbor.NewDecoder(bytes.NewReader(control))
	if err := decoder.Skip(); err != nil || decoder.NumBytesRead() != len(control) {
		return nil, fmt.Errorf("%w: blob does not contain one control item", ErrCutCorrupt)
	}
	out := make([]byte, 0, 1+len(control)+len(raw)-cutEnvelopeHeader)
	out = append(out, raw[cutEnvelopeHeader-1])
	out = append(out, control...)
	return append(out, raw[cutEnvelopeHeader:]...), nil
}

func decodeCut(meta metadataBucket, raw []byte) (cut DurableCut, err error) {
	value, err := materializeCut(meta, raw)
	if err != nil {
		return cut, err
	}
	err = basetypes.Cbor.Unmarshal(value, &cut)
	return cut, err
}
