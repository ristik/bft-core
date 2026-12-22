package storage

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

const (
	cutEnvelopeVersion = byte(1)
	cutArrayHeader     = byte(0x84) // DurableCut is a four-item CBOR array.
	cutEnvelopeHeader  = 1 + sha256.Size + 1
)

var cutControlPrefix = []byte("p85/control-blob/")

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
	if len(control) == 0 || !bytes.Equal(key, cutControlKey(control)) {
		return fmt.Errorf("%w: invalid control blob", ErrCutCorrupt)
	}
	return putExactHistory(meta, key, control)
}

// internCut replaces only the raw first array item. The original CBOR array
// header and trailing items are retained byte-for-byte; no protocol value is
// re-encoded. The caller has already marshalled and validated the cut.
func internCut(meta metadataBucket, raw []byte) ([]byte, error) {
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
func resolveCutControl(history historySnapshot, raw []byte) (key, control []byte, err error) {
	if !isInternedCut(raw) || len(raw) <= cutEnvelopeHeader || raw[cutEnvelopeHeader-1] != cutArrayHeader {
		return nil, nil, fmt.Errorf("%w: invalid control reference", ErrCutCorrupt)
	}
	key = append(bytes.Clone(cutControlPrefix), raw[1:1+sha256.Size]...)
	control, err = history.value(key)
	if err != nil {
		return nil, nil, err
	}
	if len(control) == 0 || !bytes.Equal(key, cutControlKey(control)) {
		return nil, nil, fmt.Errorf("%w: missing or mismatched control blob", ErrCutCorrupt)
	}
	return key, control, nil
}

// materializeCut restores the exact wire encoding, including the original
// control item. Every retained cut in the fresh store uses a reference.
func materializeCut(history historySnapshot, raw []byte) ([]byte, error) {
	_, control, err := resolveCutControl(history, raw)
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

func decodeCut(history historySnapshot, raw []byte) (cut DurableCut, err error) {
	value, err := materializeCut(history, raw)
	if err != nil {
		return cut, err
	}
	err = basetypes.Cbor.Unmarshal(value, &cut)
	return cut, err
}
