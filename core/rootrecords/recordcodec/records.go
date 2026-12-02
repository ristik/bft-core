// Package recordcodec encodes and decodes the frozen root-record payloads.
package recordcodec

import (
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// Root-record payloads are the kind's exact ABI vrword.Encode (all static). Kinds 1 to 5 are unchanged from rootrecords; kinds 6 to 9 are new.

// RecordWordTypes are the frozen word types of every kind: "bytes32", "uint64", "uint8", "bool", "uint16" (bitmap of at most 16 bits).
var RecordWordTypes = map[uint8][]string{
	RecSessionClosed:    {"bytes32"},
	RecAck:              {"bytes32", "uint64", "uint64", "uint64"},
	RecRecoveryAck:      {"bytes32", "bytes32", "uint64", "uint64", "uint64", "uint64", "uint64", "uint64", "uint64"},
	RecClosure:          {"bytes32", "uint64", "bytes32", "bytes32", "bytes32", "bytes32"},
	RecRetirement:       {"uint64", "uint64", "bytes32"},
	RecBoundary:         {"bytes32", "uint64", "uint64", "uint64", "uint64", "bool", "uint16"},
	RecOutputRejected:   {"bytes32", "uint8", "uint64", "uint16"},
	RecHolderRetirement: {"uint8", "uint64", "uint64", "bytes32"},
	RecPoPMissed:        {"bytes32", "uint64", "uint16"},
}

// CheckRecordPayload refuses a payload that is not exactly the kind's width or whose narrow vrword.Encode are not canonical.
func CheckRecordPayload(kind uint8, data []byte) error {
	ts, ok := RecordWordTypes[kind]
	if !ok {
		return fmt.Errorf("%w: record kind %d", vrword.ErrUnknownKind, kind)
	}
	if len(data) != 32*len(ts) {
		return fmt.Errorf("%w: kind %d carries %d bytes, want %d", vrword.ErrLength, kind, len(data), 32*len(ts))
	}
	for i, t := range ts {
		w := vrword.At(data, i)
		var err error
		switch t {
		case "uint64":
			_, err = vrword.WordUint(w, 64)
		case "uint8":
			_, err = vrword.WordUint(w, 8)
		case "uint16":
			_, err = vrword.WordUint(w, 16)
		case "bool":
			_, err = vrword.WordBool(w)
		}
		if err != nil {
			return fmt.Errorf("word %d: %w", i, err)
		}
	}
	return nil
}

// Boundary is record kind 6.
type Boundary struct {
	ResultID            vrword.Word `json:"-"`
	ChangesEpoch        uint64      `json:"changesEpoch"`
	InstalledRootEpoch  uint64      `json:"installedRootEpoch"`
	InstalledShardEpoch uint64      `json:"installedShardEpoch"`
	ActivationRound     uint64      `json:"activationRound"`
	Recovered           bool        `json:"recovered"`
	RejectedBitmap      uint16      `json:"rejectedBitmap"`
}

// Encode is the 224-byte payload.
func (b Boundary) Encode() []byte {
	return vrword.Encode(b.ResultID, vrword.U64(b.ChangesEpoch), vrword.U64(b.InstalledRootEpoch), vrword.U64(b.InstalledShardEpoch), vrword.U64(b.ActivationRound),
		vrword.BoolWord(b.Recovered), vrword.U64(uint64(b.RejectedBitmap)))
}

// DecodeBoundary is the strict decoder. A primary boundary installs J (installedRootEpoch == changesEpoch); a recovery installs K one
// epoch later (installedRootEpoch == changesEpoch + 1). The result id is nonzero.
func DecodeBoundary(data []byte) (Boundary, error) {
	var b Boundary
	if err := CheckRecordPayload(RecBoundary, data); err != nil {
		return b, err
	}
	b.ResultID = vrword.At(data, 0)
	b.ChangesEpoch, _ = vrword.WordU64(vrword.At(data, 1))
	b.InstalledRootEpoch, _ = vrword.WordU64(vrword.At(data, 2))
	b.InstalledShardEpoch, _ = vrword.WordU64(vrword.At(data, 3))
	b.ActivationRound, _ = vrword.WordU64(vrword.At(data, 4))
	b.Recovered, _ = vrword.WordBool(vrword.At(data, 5))
	bm, _ := vrword.WordU64(vrword.At(data, 6))
	b.RejectedBitmap = uint16(bm)
	if b.ResultID == (vrword.Word{}) {
		return b, fmt.Errorf("%w: zero result id", vrword.ErrRange)
	}
	want := b.ChangesEpoch
	if b.Recovered {
		want++
	}
	if b.InstalledRootEpoch != want || want < b.ChangesEpoch {
		return b, fmt.Errorf("%w: installed root epoch %d for changes epoch %d (recovered %v)", vrword.ErrRange, b.InstalledRootEpoch, b.ChangesEpoch, b.Recovered)
	}
	return b, nil
}

// OutputRejected is record kind 7.
type OutputRejected struct {
	ResultID    vrword.Word `json:"-"`
	Reason      uint8       `json:"reason"`
	MemberID    uint64      `json:"memberId"`
	ReadyBitmap uint16      `json:"readyBitmap"`
}

// Encode is the 128-byte payload.
func (o OutputRejected) Encode() []byte {
	return vrword.Encode(o.ResultID, vrword.U64(uint64(o.Reason)), vrword.U64(o.MemberID), vrword.U64(uint64(o.ReadyBitmap)))
}

// DecodeOutputRejected is the strict decoder: reason 1..3; memberId nonzero only for Invalid (the member the admission failure names,
// zero when it names none); readyBitmap only for Expired (bit i: the i-th successor member by ascending id was ready).
func DecodeOutputRejected(data []byte) (OutputRejected, error) {
	var o OutputRejected
	if err := CheckRecordPayload(RecOutputRejected, data); err != nil {
		return o, err
	}
	o.ResultID = vrword.At(data, 0)
	r, _ := vrword.WordU64(vrword.At(data, 1))
	o.Reason = uint8(r)
	o.MemberID, _ = vrword.WordU64(vrword.At(data, 2))
	bm, _ := vrword.WordU64(vrword.At(data, 3))
	o.ReadyBitmap = uint16(bm)
	switch {
	case o.ResultID == (vrword.Word{}):
		return o, fmt.Errorf("%w: zero result id", vrword.ErrRange)
	case o.Reason < RejExpired || o.Reason > RejInvalid:
		return o, fmt.Errorf("%w: reason %d", vrword.ErrRange, o.Reason)
	case o.MemberID != 0 && o.Reason != RejInvalid:
		return o, fmt.Errorf("%w: memberId outside Invalid", vrword.ErrRange)
	case o.ReadyBitmap != 0 && o.Reason != RejExpired:
		return o, fmt.Errorf("%w: readyBitmap outside Expired", vrword.ErrRange)
	}
	return o, nil
}

// HolderRetirement is record kind 8.
type HolderRetirement struct {
	Holder     uint8       `json:"holder"`
	ID         uint64      `json:"id"`
	Generation uint64      `json:"generation"`
	RefDigest  vrword.Word `json:"-"`
}

// Encode is the 128-byte payload.
func (h HolderRetirement) Encode() []byte {
	return vrword.Encode(vrword.U64(uint64(h.Holder)), vrword.U64(h.ID), vrword.U64(h.Generation), h.RefDigest)
}

// DecodeHolderRetirement is the strict decoder: holder < MAX_HOLDERS.
func DecodeHolderRetirement(data []byte) (HolderRetirement, error) {
	var h HolderRetirement
	if err := CheckRecordPayload(RecHolderRetirement, data); err != nil {
		return h, err
	}
	x, _ := vrword.WordU64(vrword.At(data, 0))
	if x >= MaxHolders {
		return h, fmt.Errorf("%w: holder %d", vrword.ErrRange, x)
	}
	h.Holder = uint8(x)
	h.ID, _ = vrword.WordU64(vrword.At(data, 1))
	h.Generation, _ = vrword.WordU64(vrword.At(data, 2))
	h.RefDigest = vrword.At(data, 3)
	return h, nil
}

// PoPMissed is record kind 9 (#1319): the members of a result's frozen roster whose handoff PoP miss a root quorum certified, bit i the i-th
// roster member (ascending staking id: VR's member order). It sits between the result's Expired OutputRejected and its SessionClosed, at
// their anchor, and only when a member is certified. deadline is the request's cutoff in root progress.
type PoPMissed struct {
	ResultID     vrword.Word `json:"-"`
	Deadline     uint64      `json:"deadline"`
	MissedBitmap uint16      `json:"missedBitmap"`
}

// Encode is the 96-byte payload.
func (m PoPMissed) Encode() []byte {
	return vrword.Encode(m.ResultID, vrword.U64(m.Deadline), vrword.U64(uint64(m.MissedBitmap)))
}

// DecodePoPMissed is the strict decoder: a nonzero result id and a nonzero bitmap.
func DecodePoPMissed(data []byte) (PoPMissed, error) {
	var m PoPMissed
	if err := CheckRecordPayload(RecPoPMissed, data); err != nil {
		return m, err
	}
	m.ResultID = vrword.At(data, 0)
	m.Deadline, _ = vrword.WordU64(vrword.At(data, 1))
	bm, _ := vrword.WordU64(vrword.At(data, 2))
	m.MissedBitmap = uint16(bm)
	switch {
	case m.ResultID == (vrword.Word{}):
		return m, fmt.Errorf("%w: zero result id", vrword.ErrRange)
	case m.MissedBitmap == 0:
		return m, fmt.Errorf("%w: an empty missed bitmap", vrword.ErrRange)
	}
	return m, nil
}

const (
	RecSessionClosed    uint8 = 1
	RecAck              uint8 = 2
	RecRecoveryAck      uint8 = 3
	RecClosure          uint8 = 4
	RecRetirement       uint8 = 5
	RecBoundary         uint8 = 6
	RecOutputRejected   uint8 = 7
	RecHolderRetirement uint8 = 8
	RecPoPMissed        uint8 = 9
	RejExpired          uint8 = 1
	RejInvalidated      uint8 = 2
	RejInvalid          uint8 = 3
	MaxHolders                = 8
)
