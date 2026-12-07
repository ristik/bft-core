// Package checkpoint is the checkpoint profile of the signed trust-base history: the descriptor whose hash a successor entry carries in StateHash, its
// strict codec, and the verification from an entry down to the EVM block and state root the handoff froze. The normative text is
// docs/design/utb-checkpoint.md; the shared vectors are testvectors/utb-checkpoint.
//
// The package is pure: it reads no store, clock or network. Successor is the one builder of a successor entry that consensus, the installers and
// the history call.
package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	// Domain is the first element of a descriptor.
	Domain = "UNICITY_UTB_CHECKPOINT"
	// Version is the only descriptor version.
	Version = 1
	// MaxBytes bounds an encoded descriptor: the longest valid encoding.
	MaxBytes = 326

	fieldCount      = 17
	hashLen         = sha256.Size
	maxShardIDBytes = 33 // the bits, a one bit as the end marker, and zeros to the byte: at most 263 bits
)

// The reasons a descriptor is refused, in the order they are looked for.
var (
	ErrEncoding = errors.New("utb checkpoint: not the deterministic encoding of a descriptor")
	ErrDomain   = errors.New("utb checkpoint: another domain")
	ErrVersion  = errors.New("utb checkpoint: unknown descriptor version")
	ErrLength   = errors.New("utb checkpoint: byte string of another length")
	ErrValue    = errors.New("utb checkpoint: value outside its range")
)

// Descriptor names the state a root handoff froze. Every field is a function of the executed state at the ordered handoff record H and of the finalized
// entry of the outgoing epoch. It holds nothing of the certificate that commits H, which honest nodes may hold in different valid forms.
type Descriptor struct {
	Network         uint64
	PreviousEntryID [hashLen]byte // EntryID of the outgoing epoch's entry
	OldEpoch        uint64
	NextEpoch       uint64
	OrderedRound    uint64        // root round of the block that orders H
	ActivationRound uint64        // first root round of NextEpoch
	RecordID        [hashLen]byte // ID of H
	HandoffRoot     [hashLen]byte // Unicity tree root of the executed state at H

	// The EVM shard the handoff froze and its input record in that state.
	Partition     uint64
	ShardID       []byte // types.ShardID.Bytes()
	ShardConfHash [hashLen]byte
	ShardRound    uint64        // IR.RoundNumber: a shard round, not a block number
	BlockHash     [hashLen]byte // IR.BlockHash
	StateRoot     [hashLen]byte // IR.Hash
	Timestamp     uint64        // IR.Timestamp: certified reference time in Unix seconds
}

// New builds the descriptor of a handoff record from the executed state that holds it. It fails when any field cannot be encoded, so a caller can refuse a
// handoff that could never be described before it is ordered.
func New(previousEntryID [hashLen]byte, record handoffstate.OrderedHandoffRecord, handoffRoot []byte, partition types.PartitionID, shard types.ShardID,
	shardConfHash []byte, ir *types.InputRecord) (Descriptor, error) {
	if !record.Valid() || record.Epoch == math.MaxUint64 {
		return Descriptor{}, fmt.Errorf("%w: not a commit record", ErrValue)
	}
	if err := ir.IsValid(); err != nil {
		return Descriptor{}, fmt.Errorf("%w: input record: %w", ErrValue, err)
	}
	d := Descriptor{Network: record.Network, PreviousEntryID: previousEntryID, OldEpoch: record.Epoch, NextEpoch: record.Epoch + 1,
		OrderedRound: record.OrderedRound, ActivationRound: record.ActivationRound, Partition: uint64(partition), ShardID: shard.Bytes(),
		ShardRound: ir.RoundNumber, Timestamp: ir.Timestamp}
	for _, f := range []struct {
		name string
		to   *[hashLen]byte
		from []byte
	}{{"record id", &d.RecordID, record.ID()}, {"handoff root", &d.HandoffRoot, handoffRoot}, {"shard configuration hash", &d.ShardConfHash, shardConfHash},
		{"block hash", &d.BlockHash, ir.BlockHash}, {"state root", &d.StateRoot, ir.Hash}} {
		if len(f.from) != hashLen {
			return Descriptor{}, fmt.Errorf("%w: %s is %d bytes", ErrLength, f.name, len(f.from))
		}
		copy(f.to[:], f.from)
	}
	return d, d.Validate()
}

// Validate checks the ranges and the relations between the fields that hold for every descriptor.
func (d Descriptor) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrValue}, a...)...)
	}
	if n := len(d.ShardID); n == 0 || n > maxShardIDBytes {
		return fmt.Errorf("%w: shard id is %d bytes", ErrLength, n)
	}
	switch {
	case d.Network == 0 || d.Network > math.MaxUint16:
		return bad("network %d", d.Network)
	case d.PreviousEntryID == [hashLen]byte{}:
		return bad("a genesis entry has no checkpoint: the previous entry id is zero")
	case d.OldEpoch == 0 || d.OldEpoch == math.MaxUint64 || d.NextEpoch != d.OldEpoch+1:
		return bad("epochs %d and %d", d.OldEpoch, d.NextEpoch)
	case d.OrderedRound == 0 || d.ActivationRound < d.OrderedRound || d.ActivationRound-d.OrderedRound < handoffstate.PipelineDepth:
		return bad("ordered round %d, activation round %d", d.OrderedRound, d.ActivationRound)
	}
	return d.validateShard()
}

// validateShard checks the fields read from the frozen shard's leaf, the part of Validate that a Prepare or Freeze can check before H exists.
func (d Descriptor) validateShard() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrValue}, a...)...)
	}
	if n := len(d.ShardID); n == 0 || n > maxShardIDBytes {
		return fmt.Errorf("%w: shard id is %d bytes", ErrLength, n)
	}
	switch {
	case d.Partition == 0 || d.Partition > math.MaxUint32 || reserved(types.PartitionID(d.Partition)):
		return bad("partition %d", d.Partition)
	case d.ShardID[len(d.ShardID)-1] == 0:
		return bad("shard id without its end marker")
	case d.ShardRound == 0:
		return bad("shard round is zero")
	case d.Timestamp == 0:
		return bad("timestamp is zero")
	}
	return nil
}

func reserved(p types.PartitionID) bool {
	return p == handoffstate.D4ControlPartition || p == rctypes.LeaderPartition
}

// Encode is the one byte form of a valid descriptor.
func (d Descriptor) Encode() ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	u, b := func(v uint64) canonicalcbor.Uint { return canonicalcbor.Uint(v) }, func(v [hashLen]byte) canonicalcbor.Bytes { return v[:] }
	return canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text(Domain), u(Version), u(d.Network), b(d.PreviousEntryID), u(d.OldEpoch), u(d.NextEpoch),
		u(d.OrderedRound), u(d.ActivationRound), b(d.RecordID), b(d.HandoffRoot), u(d.Partition), canonicalcbor.Bytes(d.ShardID), b(d.ShardConfHash),
		u(d.ShardRound), b(d.BlockHash), b(d.StateRoot), u(d.Timestamp)}), nil
}

// Hash is the StateHash of the successor entry: SHA-256 of the encoding.
func (d Descriptor) Hash() ([hashLen]byte, error) {
	raw, err := d.Encode()
	if err != nil {
		return [hashLen]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

// Decode accepts exactly the bytes Encode produces. The domain and the version are read before the number of fields, so that a later version is named as
// such and not as a malformed first one.
func Decode(raw []byte) (Descriptor, error) {
	if len(raw) > MaxBytes {
		return Descriptor{}, fmt.Errorf("%w: %d bytes, at most %d", ErrEncoding, len(raw), MaxBytes)
	}
	r := reader{rest: raw}
	fields := r.head(majorArray)
	domain := r.take(r.head(majorText))
	if r.err == nil && string(domain) != Domain {
		return Descriptor{}, fmt.Errorf("%w: %q", ErrDomain, domain)
	}
	version := r.head(majorUint)
	if r.err == nil && version != Version {
		return Descriptor{}, fmt.Errorf("%w: %d", ErrVersion, version)
	}
	if r.err == nil && fields != fieldCount {
		return Descriptor{}, fmt.Errorf("%w: %d fields, expected %d", ErrEncoding, fields, fieldCount)
	}
	var d Descriptor
	d.Network = r.head(majorUint)
	r.hash(&d.PreviousEntryID)
	d.OldEpoch, d.NextEpoch = r.head(majorUint), r.head(majorUint)
	d.OrderedRound, d.ActivationRound = r.head(majorUint), r.head(majorUint)
	r.hash(&d.RecordID)
	r.hash(&d.HandoffRoot)
	d.Partition = r.head(majorUint)
	d.ShardID = bytes.Clone(r.take(r.head(majorBytes)))
	r.hash(&d.ShardConfHash)
	d.ShardRound = r.head(majorUint)
	r.hash(&d.BlockHash)
	r.hash(&d.StateRoot)
	d.Timestamp = r.head(majorUint)
	if r.err == nil && len(r.rest) != 0 {
		return Descriptor{}, fmt.Errorf("%w: %d trailing bytes", ErrEncoding, len(r.rest))
	}
	if r.err != nil {
		return Descriptor{}, r.err
	}
	return d, d.Validate()
}

const (
	majorUint  = 0
	majorBytes = 2
	majorText  = 3
	majorArray = 4
)

// reader reads definite-length, shortest-form CBOR heads. The first error stays.
type reader struct {
	rest []byte
	err  error
}

func (r *reader) fail(format string, a ...any) {
	if r.err == nil {
		r.err = fmt.Errorf("%w: "+format, append([]any{ErrEncoding}, a...)...)
	}
}

func (r *reader) head(major byte) uint64 {
	if r.err != nil {
		return 0
	}
	if len(r.rest) == 0 {
		r.fail("truncated")
		return 0
	}
	first := r.rest[0]
	if first>>5 != major {
		r.fail("major type %d, expected %d", first>>5, major)
		return 0
	}
	r.rest = r.rest[1:]
	info := first & 31
	if info < 24 {
		return uint64(info)
	}
	if info > 27 {
		r.fail("indefinite or reserved length")
		return 0
	}
	width := 1 << (info - 24)
	if len(r.rest) < width {
		r.fail("truncated")
		return 0
	}
	var wide [8]byte
	copy(wide[8-width:], r.rest[:width])
	r.rest = r.rest[width:]
	v := binary.BigEndian.Uint64(wide[:])
	if (width == 1 && v < 24) || (width > 1 && v < 1<<(4*width)) {
		r.fail("%d is not in its shortest form", v)
		return 0
	}
	return v
}

func (r *reader) take(n uint64) []byte {
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.rest)) {
		r.fail("truncated")
		return nil
	}
	out := r.rest[:n]
	r.rest = r.rest[n:]
	return out
}

func (r *reader) hash(to *[hashLen]byte) {
	b := r.take(r.head(majorBytes))
	if r.err == nil && len(b) != hashLen {
		r.err = fmt.Errorf("%w: hash of %d bytes", ErrLength, len(b))
	}
	copy(to[:], b)
}
