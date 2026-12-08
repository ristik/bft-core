package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	"github.com/unicitynetwork/bft-go-base/types"
)

// An evidence sidecar is one bounded object that carries everything needed to open a checkpoint against an operator's own pin without asking the
// node that produced it (design §3 steps 2 and 3): the descriptor, the handoff record H with both outgoing-committee proofs, the frozen shard's
// configuration and input record, the shard and Unicity tree paths, and the RLP header of the frozen block N.
//
// It is an opt-in archive/operator object: nothing of it is in a signed entry, a standard page, an SDK download or an ordinary activation-history
// answer, and no node request produces one. Every object is bounded before it is decoded (Limits), and a fetch session over such objects is bounded
// again by a Budget (mirrors.go). The bytes carry no chain authority: only the pin, the entry and the proofs do, and the file digest is for transfer
// only.
//
// What the object does not carry is the committee whose proofs are checked. It carries the ordered handoff record so the commit proof can be replayed,
// but a record carries only body identifiers and hashes, not the bodies themselves: the predecessor and successor entries, and every earlier entry a
// proof depends on, come from the auditor's verified history (audit.go, History), which starts at the pinned genesis entry and checks each successor's
// signatures. The handoff bodies and the authenticated activation material the design asks for therefore have a history source, not a sidecar field, and
// an object whose own chain is self-consistent but is not that history is not evidence of anything, however well its committee signed it.

// EvidenceDomain is the first element of a sidecar.
const EvidenceDomain = "UNICITY_UTB_CHECKPOINT_EVIDENCE"

// EvidenceVersion is the only sidecar version.
const EvidenceVersion = 1

const evidenceFields = 11

// ErrBounds: the object, or one of its parts, is larger than its bound. It is refused before the part is decoded.
var ErrBounds = errors.New("utb checkpoint: evidence exceeds its bound")

// ErrSidecar: the bytes are not one sidecar of this version.
var ErrSidecar = errors.New("utb checkpoint: not an evidence sidecar")

// Limits bounds one sidecar and each of its parts. The defaults hold a Cancun header (well under 1 KiB), a vote-codec-4 certificate with its
// signatures and a control path of any tree the profile allows, with a wide margin; an operator may lower them, and an archive serving many objects
// must not raise the total without bounding the stream too.
type Limits struct {
	MaxTotal       int // the whole sidecar
	MaxDescriptor  int
	MaxBody        int
	MaxCommitProof int
	MaxConfig      int
	MaxInputRecord int
	MaxTree        int
	MaxHeader      int
}

// DefaultLimits bound one evidence sidecar and each part of it.
func DefaultLimits() Limits {
	return Limits{MaxTotal: 1 << 20, MaxDescriptor: MaxBytes, MaxBody: 64 << 10, MaxCommitProof: 256 << 10, MaxConfig: 16 << 10,
		MaxInputRecord: 4 << 10, MaxTree: 16 << 10, MaxHeader: 64 << 10}
}

// withDefaults fills the parts a caller left zero.
func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	for _, f := range []struct{ to, def *int }{
		{&l.MaxTotal, &d.MaxTotal}, {&l.MaxDescriptor, &d.MaxDescriptor}, {&l.MaxBody, &d.MaxBody}, {&l.MaxCommitProof, &d.MaxCommitProof},
		{&l.MaxConfig, &d.MaxConfig},
		{&l.MaxInputRecord, &d.MaxInputRecord}, {&l.MaxTree, &d.MaxTree}, {&l.MaxHeader, &d.MaxHeader},
	} {
		if *f.to <= 0 {
			*f.to = *f.def
		}
	}
	return l
}

// Export frames one evidence object. It checks only the bounds and the encodings: whether the evidence proves anything is Verify's question.
func Export(e Evidence, limits Limits) ([]byte, error) {
	l := limits.withDefaults()
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrBounds}, a...)...)
	}
	if len(e.Descriptor) == 0 || e.Config == nil || e.InputRecord == nil {
		return nil, fmt.Errorf("%w: the descriptor, configuration and input record are required", ErrSidecar)
	}
	proof, err := types.Cbor.Marshal(e.Commit)
	if err != nil {
		return nil, fmt.Errorf("%w: commit proof: %w", ErrSidecar, err)
	}
	conf, err := types.Cbor.Marshal(e.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: configuration: %w", ErrSidecar, err)
	}
	ir, err := types.Cbor.Marshal(e.InputRecord)
	if err != nil {
		return nil, fmt.Errorf("%w: input record: %w", ErrSidecar, err)
	}
	shardTree, err := types.Cbor.Marshal(e.ShardTree)
	if err != nil {
		return nil, fmt.Errorf("%w: shard path: %w", ErrSidecar, err)
	}
	unicityTree, err := types.Cbor.Marshal(e.UnicityTree)
	if err != nil {
		return nil, fmt.Errorf("%w: Unicity path: %w", ErrSidecar, err)
	}
	for _, part := range []struct {
		name string
		raw  []byte
		max  int
	}{
		{"descriptor", e.Descriptor, l.MaxDescriptor}, {"successor body", e.Body, l.MaxBody}, {"commit proof", proof, l.MaxCommitProof},
		{"configuration", conf, l.MaxConfig},
		{"input record", ir, l.MaxInputRecord}, {"shard path", shardTree, l.MaxTree}, {"Unicity path", unicityTree, l.MaxTree}, {"header", e.Header, l.MaxHeader},
	} {
		if len(part.raw) == 0 {
			return nil, fmt.Errorf("%w: the %s is empty", ErrSidecar, part.name)
		}
		if len(part.raw) > part.max {
			return nil, refuse("the %s is %d bytes, at most %d", part.name, len(part.raw), part.max)
		}
	}
	if len(e.TRHash) != hashLen {
		return nil, fmt.Errorf("%w: the technical-record hash is %d bytes", ErrSidecar, len(e.TRHash))
	}
	raw := canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text(EvidenceDomain), canonicalcbor.Uint(EvidenceVersion),
		canonicalcbor.Bytes(e.Descriptor), canonicalcbor.Bytes(e.Body), canonicalcbor.Bytes(proof), canonicalcbor.Bytes(conf), canonicalcbor.Bytes(ir),
		canonicalcbor.Bytes(e.TRHash),
		canonicalcbor.Bytes(shardTree), canonicalcbor.Bytes(unicityTree), canonicalcbor.Bytes(e.Header)})
	if len(raw) > l.MaxTotal {
		return nil, refuse("the sidecar is %d bytes, at most %d", len(raw), l.MaxTotal)
	}
	return raw, nil
}

// Import accepts exactly the bytes Export produces. Every declared length is checked against its bound and against the bytes that are left before
// the part is decoded, so an object that claims a huge part is refused without allocating it.
func Import(raw []byte, limits Limits) (Evidence, error) {
	l := limits.withDefaults()
	if len(raw) > l.MaxTotal {
		return Evidence{}, fmt.Errorf("%w: %d bytes, at most %d", ErrBounds, len(raw), l.MaxTotal)
	}
	r := reader{rest: raw}
	fields := r.head(majorArray)
	domain := r.take(r.head(majorText))
	if r.err == nil && string(domain) != EvidenceDomain {
		return Evidence{}, fmt.Errorf("%w: %q", ErrSidecar, domain)
	}
	version := r.head(majorUint)
	if r.err == nil && version != EvidenceVersion {
		return Evidence{}, fmt.Errorf("%w: version %d", ErrSidecar, version)
	}
	if r.err == nil && fields != evidenceFields {
		return Evidence{}, fmt.Errorf("%w: %d fields, expected %d", ErrSidecar, fields, evidenceFields)
	}
	capped := func(max int, name string) []byte {
		n := r.head(majorBytes)
		if r.err == nil && n > uint64(max) {
			r.err = fmt.Errorf("%w: the %s declares %d bytes, at most %d", ErrBounds, name, n, max)
		}
		return bytes.Clone(r.take(n)) // take refuses a length beyond the remaining bytes before it copies
	}
	descriptor := capped(l.MaxDescriptor, "descriptor")
	body := capped(l.MaxBody, "successor body")
	proof := capped(l.MaxCommitProof, "commit proof")
	conf := capped(l.MaxConfig, "configuration")
	ir := capped(l.MaxInputRecord, "input record")
	trHash := capped(hashLen, "technical-record hash")
	shardTree := capped(l.MaxTree, "shard path")
	unicityTree := capped(l.MaxTree, "Unicity path")
	header := capped(l.MaxHeader, "header")
	if r.err == nil && len(r.rest) != 0 {
		return Evidence{}, fmt.Errorf("%w: %d trailing bytes", ErrSidecar, len(r.rest))
	}
	if r.err != nil {
		return Evidence{}, r.err
	}
	if _, err := Decode(descriptor); err != nil {
		return Evidence{}, fmt.Errorf("%w: descriptor: %w", ErrSidecar, err)
	}
	e := Evidence{Descriptor: descriptor, Body: body, TRHash: trHash, Header: header}
	for _, part := range []struct {
		name string
		raw  []byte
		to   any
	}{
		{"commit proof", proof, &e.Commit}, {"configuration", conf, &e.Config}, {"input record", ir, &e.InputRecord},
		{"shard path", shardTree, &e.ShardTree}, {"Unicity path", unicityTree, &e.UnicityTree},
	} {
		if err := types.Cbor.Unmarshal(part.raw, part.to); err != nil {
			return Evidence{}, fmt.Errorf("%w: %s: %w", ErrSidecar, part.name, err)
		}
	}
	// one byte form: a re-encoding must be the bytes that came in
	again, err := Export(e, l)
	if err != nil {
		return Evidence{}, err
	}
	if !bytes.Equal(again, raw) {
		return Evidence{}, fmt.Errorf("%w: not the canonical encoding of its evidence", ErrSidecar)
	}
	return e, nil
}

// Digest is the transfer digest of one sidecar. It names the bytes and carries no chain authority.
func Digest(raw []byte) [hashLen]byte { return sha256.Sum256(raw) }

// ErrMissing: an evidence source does not have the bytes that were asked for. It is not a fault: a sparse or pruned archive is expected, and the
// caller reports an unverified link instead of a wrong one.
var ErrMissing = errors.New("utb checkpoint: evidence source does not have these bytes")
