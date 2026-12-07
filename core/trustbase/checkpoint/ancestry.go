package checkpoint

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/unicitynetwork/bft-core/core/encoding/word"
)

// Mid-epoch ancestry (design §3, "Check a recent snapshot against the boundary chain"): a certified block M links to the opened boundary N by
// consecutive heights and parent hashes, never by comparing numbers. A number comparison proves nothing; a gap, a same-height fork or a missing
// batch of headers is reported as exactly that, and a sparse or pruned archive is an expected answer, not a fault.

// ErrAncestry is a refusal of the check itself: the endpoints cannot be what was asked.
var ErrAncestry = errors.New("utb checkpoint: ancestry check")

// Header is one EVM block header reduced to what ancestry needs.
type Header struct {
	Hash   [hashLen]byte
	Number uint64
	Parent [hashLen]byte
}

// HeaderSource answers a header by height. It returns ErrMissing when it does not hold the block: a pruned or sparse source is expected.
type HeaderSource interface {
	Header(ctx context.Context, number uint64) (Header, error)
}

// HeaderSourceFunc adapts a function to a HeaderSource.
type HeaderSourceFunc func(ctx context.Context, number uint64) (Header, error)

func (f HeaderSourceFunc) Header(ctx context.Context, number uint64) (Header, error) {
	return f(ctx, number)
}

// HeaderFromRLP reads the height and parent hash of a canonical RLP header and hashes it. It checks the rlp shape a header must have; the exact
// field widths are verifyHeader's check, which also compares the state root with the certified one.
func HeaderFromRLP(raw []byte) (Header, error) {
	fields, ok := rlpStrings(raw)
	if !ok || len(fields) != cancunHeaderFields {
		return Header{}, fmt.Errorf("%w: not an RLP list of %d Cancun header fields", ErrAncestry, cancunHeaderFields)
	}
	number, ok := rlpUint(fields[headerNumber])
	if !ok {
		return Header{}, fmt.Errorf("%w: the height is not a 64-bit integer", ErrAncestry)
	}
	if len(fields[0]) != hashLen {
		return Header{}, fmt.Errorf("%w: the parent hash is %d bytes", ErrAncestry, len(fields[0]))
	}
	// the same hash the descriptor's BlockHash is: Keccak-256 of the canonical RLP header
	return Header{Hash: [hashLen]byte(word.Keccak(raw)), Number: number, Parent: [hashLen]byte(fields[0])}, nil
}

// Ancestry is the answer for one segment: from descends to to, or why that was not established.
type Ancestry struct {
	Linked     bool
	Incomplete bool   // the bytes are missing: neither linked nor a fork
	Reason     string // why not linked, in words for the report
	Scanned    uint64 // headers read from the source
	From, To   Header
}

// SegmentLimits bound one ancestry check.
type SegmentLimits struct {
	// MaxHeaders is how many headers one call may read. A longer segment is reported incomplete; the caller splits it or raises the bound.
	MaxHeaders uint64
}

// DefaultSegmentLimits bound one segment to 4096 headers: at a one-second block time that is over an hour of links, more than a testnet epoch and
// far more than one audit normally needs.
func DefaultSegmentLimits() SegmentLimits { return SegmentLimits{MaxHeaders: 4096} }

// CheckSegment proves that from descends to to. from is the certified block the audit starts at (a recent M, or a later opened checkpoint) and to
// the boundary or recent block it must link to. The walk is by height from from down to to, and every step must match the parent hash the next
// header names, so a same-height fork, a gap or a wrong branch fails; headers beyond the bound or missing at the source end the check as
// incomplete rather than linked.
func CheckSegment(ctx context.Context, from, to Header, src HeaderSource, limits SegmentLimits) (Ancestry, error) {
	if limits.MaxHeaders == 0 {
		limits = DefaultSegmentLimits()
	}
	a := Ancestry{From: from, To: to}
	if src == nil {
		return a, fmt.Errorf("%w: no header source", ErrAncestry)
	}
	switch {
	case from.Number < to.Number:
		return a, fmt.Errorf("%w: %d is below the boundary %d", ErrAncestry, from.Number, to.Number)
	case from.Number == to.Number:
		a.Linked = from.Hash == to.Hash
		if !a.Linked {
			a.Reason = fmt.Sprintf("the two endpoints are different blocks at height %d", from.Number)
		}
		return a, nil
	}
	// the intervening headers are read; the boundary itself need not be: it is authenticated by its entry, and its hash is the last parent link
	want := from.Parent
	for number := from.Number; number > to.Number+1; number-- {
		if err := ctx.Err(); err != nil {
			return a, err
		}
		if a.Scanned >= limits.MaxHeaders {
			a.Incomplete = true
			a.Reason = fmt.Sprintf("the segment from %d to %d is longer than the bound of %d headers", from.Number, to.Number, limits.MaxHeaders)
			return a, nil
		}
		h, err := src.Header(ctx, number-1)
		if err != nil {
			if errors.Is(err, ErrMissing) {
				a.Incomplete = true
				at := number - 1
				a.Reason = fmt.Sprintf("height %d is not available from the source: the link to the boundary is unverified because bytes are missing "+
					"(this check does not establish that M was certified or imported)", at)
				return a, nil
			}
			return a, err
		}
		a.Scanned++
		if h.Number != number-1 {
			a.Reason = fmt.Sprintf("the source answered height %d for %d", h.Number, number-1)
			return a, nil
		}
		if h.Hash != want {
			a.Reason = fmt.Sprintf("a different branch at height %d", number-1)
			return a, nil
		}
		want = h.Parent
	}
	if want != to.Hash {
		a.Reason = fmt.Sprintf("the last parent link ends at %x, not at the boundary %x", want, to.Hash)
		return a, nil
	}
	a.Linked = true
	return a, nil
}

// BatchSource answers from a set of headers already obtained (an archive's pages, a vector, an operator's file). Duplicate heights are refused
// rather than resolved: two headers of one height are a fork the caller must see.
type BatchSource struct {
	byNumber map[uint64]Header
}

// NewBatchSource indexes headers by height. Two different headers of one height make the batch unusable.
func NewBatchSource(headers []Header) (*BatchSource, error) {
	s := &BatchSource{byNumber: make(map[uint64]Header, len(headers))}
	for _, h := range headers {
		if prev, ok := s.byNumber[h.Number]; ok && prev.Hash != h.Hash {
			return nil, fmt.Errorf("%w: two different headers at height %d", ErrAncestry, h.Number)
		}
		s.byNumber[h.Number] = h
	}
	return s, nil
}

// Header answers a height, ErrMissing when the batch does not hold it.
func (s *BatchSource) Header(_ context.Context, number uint64) (Header, error) {
	h, ok := s.byNumber[number]
	if !ok {
		return Header{}, ErrMissing
	}
	return h, nil
}

// Span is the height range a batch covers, so a report can say what a batch is.
func (s *BatchSource) Span() (low, high uint64, n int) {
	numbers := make([]uint64, 0, len(s.byNumber))
	for number := range s.byNumber {
		numbers = append(numbers, number)
	}
	if len(numbers) == 0 {
		return 0, 0, 0
	}
	sort.Slice(numbers, func(i, j int) bool { return numbers[i] < numbers[j] })
	return numbers[0], numbers[len(numbers)-1], len(numbers)
}

// BoundaryHeader is the frozen block N of an opened checkpoint. Its Parent is zero: a boundary is the lower endpoint of a segment, whose parent
// hash the check never reads.
func (v Verified) BoundaryHeader() Header {
	return Header{Hash: v.Descriptor.BlockHash, Number: v.BlockNumber}
}
