package b1ref

import (
	"bytes"
	"github.com/unicitynetwork/bft-go-base/types"
	"math"
	"math/bits"
	"unicode/utf8"
)

// skip validates deterministic CBOR without building a tree. Map cardinality
// is bounded by the only map in the caller schema, the seal signature map.
func (s *scanner) skip(depth int) error {
	*s.tokens++
	if *s.tokens > MaxCBORTokens {
		return ErrTokens
	}
	if s.pos < len(s.b) && s.b[s.pos]>>5 == majSimp && s.b[s.pos] != cborNull {
		return ErrForbiddenCBOR
	}
	major, arg, err := s.head()
	if err != nil {
		return err
	}
	rest := uint64(len(s.b) - s.pos)
	switch major {
	case majUint, 1:
	case majBytes, majText:
		if arg > rest {
			return ErrTruncated
		}
		data := s.b[s.pos : s.pos+int(arg)]
		s.pos += int(arg)
		if major == majText && !utf8.Valid(data) {
			return ErrInvalidUTF8
		}
	case majArray, majMap, majTag:
		if depth+1 > MaxCBORDepth {
			return ErrDepth
		}
		n := arg
		if major == majTag {
			n = 1
		} else if major == majMap {
			if arg > rest/2 {
				return ErrTruncated
			}
			if arg > MaxSigsPerSeal {
				return ErrTooManySigs
			}
			n = 2 * arg
		} else if arg > rest {
			return ErrTruncated
		}
		var keys [MaxSigsPerSeal][2]int
		for i := uint64(0); i < n; i++ {
			start := s.pos
			if err := s.skip(depth + 1); err != nil {
				return err
			}
			if major == majMap && i%2 == 0 {
				idx := i / 2
				for j := uint64(0); j < idx; j++ {
					if bytes.Equal(s.b[keys[j][0]:keys[j][1]], s.b[start:s.pos]) {
						return ErrDuplicateMapKey
					}
				}
				if idx > 0 && bytes.Compare(s.b[keys[idx-1][0]:keys[idx-1][1]], s.b[start:s.pos]) >= 0 {
					return ErrNonCanonical
				}
				keys[idx] = [2]int{start, s.pos}
			}
		}
	case majSimp:
	default:
		return ErrForbiddenCBOR
	}
	return nil
}

// shapeReader makes a second allocation-free pass over canonical bytes,
// enforcing the native schema and obtaining the metering counters. The generic
// pass runs first so malformed nested depth/tokens always precede semantics.
type shapeReader struct {
	scanner
	err error
}

func (r *shapeReader) h() (byte, uint64) {
	if r.err != nil {
		return 0, 0
	}
	m, n, e := r.head()
	if e != nil {
		r.err = e
	}
	return m, n
}
func (r *shapeReader) array(n uint64) {
	m, v := r.h()
	if r.err == nil && (m != majArray || v != n) {
		r.err = ErrShape
	}
}
func (r *shapeReader) tag(n uint64) {
	m, v := r.h()
	if r.err == nil && (m != majTag || v != n) {
		r.err = ErrShape
	}
}
func (r *shapeReader) uint(max uint64) uint64 {
	m, v := r.h()
	if r.err == nil && (m != majUint || v > max) {
		r.err = ErrShape
	}
	return v
}
func (r *shapeReader) version() {
	if r.uint(math.MaxUint64) != 1 && r.err == nil {
		r.err = ErrVersion
	}
}
func (r *shapeReader) null() bool {
	if r.err == nil && r.pos < len(r.b) && r.b[r.pos] == cborNull {
		r.pos++
		return true
	}
	return false
}
func (r *shapeReader) blob(major byte, min, max uint64, bound error) []byte {
	m, n := r.h()
	if r.err != nil {
		return nil
	}
	if m != major || n < min {
		r.err = ErrShape
		return nil
	}
	if n > max {
		r.err = bound
		return nil
	}
	if n > uint64(len(r.b)-r.pos) {
		r.err = ErrTruncated
		return nil
	}
	v := r.b[r.pos : r.pos+int(n)]
	r.pos += int(n)
	return v
}
func (r *shapeReader) hash(nullable bool) {
	if nullable && r.null() {
		return
	}
	r.blob(majBytes, 32, 32, ErrShape)
}
func (r *shapeReader) collection(major byte, max uint64, bound error) uint64 {
	if r.err != nil {
		return 0
	}
	if r.null() {
		return 0
	}
	m, n := r.h()
	if m != major {
		r.err = ErrShape
		return 0
	}
	if n > max {
		r.err = bound
		return 0
	}
	return n
}

// ucShape is what the scan needs of one UC: the seal's signature count and epoch, the seal's byte range, and the path steps.
type ucShape struct {
	sigs, steps, epoch uint64
	sealStart, sealEnd int
}

func (r *shapeReader) uc() (out ucShape) {
	r.tag(types.UnicityCertificateTag)
	r.array(7)
	r.version()
	r.tag(types.InputRecordTag)
	r.array(10)
	r.version()
	r.uint(math.MaxUint64)
	r.uint(math.MaxUint64)
	r.hash(true)
	r.hash(false)
	if !r.null() {
		r.blob(majBytes, 0, MaxSummaryBytes, ErrSummaryTooLong)
	}
	r.uint(math.MaxUint64)
	r.hash(true)
	r.uint(math.MaxUint64)
	r.hash(true)
	r.hash(false)
	r.hash(false)
	r.tag(types.ShardTreeCertificateTag)
	r.array(3)
	r.version()
	shard := r.blob(majBytes, 0, MaxShardBytes, ErrShardTooDeep)
	if r.err == nil {
		if err := validateShard(shard); err != nil {
			r.err = err
		}
	}
	n := r.collection(majArray, MaxShardSiblings, ErrTooManySiblings)
	if r.err == nil && n != shardDepth(shard) {
		r.err = ErrShardSiblings
	}
	out.steps += n
	for i := uint64(0); i < n && r.err == nil; i++ {
		r.hash(false)
	}
	r.tag(types.UnicityTreeCertificateTag)
	r.array(3)
	r.version()
	r.uint(math.MaxUint32)
	n = r.collection(majArray, MaxUnicitySteps, ErrTooManySteps)
	out.steps += n
	for i := uint64(0); i < n && r.err == nil; i++ {
		r.array(2)
		r.uint(math.MaxUint32)
		r.hash(false)
	}
	out.sealStart = r.pos
	r.tag(types.UnicitySealTag)
	r.array(8)
	r.version()
	r.uint(math.MaxUint16)
	r.uint(math.MaxUint64)
	out.epoch = r.uint(math.MaxUint64)
	r.uint(math.MaxUint64)
	r.hash(false)
	r.hash(false)
	out.sigs = r.collection(majMap, MaxSigsPerSeal, ErrTooManySigs)
	for i := uint64(0); i < out.sigs && r.err == nil; i++ {
		r.blob(majText, 0, MaxNodeIDBytes, ErrNodeIDTooLong)
		// any byte string is a well-formed witness (bounded by the UC and call size limits): whether it counts is decided at quorum
		// evaluation, where a signature that is not an exact canonical 65-byte recoverable signature of the member contributes zero
		r.blob(majBytes, 0, math.MaxUint64, ErrShape)
	}
	out.sealEnd = r.pos
	return
}

// occurrence is one scanned claim occurrence: slices of the input, never copies.
type occurrence struct {
	claim, seal []byte
	epoch       uint64
	sigs, steps uint64
	newClaim    bool // first occurrence of these complete claim bytes
	newSeal     bool // first occurrence of these complete seal bytes
	sealGroup   int  // index of the occurrence that first carried this seal
}

// plan is a fully scanned CERT_BATCH_V2 request: its occurrences, the canonical first-use grouping and the full charge. Building
// it allocates nothing and reads no state.
type plan struct {
	c, k          uint64
	occ           []occurrence
	e, s, q, a, p uint64
	charge        uint64
	fresh         bool // the request carries FlagFresh
	perUCItems    bool // the claims are decoded with the same per-UC item budget the scan used (Limits.PerUCItems)
}

// scanBatch reads the header and scans every occurrence with one cumulative CBOR budget, then groups epochs, complete seals and
// complete claims by first use with exact byte comparison (at most K*(K-1)/2 comparisons per class, prepaid by G_scan).
func scanBatch(in []byte, pl *plan, lim Limits) error {
	if len(in) > lim.CallBytes {
		return ErrInputTooLarge
	}
	flags, k, err := header(in, certVersion, lim.MaxFlags)
	if err != nil {
		return err
	}
	if k < 1 || int(k) > lim.Claims {
		return ErrCount
	}
	occ := pl.occ[:0]
	if cap(occ) < int(k) {
		occ = make([]occurrence, 0, k)
	}
	*pl = plan{c: uint64(len(in)), k: uint64(k), occ: occ[:k], fresh: flags == FlagFresh, perUCItems: lim.PerUCItems}
	r := reader{b: in, pos: 4}
	tokens := 0
	var certSteps uint64
	for i := 0; i < int(k); i++ {
		start := r.pos
		if _, err := r.u32(); err != nil {
			return err
		}
		sl, err := r.u16()
		if err != nil {
			return err
		}
		if sl > MaxShardBytes {
			return ErrShardTooDeep
		}
		shard, err := r.take(sl)
		if err != nil {
			return err
		}
		if err := validateShard(shard); err != nil {
			return err
		}
		if _, err := r.take(96); err != nil {
			return err
		}
		ul, err := r.u32()
		if err != nil {
			return err
		}
		if ul > MaxUCBytes {
			return ErrUCTooLarge
		}
		raw, err := r.take(ul)
		if err != nil {
			return err
		}
		if lim.PerUCItems {
			tokens = 0
		}
		s := scanner{b: raw, tokens: &tokens}
		if err := s.skip(0); err != nil {
			return err
		}
		if s.pos != len(raw) {
			return ErrTrailingBytes
		}
		sr := shapeReader{scanner: scanner{b: raw}}
		u := sr.uc()
		if sr.err != nil {
			return sr.err
		}
		if sr.pos != len(raw) {
			return ErrShape
		}
		if certSteps += u.steps; certSteps > lim.CertSteps {
			return ErrCertSteps
		}
		pl.occ[i] = occurrence{claim: in[start:r.pos], seal: raw[u.sealStart:u.sealEnd], epoch: u.epoch, sigs: u.sigs, steps: u.steps}
	}
	if r.left() != 0 {
		return ErrTrailingBytes
	}
	for i := 0; i < int(k); i++ {
		o := &pl.occ[i]
		o.newClaim, o.newSeal, o.sealGroup = true, true, i
		newEpoch := true
		for j := 0; j < i; j++ {
			p := &pl.occ[j]
			if o.newClaim && bytes.Equal(p.claim, o.claim) {
				o.newClaim = false
			}
			if o.newSeal && bytes.Equal(p.seal, o.seal) {
				o.newSeal, o.sealGroup = false, p.sealGroup
			}
			if p.epoch == o.epoch {
				newEpoch = false
			}
		}
		if newEpoch {
			pl.e++
		}
		if o.newSeal {
			pl.s++
			pl.q += o.sigs
		}
		if o.newClaim {
			pl.a++
			pl.p += o.steps
		}
	}
	if pl.q > lim.BatchSigs {
		return ErrTooManySigs // implied by K and the per-seal bound; an explicit cap all the same (contract section 7a.8)
	}
	pl.charge = BatchGas(pl.c, pl.k, pl.e, pl.q, pl.a, pl.p)
	return nil
}

// shardDepth is the depth of a valid native shard bit string: its bit length minus the terminator.
func shardDepth(b []byte) uint64 {
	return uint64(len(b)*8 - bits.TrailingZeros8(b[len(b)-1]) - 1)
}

func validateShard(b []byte) error {
	if len(b) == 0 || b[len(b)-1] == 0 {
		return ErrShardEncoding
	}
	if len(b) > MaxShardBytes || shardDepth(b) > MaxShardDepth {
		return ErrShardTooDeep
	}
	return nil
}

// Grouping is the canonical first-use grouping of a structurally valid CERT_BATCH_V2 request and its full charge (contract
// section 3): what every implementation must compute identically.
type Grouping struct{ C, K, E, S, Q, A, P, Gas uint64 }

// Group scans a request without reading any state and returns its grouping, or the halt a native call would raise.
func Group(in []byte) (Grouping, error) { return GroupWith(in, Standard) }

// GroupWith is Group under explicit aggregate limits.
func GroupWith(in []byte, lim Limits) (Grouping, error) {
	var pl plan
	if err := scanBatch(in, &pl, lim); err != nil {
		return Grouping{}, err
	}
	return Grouping{C: pl.c, K: pl.k, E: pl.e, S: pl.s, Q: pl.q, A: pl.a, P: pl.p, Gas: pl.charge}, nil
}
