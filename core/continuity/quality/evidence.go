package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"unicode/utf8"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
)

const (
	SummaryHeaderBytes = 70
	SummaryRowBytes    = 18
	MinSummaryBytes    = SummaryHeaderBytes + SummaryRowBytes*MinMembers
	MaxSummaryBytes    = SummaryHeaderBytes + SummaryRowBytes*MaxMembers
	MinRecordBytes     = 152
	MaxRecordBytes     = 425
	MinPairBytes       = 306
	MaxPairBytes       = 852
)

// Fraction is an exact reduced unsigned rate. Canonical zero and one are 0/1
// and 1/1. Intermediate comparisons widen both products.
type Fraction struct{ Num, Den uint16 }

func gcd(a, b uint16) uint16 {
	for b != 0 {
		a, b = b, a%b
	}
	return a
}

func ratio(num, den uint16) Fraction {
	d := gcd(num, den)
	return Fraction{num / d, den / d}
}

func (f Fraction) valid(maxDen uint16) bool {
	return f.Den != 0 && f.Den <= maxDen && f.Num <= f.Den && gcd(f.Num, f.Den) == 1
}

func (f Fraction) less(g Fraction) bool {
	return uint32(f.Num)*uint32(g.Den) < uint32(g.Num)*uint32(f.Den)
}

type Row struct {
	Inclusions               uint16
	Lower, Upper             Fraction
	RootTurns, RootSuccesses uint8
	NextCollectorWeight      uint32
	EVMTurns, EVMSuccesses   uint8
}

// Summary is the measurement byte string committed by an EVM record.
// Rows are in increasing staking ID order, established by AssignmentDigest.
type Summary struct {
	Profile                                 Profile
	RootEpoch, ShardEpoch, ObservationRound uint64
	AssignmentDigest                        [32]byte
	Samples                                 uint16
	CollectorWeight                         uint64
	// Counted names the members counted without the collector group that
	// explains the failures; bit i is row i. See State.CountedMembers.
	Counted uint16
	Rows    []Row
}

func (s Summary) validate() error {
	l, q, err := s.Profile.limits()
	if err != nil {
		return err
	}
	n := len(s.Rows)
	if n < MinMembers || n > MaxMembers || int(s.Samples) > n*l || (int(s.Samples) < q && s.CollectorWeight != 0) {
		return fmt.Errorf("%w: summary size or sample count", ErrBounds)
	}
	if uint32(s.Counted)>>n != 0 {
		return fmt.Errorf("%w: counted member outside the assignment", ErrBounds)
	}
	for i, row := range s.Rows {
		if row.Inclusions > s.Samples || !row.Lower.valid(max(1, s.Samples)) || !row.Upper.valid(max(1, s.Samples)) || row.Upper.less(row.Lower) ||
			int(row.RootTurns) > l || row.RootSuccesses > row.RootTurns || int(row.EVMTurns) > l || row.EVMSuccesses > row.EVMTurns ||
			(row.NextCollectorWeight == 0) != (row.RootTurns == row.RootSuccesses) {
			return fmt.Errorf("%w: row %d", ErrBounds, i)
		}
	}
	return nil
}

// ValidateAssignment performs weight-dependent and order checks using the
// authenticated assignment for this particular record (which may be historical).
func (s Summary) ValidateAssignment(a *Assignment) error {
	if err := s.validate(); err != nil {
		return err
	}
	if a == nil || len(s.Rows) != a.Size() || s.AssignmentDigest != a.Digest() {
		return fmt.Errorf("%w: summary assignment", ErrMismatch)
	}
	if s.CollectorWeight > a.total {
		return fmt.Errorf("%w: collector weight", ErrBounds)
	}
	var included uint64
	for i, row := range s.Rows {
		if uint64(row.NextCollectorWeight) > a.total {
			return fmt.Errorf("%w: next collector weight at row %d", ErrBounds, i)
		}
		if 2*s.CollectorWeight <= a.total && (row.Lower != (Fraction{0, 1}) || row.Upper != (Fraction{1, 1})) {
			return fmt.Errorf("%w: interval without qualifying majority at row %d", ErrBounds, i)
		}
		included += uint64(row.Inclusions) * a.weights[i]
	}
	if included < uint64(s.Samples)*(2*a.total/3+1) {
		return fmt.Errorf("%w: total weighted inclusions below quorum", ErrBounds)
	}
	return s.validateCounted(a)
}

// Carry is the first summary of the epoch that a parameter result starts: the last one of the closing epoch with its observation round.
func (s Summary) Carry(rootEpoch, shardEpoch uint64, a *Assignment) (Summary, error) {
	if rootEpoch <= s.RootEpoch || shardEpoch <= s.ShardEpoch {
		return Summary{}, ErrBounds
	}
	s.RootEpoch, s.ShardEpoch = rootEpoch, shardEpoch
	return s, s.ValidateAssignment(a)
}

func (s Summary) Encode() ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	b := make([]byte, SummaryHeaderBytes, SummaryHeaderBytes+SummaryRowBytes*len(s.Rows))
	b[0] = byte(s.Profile)
	binary.BigEndian.PutUint64(b[1:9], s.RootEpoch)
	binary.BigEndian.PutUint64(b[9:17], s.ShardEpoch)
	binary.BigEndian.PutUint64(b[17:25], s.ObservationRound)
	copy(b[25:57], s.AssignmentDigest[:])
	b[57] = uint8(len(s.Rows))
	binary.BigEndian.PutUint16(b[58:60], s.Samples)
	binary.BigEndian.PutUint64(b[60:68], s.CollectorWeight)
	binary.BigEndian.PutUint16(b[68:70], s.Counted)
	for _, row := range s.Rows {
		for _, v := range []uint16{row.Inclusions, row.Lower.Num, row.Lower.Den, row.Upper.Num, row.Upper.Den} {
			b = binary.BigEndian.AppendUint16(b, v)
		}
		b = append(b, row.RootTurns, row.RootSuccesses)
		b = binary.BigEndian.AppendUint32(b, row.NextCollectorWeight)
		b = append(b, row.EVMTurns, row.EVMSuccesses)
	}
	return b, nil
}

func DecodeSummary(b []byte) (Summary, error) {
	if len(b) < MinSummaryBytes || len(b) > MaxSummaryBytes {
		return Summary{}, ErrLength
	}
	n := int(b[57])
	if n < MinMembers || n > MaxMembers || len(b) != SummaryHeaderBytes+SummaryRowBytes*n {
		return Summary{}, ErrLength
	}
	p := Profile(b[0])
	if _, _, err := p.limits(); err != nil {
		return Summary{}, err
	}
	s := Summary{Profile: p, RootEpoch: read64(b, 1), ShardEpoch: read64(b, 9), ObservationRound: read64(b, 17), Samples: read16(b, 58), CollectorWeight: read64(b, 60), Counted: read16(b, 68), Rows: make([]Row, n)}
	copy(s.AssignmentDigest[:], b[25:57])
	for i := range n {
		row := b[SummaryHeaderBytes+i*SummaryRowBytes:][:SummaryRowBytes]
		s.Rows[i] = Row{Inclusions: read16(row, 0), Lower: Fraction{read16(row, 2), read16(row, 4)}, Upper: Fraction{read16(row, 6), read16(row, 8)}, RootTurns: row[10], RootSuccesses: row[11], NextCollectorWeight: binary.BigEndian.Uint32(row[12:16]), EVMTurns: row[16], EVMSuccesses: row[17]}
	}
	if err := s.validate(); err != nil {
		return Summary{}, err
	}
	return s, nil
}

// Record is the seven existing native counters in wire order followed by the
// governed EVM summary. The fee record is separate and unchanged.
type Record struct {
	Counters [7]uint64
	Summary  Summary
}

func (r Record) Encode() ([]byte, error) {
	b, err := r.Summary.Encode()
	if err != nil {
		return nil, err
	}
	a := make(canonicalcbor.Array, 8)
	for i, v := range r.Counters {
		a[i] = canonicalcbor.Uint(v)
	}
	a[7] = canonicalcbor.Bytes(b)
	return canonicalcbor.Marshal(a), nil
}

func DecodeRecord(raw []byte) (Record, error) {
	if len(raw) < MinRecordBytes || len(raw) > MaxRecordBytes {
		return Record{}, ErrLength
	}
	r := reader{data: raw}
	r.exactArray(8)
	var rec Record
	for i := range rec.Counters {
		rec.Counters[i] = r.uint()
	}
	b := r.bstr(MaxSummaryBytes)
	if err := r.done(); err != nil {
		return Record{}, err
	}
	s, err := DecodeSummary(b)
	if err != nil {
		return Record{}, err
	}
	rec.Summary = s
	encoded, err := rec.Encode()
	if err != nil {
		return Record{}, err
	}
	if !bytes.Equal(raw, encoded) {
		return Record{}, ErrCanonical
	}
	return rec, nil
}

// StageError identifies the first failing interface boundary. The wrapped
// reason is one of the codec errors, or the caller's authentication error.
type StageError struct {
	Stage string
	Err   error
}

func (e *StageError) Error() string { return fmt.Sprintf("quality %s: %v", e.Stage, e.Err) }
func (e *StageError) Unwrap() error { return e.Err }

func at(stage string, err error) error { return &StageError{Stage: stage, Err: err} }

// Pair owns the exact certified bytes. Exposed records and bytes are copies, so
// subsequent context checks and hashing refer to the same immutable input.
type Pair struct {
	previous, current Record
	raw               []byte
	previousEnd       int
}

func EncodePair(previous, current Record) ([]byte, error) {
	a, err := previous.Encode()
	if err != nil {
		return nil, err
	}
	b, err := current.Encode()
	if err != nil {
		return nil, err
	}
	out := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(a)+len(b)), uint16(len(a)))
	out = append(out, a...)
	return append(out, b...), nil
}

func DecodePair(raw []byte) (*Pair, error) {
	if len(raw) < MinPairBytes || len(raw) > MaxPairBytes {
		return nil, at("frame", ErrLength)
	}
	n := int(binary.BigEndian.Uint16(raw[:2]))
	m := len(raw) - 2 - n
	if n < MinRecordBytes || n > MaxRecordBytes || m < MinRecordBytes || m > MaxRecordBytes {
		return nil, at("frame", ErrLength)
	}
	a, err := DecodeRecord(raw[2 : 2+n])
	if err != nil {
		return nil, at("record", err)
	}
	b, err := DecodeRecord(raw[2+n:])
	if err != nil {
		return nil, at("record", err)
	}
	return &Pair{previous: a, current: b, raw: bytes.Clone(raw), previousEnd: 2 + n}, nil
}

func copyRecord(r Record) Record      { r.Summary.Rows = append([]Row(nil), r.Summary.Rows...); return r }
func (p *Pair) Previous() Record      { return copyRecord(p.previous) }
func (p *Pair) Current() Record       { return copyRecord(p.current) }
func (p *Pair) Bytes() []byte         { return bytes.Clone(p.raw) }
func (p *Pair) PreviousBytes() []byte { return bytes.Clone(p.raw[2:p.previousEnd]) }
func (p *Pair) CurrentBytes() []byte  { return bytes.Clone(p.raw[p.previousEnd:]) }
func (p *Pair) StatHash() [32]byte    { return sha256.Sum256(p.raw[2:]) }

// ResetSummary performs the accounting rotation at a successor root epoch.
// The successor summary is empty; if the shard changes, the old current
// record becomes previous verbatim and the new native counters are zero.
// A root-only change keeps the previous bytes and current counters intact.
func (p *Pair) ResetSummary(next Summary) (*Pair, error) {
	prior := p.current.Summary
	if next.RootEpoch <= prior.RootEpoch || next.ShardEpoch < prior.ShardEpoch || next.ObservationRound != 0 || !next.empty() {
		return nil, ErrBounds
	}
	return p.rotate(next)
}

// CarrySummary is ResetSummary for the epoch that a parameter result starts: the counters begin anew and the summary goes on.
func (p *Pair) CarrySummary(rootEpoch, shardEpoch uint64, a *Assignment) (*Pair, error) {
	next, err := p.Current().Summary.Carry(rootEpoch, shardEpoch, a)
	if err != nil {
		return nil, err
	}
	return p.rotate(next)
}

func (p *Pair) rotate(next Summary) (*Pair, error) {
	prior := p.current.Summary
	previous := p.raw[2:p.previousEnd]
	current := Record{Counters: p.current.Counters, Summary: next}
	if next.ShardEpoch != prior.ShardEpoch {
		previous = p.raw[p.previousEnd:]
		current.Counters = [7]uint64{}
	}
	raw, err := current.Encode()
	if err != nil {
		return nil, err
	}
	frame := binary.BigEndian.AppendUint16(make([]byte, 0, 2+len(previous)+len(raw)), uint16(len(previous)))
	frame = append(frame, previous...)
	return DecodePair(append(frame, raw...))
}

// RecordContext supplies the profile, assignment and verified issuance of a
// record. In particular Previous must have its own historical context.
type RecordContext struct {
	Profile                                 Profile
	RootEpoch, ShardEpoch, ObservationRound uint64
	Assignment                              *Assignment
}

type PairContext struct {
	Previous, Current RecordContext
	SealRound         uint64
	Genesis           bool
}

func checkContext(s Summary, c RecordContext) error {
	if s.Profile != c.Profile || s.RootEpoch != c.RootEpoch || s.ShardEpoch != c.ShardEpoch {
		return ErrMismatch
	}
	return s.ValidateAssignment(c.Assignment)
}

func (s Summary) empty() bool {
	if s.Samples != 0 || s.CollectorWeight != 0 || s.Counted != 0 {
		return false
	}
	for _, row := range s.Rows {
		if row != (Row{Lower: Fraction{0, 1}, Upper: Fraction{1, 1}}) {
			return false
		}
	}
	return true
}

func (p *Pair) ValidateContext(c PairContext) error {
	// Verify both record contexts before issuance. A root-only change can
	// preserve the old record while installing a different current roster.
	if err := checkContext(p.current.Summary, c.Current); err != nil {
		return at("context", err)
	}
	if err := checkContext(p.previous.Summary, c.Previous); err != nil {
		return at("context", err)
	}
	for _, item := range []struct {
		s Summary
		c RecordContext
	}{{p.current.Summary, c.Current}, {p.previous.Summary, c.Previous}} {
		if item.s.ObservationRound != item.c.ObservationRound || item.s.ObservationRound > c.SealRound {
			return at("context", ErrStale)
		}
		if item.s.ObservationRound == 0 && !item.s.empty() {
			return at("context", ErrBounds)
		}
	}
	if c.Genesis && (p.current.Counters != [7]uint64{} || p.current.Summary.ObservationRound != 0 || !bytes.Equal(p.raw[2:p.previousEnd], p.raw[p.previousEnd:])) {
		return at("context", ErrMismatch)
	}
	return nil
}

// TechnicalRecord is the exact five native TR fields needed at this boundary.
// The ordinary authentication callback checks the rest of the UC/TR admission.
type TechnicalRecord struct {
	Round, Epoch      uint64
	Leader            string
	StatHash, FeeHash [32]byte
}

func decodeTR(raw []byte) (TechnicalRecord, error) {
	// One array, two full-width uints, a 128-byte text, two 32-byte strings.
	if len(raw) > 217 {
		return TechnicalRecord{}, ErrLength
	}
	r := reader{data: raw}
	r.exactArray(5)
	tr := TechnicalRecord{Round: r.uint(), Epoch: r.uint(), Leader: string(r.str(3, 128))}
	for _, dest := range []*[32]byte{&tr.StatHash, &tr.FeeHash} {
		b := r.bstr(32)
		if len(b) != 32 {
			r.fail(ErrLength)
		}
		copy(dest[:], b)
	}
	if err := r.done(); err != nil {
		return TechnicalRecord{}, err
	}
	if tr.Round == 0 || len(tr.Leader) == 0 || !utf8.ValidString(tr.Leader) {
		return TechnicalRecord{}, ErrBounds
	}
	return tr, nil
}

// VerifyPair checks the new evidence in trust-boundary order. authenticate
// must authenticate the ordinary UC, both tree paths, configuration and
// origin, and supply the two verified issuance contexts. It is invoked only
// after the record and hash checks; it is mandatory even for matching hashes.
// A nil originTRHash is allowed where the protocol has no EVM origin yet.
func VerifyPair(raw, trBytes []byte, ucTRHash [32]byte, originTRHash *[32]byte, authenticate func(TechnicalRecord) (PairContext, error)) (*Pair, error) {
	p, err := DecodePair(raw)
	if err != nil {
		return nil, err
	}
	tr, err := decodeTR(trBytes)
	if err != nil {
		return nil, at("trHash", err)
	}
	if p.StatHash() != tr.StatHash {
		return nil, at("statHash", ErrMismatch)
	}
	h := sha256.Sum256(trBytes)
	if h != ucTRHash || (originTRHash != nil && h != *originTRHash) {
		return nil, at("trHash", ErrMismatch)
	}
	if authenticate == nil {
		return nil, at("certificate", ErrMissing)
	}
	ctx, err := authenticate(tr)
	if err != nil {
		return nil, at("certificate", err)
	}
	if ctx.Current.ShardEpoch != tr.Epoch {
		return nil, at("context", ErrMismatch)
	}
	if err := p.ValidateContext(ctx); err != nil {
		return nil, err
	}
	return p, nil
}
