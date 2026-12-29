package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"slices"

	"github.com/fxamacker/cbor/v2"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
)

const MaxServiceBytes = 32 << 10

type sample struct {
	collector uint8
	voters    []byte
}

type turn struct {
	slot          uint64
	success       bool
	nextCollector uint8 // root turns only
	passed        bool  // EVM turns only: the member was passed over, no result
}

type memberTurns struct{ root, evm []turn }

// State holds live, branch-local observation windows for one root epoch.
// The unencoded assignment and profile come from authenticated context.
// A State is owned by a branch; Clone explicitly deep-copies its mutable
// slices before speculative execution. State is not a concurrent object.
type State struct {
	profile                      Profile
	assignment                   *Assignment
	rootEpoch, rootSlot, evmSlot uint64
	samples                      []sample
	turns                        []memberTurns
	health                       []health
	passedOver                   uint16 // members passed over for the authorized EVM turn
}

func NewState(profile Profile, rootEpoch uint64, a *Assignment) (*State, error) {
	if _, _, err := profile.limits(); err != nil {
		return nil, err
	}
	if a == nil || a.Size() < MinMembers || a.Size() > MaxMembers {
		return nil, ErrBounds
	}
	return &State{profile: profile, assignment: a, rootEpoch: rootEpoch, turns: make([]memberTurns, a.Size()), health: make([]health, a.Size())}, nil
}

// Reset creates the successor's empty windows. The caller derives the empty
// recertification summary before applying the first ordinary child. No
// predecessor history is changed, including on an alternative branch.
//
// Members with the same identity, nodes and keys keep their health, all others
// start as healthy. If the shard keeps its assignment, its authorized turn goes
// on, and so do the members passed over for it. A new assignment starts with a
// turn of the plain order, as its record is fixed before the epoch closes.
func (s *State) Reset(profile Profile, rootEpoch uint64, a *Assignment, sameShardEpoch bool) (*State, error) {
	if rootEpoch <= s.rootEpoch {
		return nil, ErrBounds
	}
	next, err := NewState(profile, rootEpoch, a)
	if err != nil {
		return nil, err
	}
	for i, id := range a.ids {
		if old, err := s.assignment.index(id); err == nil && s.assignment.credentials[old] == a.credentials[i] {
			next.health[i] = s.health[old]
		}
	}
	if sameShardEpoch {
		if a.digest != s.assignment.digest {
			return nil, ErrMismatch
		}
		next.passedOver = s.passedOver
	}
	return next, nil
}

// Continue carries the whole state into the epoch that a parameter result starts, whose assignment is the same. Windows, slots and health
// go on, so that repeated changes of parameters erase no observation. The record of the successor is fixed before the epoch closes, so
// its first turn is one of the plain order, as in every new assignment.
func (s *State) Continue(rootEpoch uint64, a *Assignment) (*State, error) {
	if rootEpoch <= s.rootEpoch {
		return nil, ErrBounds
	}
	if a == nil || a.digest != s.assignment.digest {
		return nil, ErrMismatch
	}
	next := s.Clone()
	next.assignment, next.rootEpoch, next.passedOver = a, rootEpoch, 0
	return next, nil
}

func (s *State) Clone() *State {
	r := *s
	r.samples = make([]sample, len(s.samples))
	for i, m := range s.samples {
		r.samples[i] = sample{collector: m.collector, voters: bytes.Clone(m.voters)}
	}
	r.turns = make([]memberTurns, len(s.turns))
	for i, m := range s.turns {
		r.turns[i] = memberTurns{root: slices.Clone(m.root), evm: slices.Clone(m.evm)}
	}
	r.health = slices.Clone(s.health)
	return &r
}

func (s *State) Slots() (root, evm uint64) { return s.rootSlot, s.evmSlot }

// OrdinaryChild supplies the schedule on the parent branch before advancing
// its history. ParentRound is epoch start minus one for the initial parent.
// ParentVoters contains distinct ordinary signers of the carried parent QC;
// it contributes only for an ordinary parent in this epoch without a gap.
// NextCollector leads ChildRound+1 on the child's own history. Its schedule
// belongs to this epoch even if the next round doesn't.
// No alternate QC, seal signature, or suffix/anchor event is supplied here.
type OrdinaryChild struct {
	ParentRound, ChildRound uint64
	ParentEpoch, ChildEpoch uint64
	ParentOrdinary          bool
	Leader, MissedLeader    uint64
	NextCollector           uint64
	ParentVoters            []uint64
}

func (a *Assignment) bitmap(voters []uint64) ([]byte, error) {
	if len(voters) > a.Size() {
		return nil, ErrBounds
	}
	b := make([]byte, (a.Size()+7)/8)
	for _, id := range voters {
		i, err := a.index(id)
		if err != nil {
			return nil, err
		}
		if hasVoter(b, int(i)) {
			return nil, fmt.Errorf("%w: duplicate ordinary signer", ErrBounds)
		}
		b[i/8] |= 0x80 >> (i % 8)
	}
	if err := a.checkBitmap(b); err != nil {
		return nil, err
	}
	return b, nil
}

func hasVoter(b []byte, i int) bool { return (b[i/8] & (0x80 >> uint(i%8))) != 0 }

func (a *Assignment) checkBitmap(b []byte) error {
	n := a.Size()
	if len(b) != (n+7)/8 {
		return fmt.Errorf("%w: voter bitmap length", ErrLength)
	}
	if spare := len(b)*8 - n; spare > 0 && b[len(b)-1]&byte((1<<spare)-1) != 0 {
		return fmt.Errorf("%w: voter bitmap padding", ErrBounds)
	}
	var w uint64
	for i, v := range a.weights {
		if hasVoter(b, i) {
			w += v
		}
	}
	if w < 2*a.total/3+1 {
		return fmt.Errorf("%w: ordinary QC quorum", ErrBounds)
	}
	return nil
}

func (s *State) ApplyOrdinary(e OrdinaryChild) error {
	if e.ChildEpoch != s.rootEpoch || e.ChildRound <= e.ParentRound {
		return fmt.Errorf("%w: ordinary child epoch or round", ErrBounds)
	}
	advance := e.ChildRound - e.ParentRound
	if advance > math.MaxUint64-s.rootSlot {
		return fmt.Errorf("%w: root slot overflow", ErrBounds)
	}
	leader, err := s.assignment.index(e.Leader)
	if err != nil {
		return err
	}
	next, err := s.assignment.index(e.NextCollector)
	if err != nil {
		return err
	}
	gap := advance - 1
	scoreMiss := gap > 0 && gap <= uint64(4*s.assignment.Size()+4)
	var missed uint8
	if scoreMiss {
		missed, err = s.assignment.index(e.MissedLeader)
		if err != nil {
			return err
		}
	}
	var voters []byte
	if gap == 0 && e.ParentOrdinary && e.ParentEpoch == s.rootEpoch {
		if s.rootSlot == 0 {
			return fmt.Errorf("%w: initial parent is not an ordinary sample", ErrBounds)
		}
		voters, err = s.assignment.bitmap(e.ParentVoters)
		if err != nil {
			return err
		}
	}
	// All inputs and arithmetic have been checked before any mutation.
	l, _, _ := s.profile.limits()
	if voters != nil {
		s.samples = append(s.samples, sample{leader, voters})
		capSamples := s.assignment.Size() * l
		if len(s.samples) > capSamples {
			// Compact the bounded queue without retaining the evicted bitmap.
			copy(s.samples, s.samples[1:])
			s.samples[len(s.samples)-1] = sample{}
			s.samples = s.samples[:capSamples]
		}
		s.observeVotes()
	}
	s.rootSlot += advance
	if scoreMiss {
		s.turns[missed].root = append(s.turns[missed].root, turn{slot: s.rootSlot - 1, nextCollector: leader})
	}
	s.turns[leader].root = append(s.turns[leader].root, turn{slot: s.rootSlot, success: true, nextCollector: next})
	s.expire(true)
	return nil
}

// Resolution describes the committed result of the old TR leader's attempt.
// Only Block, Timeout and Impossible are resolved slots.
type Resolution string

const (
	NoResolution Resolution = "none"
	Block        Resolution = "block"
	Timeout      Resolution = "timeout"
	Impossible   Resolution = "impossible"
	Cancelled    Resolution = "cancelled"
	Recertified  Resolution = "recertified"
)

// Owner is the member whose turn it was by the fixed order. It differs from the
// leader only if it was passed over; it then gets an entry without a result.
func (s *State) ApplyEVMResolution(kind Resolution, oldTRLeader, owner uint64) error {
	switch kind {
	case NoResolution, Cancelled, Recertified:
		return nil
	case Block, Timeout, Impossible:
	default:
		return fmt.Errorf("%w: EVM resolution %q", ErrBounds, kind)
	}
	if s.evmSlot == math.MaxUint64 {
		return fmt.Errorf("%w: EVM slot overflow", ErrBounds)
	}
	i, err := s.assignment.index(oldTRLeader)
	if err != nil {
		return err
	}
	own, err := s.assignment.index(owner)
	if err != nil {
		return err
	}
	if s.passedOver&(1<<i) != 0 || (own != i && s.passedOver&(1<<own) == 0) {
		return fmt.Errorf("%w: EVM leader and members passed over", ErrMismatch)
	}
	s.evmSlot++
	s.turns[i].evm = append(s.turns[i].evm, turn{slot: s.evmSlot, success: kind == Block})
	s.scoreTurn(i, kind == Block)
	if own != i {
		s.turns[own].evm = append(s.turns[own].evm, turn{slot: s.evmSlot, passed: true})
		// Only a success clears the failures, so this member still has one.
		s.health[own].passed = min(s.health[own].passed+1, maxPassed)
	}
	s.expire(false)
	return nil
}

func lowerSlot(counter, horizon uint64) uint64 {
	if counter > horizon {
		return counter - horizon
	}
	return 0
}

func trimTurns(rows []turn, lower uint64, limit int) []turn {
	start := max(0, len(rows)-limit)
	for start < len(rows) && rows[start].slot <= lower {
		start++
	}
	if start == 0 {
		return rows
	}
	return append(rows[:0], rows[start:]...)
}

// expire keeps twice as many root turns as the summary counts. The older half
// is only history: it lets a member be judged without one group's collectors.
func (s *State) expire(root bool) {
	l, _, _ := s.profile.limits()
	h := uint64(2 * s.assignment.Size() * l)
	for i := range s.turns {
		if root {
			s.turns[i].root = trimTurns(s.turns[i].root, lowerSlot(s.rootSlot, h), 2*l)
		} else {
			// The turns waiting for a trial mustn't push out results.
			evm := trimTurns(s.turns[i].evm, lowerSlot(s.evmSlot, h), l+maxPassed)
			k := scored(evm)
			first, waiting := max(0, k-l), max(k, len(evm)-maxPassed)
			s.turns[i].evm = append(evm[first:k:k], evm[waiting:]...)
		}
	}
}

// Summary derives exact fractions and distinct collector weights; no derived
// cache is persisted. observationRound is supplied by the issuing child.
func (s *State) Summary(shardEpoch, observationRound uint64) Summary {
	a := s.assignment
	n := a.Size()
	l, q, _ := s.profile.limits()
	out := Summary{Profile: s.profile, RootEpoch: s.rootEpoch, ShardEpoch: shardEpoch, ObservationRound: observationRound, AssignmentDigest: a.Digest(), Samples: uint16(len(s.samples)), Rows: make([]Row, n)}
	var samples [MaxMembers]uint16
	var inclusions [MaxMembers][MaxMembers]uint16 // collector, voter
	for _, m := range s.samples {
		samples[m.collector]++
		for i := range n {
			if hasVoter(m.voters, i) {
				inclusions[m.collector][i]++
				out.Rows[i].Inclusions++
			}
		}
	}
	for j := range n {
		if int(samples[j]) >= q {
			out.CollectorWeight += a.weights[j]
		}
	}
	for i := range n {
		row := &out.Rows[i]
		row.Lower, row.Upper = Fraction{0, 1}, Fraction{1, 1}
		if 2*out.CollectorWeight > a.total {
			var rates [MaxMembers]Fraction
			for j := range n {
				if int(samples[j]) >= q {
					rates[j] = ratio(inclusions[j][i], samples[j])
				}
			}
			for _, rate := range rates[:n] {
				if rate.Den == 0 {
					continue
				}
				var above, below uint64
				for j, other := range rates[:n] {
					if other.Den == 0 {
						continue
					}
					if !other.less(rate) {
						above += a.weights[j]
					}
					if !rate.less(other) {
						below += a.weights[j]
					}
				}
				if 2*above > a.total && row.Lower.less(rate) {
					row.Lower = rate
				}
				if 2*below > a.total && rate.less(row.Upper) {
					row.Upper = rate
				}
			}
		}
		root := s.turns[i].root
		root = root[max(0, len(root)-l):]
		row.RootTurns = uint8(len(root))
		evm := s.countedEVM(i, l)
		row.EVMTurns = uint8(len(evm))
		var seen [MaxMembers]bool
		for _, t := range root {
			if t.success {
				row.RootSuccesses++
			} else if !seen[t.nextCollector] {
				seen[t.nextCollector] = true
				row.NextCollectorWeight += uint32(a.weights[t.nextCollector])
			}
		}
		for _, t := range evm {
			if t.success {
				row.EVMSuccesses++
			}
		}
	}
	out.Counted = s.CountedMembers(out)
	return out
}

const rootTurnSize = 4

// encodeRootTurns writes the age in slots, the next collector and the result
// of each turn, oldest first. The horizon is at most 2048 slots.
func encodeRootTurns(turns []turn, counter uint64) canonicalcbor.Bytes {
	out := make(canonicalcbor.Bytes, 0, rootTurnSize*len(turns))
	for _, t := range turns {
		out = binary.BigEndian.AppendUint16(out, uint16(counter-t.slot))
		out = append(out, t.nextCollector, 0)
		if t.success {
			out[len(out)-1] = 1
		}
	}
	return out
}

func encodeEVMTurns(turns []turn) canonicalcbor.Array {
	out := make(canonicalcbor.Array, len(turns))
	for i, t := range turns {
		success := canonicalcbor.Uint(0)
		if t.success {
			success = 1
		} else if t.passed {
			success = 2
		}
		out[i] = canonicalcbor.Array{canonicalcbor.Uint(t.slot), success}
	}
	return out
}

// Encode serializes the inline service state; the parent leader-state codec
// embeds these exact fields alongside its existing scheduler fields.
func (s *State) Encode() []byte {
	samples := make(canonicalcbor.Array, len(s.samples))
	for i, m := range s.samples {
		samples[i] = canonicalcbor.Array{canonicalcbor.Uint(m.collector), canonicalcbor.Bytes(m.voters)}
	}
	turns := make(canonicalcbor.Array, len(s.turns))
	for i, m := range s.turns {
		turns[i] = canonicalcbor.Array{encodeRootTurns(m.root, s.rootSlot), encodeEVMTurns(m.evm)}
	}
	return canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Uint(s.rootEpoch), canonicalcbor.Bytes(s.assignment.digest[:]), canonicalcbor.Uint(s.rootSlot), canonicalcbor.Uint(s.evmSlot), samples, turns, canonicalcbor.Bytes(s.encodeHealth()), canonicalcbor.Uint(s.passedOver)})
}

// LeaderDigest extends the already verified canonical six-field native
// scheduler encoding by appending service inline, with the new leaf domain.
// Scheduler ordering, bitmaps, quorum and head validation remain the native
// scheduler's responsibility. At 16 members the ring holds at most 71 records.
func (s *State) LeaderDigest(scheduler []byte) ([32]byte, error) {
	if len(scheduler) == 0 || len(scheduler) > 2048 || scheduler[0] != 0x86 {
		return [32]byte{}, ErrCanonical
	}
	var fields []cbor.RawMessage
	if err := cbor.Unmarshal(scheduler, &fields); err != nil || len(fields) != 6 {
		return [32]byte{}, ErrCanonical
	}
	preimage := append([]byte{0x82}, canonicalcbor.Marshal(canonicalcbor.Text("unicity/root-leader-state/v2"))...)
	preimage = append(preimage, 0x87)
	preimage = append(preimage, scheduler[1:]...)
	preimage = append(preimage, s.Encode()...)
	return sha256.Sum256(preimage), nil
}

func readRootTurns(r *reader, n, l int, counter, horizon uint64, seen map[uint64]bool) []turn {
	raw := r.bstr(2 * l * rootTurnSize)
	if r.err != nil {
		return nil
	}
	if len(raw)%rootTurnSize != 0 {
		r.fail(ErrLength)
		return nil
	}
	out := make([]turn, len(raw)/rootTurnSize)
	for i := range out {
		b := raw[i*rootTurnSize:]
		age := uint64(binary.BigEndian.Uint16(b))
		if age >= min(counter, horizon) || int(b[2]) >= n || b[3] > 1 {
			r.fail(ErrBounds)
			return nil
		}
		t := turn{slot: counter - age, nextCollector: b[2], success: b[3] == 1}
		if (i > 0 && t.slot <= out[i-1].slot) || seen[t.slot] {
			r.fail(ErrBounds)
			return nil
		}
		seen[t.slot] = true
		out[i] = t
	}
	return out
}

func readEVMTurns(r *reader, l int, counter, horizon uint64, seen, passed map[uint64]bool) []turn {
	size := r.array(l + maxPassed)
	if r.err != nil {
		return nil
	}
	out := make([]turn, size)
	wasPassed := false
	for i := range out {
		r.exactArray(2)
		t := turn{slot: r.uint()}
		success := r.uint()
		if success > 2 {
			r.fail(ErrBounds)
		}
		t.success, t.passed = success == 1, success == 2
		// One member at most is passed over in its own turn, and a success
		// deletes the member's earlier entries of this kind.
		kind := seen
		if t.passed {
			kind, wasPassed = passed, true
		}
		if t.slot <= lowerSlot(counter, horizon) || t.slot > counter || (i > 0 && t.slot <= out[i-1].slot) || (t.success && wasPassed) || kind[t.slot] {
			r.fail(ErrBounds)
		}
		kind[t.slot] = true
		out[i] = t
	}
	if k := scored(out); k > l || size-k > maxPassed {
		r.fail(ErrBounds)
	}
	return out
}

// DecodeState validates the committed service preimage with the authenticated
// epoch, profile and assignment. The enclosing consensus reader separately
// compares the scheduler head and authenticates the leader-state commitment.
func DecodeState(raw []byte, profile Profile, epoch uint64, a *Assignment) (*State, error) {
	if len(raw) > MaxServiceBytes {
		return nil, ErrLength
	}
	s, err := NewState(profile, epoch, a)
	if err != nil {
		return nil, err
	}
	r := reader{data: raw}
	r.exactArray(8)
	rootEpoch := r.uint()
	digest := r.bstr(32)
	if r.err != nil {
		return nil, r.err
	}
	if rootEpoch != epoch || !bytes.Equal(digest, a.digest[:]) {
		return nil, ErrMismatch
	}
	s.rootSlot, s.evmSlot = r.uint(), r.uint()
	l, _, _ := profile.limits()
	n := a.Size()
	h := uint64(2 * n * l)
	m := r.array(n * l)
	if r.err != nil {
		return nil, r.err
	}
	if m > 0 && uint64(m) >= s.rootSlot {
		return nil, ErrBounds
	}
	s.samples = make([]sample, m)
	for i := range s.samples {
		r.exactArray(2)
		c := r.u8()
		v := r.bstr((n + 7) / 8)
		if r.err != nil {
			return nil, r.err
		}
		if int(c) >= n {
			return nil, ErrBounds
		}
		if err := a.checkBitmap(v); err != nil {
			return nil, err
		}
		s.samples[i] = sample{c, bytes.Clone(v)}
	}
	r.exactArray(n)
	rootSeen, evmSeen, passedSeen := make(map[uint64]bool), make(map[uint64]bool), make(map[uint64]bool)
	for i := range s.turns {
		r.exactArray(2)
		s.turns[i] = memberTurns{readRootTurns(&r, n, l, s.rootSlot, h, rootSeen), readEVMTurns(&r, l, s.evmSlot, h, evmSeen, passedSeen)}
	}
	memberHealth, passedOver := r.bstr(healthSize*n), r.uint()
	if err := r.done(); err != nil {
		return nil, err
	}
	if err := s.readHealth(memberHealth, passedOver); err != nil {
		return nil, err
	}
	if (s.rootSlot != 0 && !rootSeen[s.rootSlot]) || (s.evmSlot != 0 && !evmSeen[s.evmSlot]) {
		return nil, ErrBounds
	}
	for _, m := range s.turns {
		if len(m.root) > 0 && m.root[len(m.root)-1].slot == s.rootSlot && !m.root[len(m.root)-1].success {
			return nil, ErrBounds
		}
	}
	if !bytes.Equal(raw, s.Encode()) {
		return nil, ErrCanonical
	}
	return s, nil
}
