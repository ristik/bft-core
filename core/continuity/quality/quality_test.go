package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"math/rand/v2"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

func testMembers(t testing.TB, n int) []continuity.Member {
	t.Helper()
	members := make([]continuity.Member, n)
	for i := range members {
		m := &members[i]
		binary.BigEndian.PutUint64(m.ID[24:], uint64(i+1))
		m.Weight = 1
		m.RootNodeID = fmt.Sprintf("root-%d", i)
		m.EVMNodeID = fmt.Sprintf("evm-%d", i)
		for role, dest := range []*[]byte{&m.RootKey, &m.EVMKey} {
			x := sha256.Sum256([]byte(fmt.Sprintf("quality-public-fixture-%d-%d", i, role)))
			signer, err := abcrypto.NewInMemorySecp256K1SignerFromKey(x[:])
			require.NoError(t, err)
			verifier, err := signer.Verifier()
			require.NoError(t, err)
			*dest, err = verifier.MarshalPublicKey()
			require.NoError(t, err)
		}
	}
	return members
}

func assignmentFor(t testing.TB, n int) *Assignment {
	t.Helper()
	a, err := NewAssignment(testMembers(t, n))
	require.NoError(t, err)
	return a
}

func TestAssignmentStrictBindings(t *testing.T) {
	members := testMembers(t, 4)
	members[0].RootNodeID = string(bytes.Repeat([]byte("é"), 64)) // exactly 128 UTF-8 bytes
	a, err := NewAssignment(members)
	require.NoError(t, err)
	decoded, err := DecodeAssignment(a.Preimage())
	require.NoError(t, err)
	require.Equal(t, a.Digest(), decoded.Digest())
	require.Equal(t, sha256.Sum256(a.Preimage()), a.Digest())
	before := a.Preimage()
	members[0].RootKey[0] ^= 1
	require.Equal(t, before, a.Preimage(), "assignment owns its bytes")
	for name, mutate := range map[string]func([]continuity.Member){
		"unsorted":                    func(m []continuity.Member) { m[0], m[1] = m[1], m[0] },
		"duplicate ID":                func(m []continuity.Member) { m[1].ID = m[0].ID },
		"wide ID":                     func(m []continuity.Member) { m[0].ID[0] = 1 },
		"zero ID":                     func(m []continuity.Member) { m[0].ID = continuity.StakingID{} },
		"zero weight":                 func(m []continuity.Member) { m[0].Weight = 0 },
		"overweight":                  func(m []continuity.Member) { m[0].Weight = 65536 },
		"duplicate root node":         func(m []continuity.Member) { m[1].RootNodeID = m[0].RootNodeID },
		"duplicate EVM node":          func(m []continuity.Member) { m[1].EVMNodeID = m[0].EVMNodeID },
		"same member cross-role node": func(m []continuity.Member) { m[0].EVMNodeID = m[0].RootNodeID },
		"shared cross-role node":      func(m []continuity.Member) { m[1].EVMNodeID = m[0].RootNodeID },
		"shared reverse-role node":    func(m []continuity.Member) { m[1].RootNodeID = m[0].EVMNodeID },
		"shared cross-role key":       func(m []continuity.Member) { m[1].EVMKey = m[0].RootKey },
		"missing binding":             func(m []continuity.Member) { m[0].RootNodeID = "" },
		"long node":                   func(m []continuity.Member) { m[0].RootNodeID = string(bytes.Repeat([]byte{'a'}, 129)) },
		"invalid UTF8":                func(m []continuity.Member) { m[0].RootNodeID = string([]byte{0xff}) },
		"short key":                   func(m []continuity.Member) { m[0].RootKey = m[0].RootKey[:32] },
		"uncompressed prefix":         func(m []continuity.Member) { m[0].RootKey[0] = 4 },
		"invalid curve point":         func(m []continuity.Member) { m[0].RootKey = append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...) },
	} {
		t.Run(name, func(t *testing.T) {
			m := testMembers(t, 4)
			mutate(m)
			_, err := NewAssignment(m)
			require.ErrorIs(t, err, ErrBounds)
		})
	}
	// No extra domain, wrapper, or trailing item may alter this digest.
	_, err = DecodeAssignment(append([]byte{0x98, 0x04}, before[1:]...))
	require.ErrorIs(t, err, ErrCanonical)
	_, err = DecodeAssignment(append(before, 0))
	require.ErrorIs(t, err, ErrCanonical)
}

func TestRecordPairExactBoundsAndContextOrder(t *testing.T) {
	a4, a16 := assignmentFor(t, 4), assignmentFor(t, 16)
	s4, err := NewState(TestProfile, 1, a4)
	require.NoError(t, err)
	s16, err := NewState(MainProfile, 2, a16)
	require.NoError(t, err)
	small := Record{Summary: s4.Summary(1, 0)}
	big := Record{Counters: [7]uint64{math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64, math.MaxUint64}, Summary: s16.Summary(1, 0)}
	minRaw, err := small.Encode()
	require.NoError(t, err)
	require.Len(t, minRaw, 152)
	maxRaw, err := big.Encode()
	require.NoError(t, err)
	require.Len(t, maxRaw, 425)
	minPair, err := EncodePair(small, small)
	require.NoError(t, err)
	require.Len(t, minPair, 306)
	maxPair, err := EncodePair(big, big)
	require.NoError(t, err)
	require.Len(t, maxPair, 852)
	raw, err := EncodePair(small, big)
	require.NoError(t, err)
	p, err := DecodePair(raw)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(raw[2:]), p.StatHash())
	require.Equal(t, minRaw, p.PreviousBytes())
	require.Equal(t, maxRaw, p.CurrentBytes())
	ctx := PairContext{Previous: RecordContext{Profile: TestProfile, RootEpoch: 1, ShardEpoch: 1, Assignment: a4}, Current: RecordContext{Profile: MainProfile, RootEpoch: 2, ShardEpoch: 1, Assignment: a16}, SealRound: 10}
	require.NoError(t, p.ValidateContext(ctx), "historical roster/profile belongs to its own record")
	wrong := ctx
	wrong.Previous = wrong.Current
	require.ErrorIs(t, p.ValidateContext(wrong), ErrMismatch)
	// Pair returns immutable copies; context cannot be swapped out behind a
	// previously verified hash by editing the decoded value or input slice.
	p.Current().Summary.Rows[0].Inclusions = 100
	raw[2] = 0
	require.Equal(t, maxRaw, p.CurrentBytes())
	require.NoError(t, p.ValidateContext(ctx))
	for _, bad := range [][]byte{nil, append(maxPair, 0), append([]byte{0, 151}, minPair[2:]...), append([]byte{1, 170}, maxPair[2:]...), append([]byte{0, 153}, minPair[2:]...)} {
		_, err := DecodePair(bad)
		require.ErrorIs(t, err, ErrLength)
	}
	stat := p.StatHash()
	fee := [32]byte{}
	tr := canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Uint(9), canonicalcbor.Uint(1), canonicalcbor.Text("old EVM leader"), canonicalcbor.Bytes(stat[:]), canonicalcbor.Bytes(fee[:])})
	trHash := sha256.Sum256(tr)
	calls := 0
	auth := func(TechnicalRecord) (PairContext, error) { calls++; return ctx, nil }
	_, err = VerifyPair(p.Bytes(), tr, [32]byte{}, nil, auth)
	require.ErrorIs(t, err, ErrMismatch)
	require.Zero(t, calls)
	badOrigin := sha256.Sum256([]byte("different origin"))
	_, err = VerifyPair(p.Bytes(), tr, trHash, &badOrigin, auth)
	require.ErrorIs(t, err, ErrMismatch)
	require.Zero(t, calls)
	badPair := p.Bytes()
	badPair[2+1] = 1 // change a valid native counter, not framing
	_, err = VerifyPair(badPair, tr, trHash, nil, auth)
	var stage *StageError
	require.ErrorAs(t, err, &stage)
	require.Equal(t, "statHash", stage.Stage)
	require.Zero(t, calls)
	_, err = VerifyPair(p.Bytes(), tr, trHash, nil, nil)
	require.ErrorIs(t, err, ErrMissing)
	_, err = VerifyPair(p.Bytes(), tr, trHash, nil, auth)
	require.NoError(t, err)
	require.Equal(t, 1, calls)
	_, err = VerifyPair(p.Bytes(), tr, trHash, nil, func(TechnicalRecord) (PairContext, error) { return wrong, nil })
	require.ErrorIs(t, err, ErrMismatch)
}

func TestSummaryRejectsInconsistentWeightsAndFractions(t *testing.T) {
	a := assignmentFor(t, 4)
	state, err := NewState(TestProfile, 1, a)
	require.NoError(t, err)
	s := state.Summary(1, 0)
	bad := s
	bad.Rows = append([]Row(nil), s.Rows...)
	bad.Rows[0].Lower = Fraction{0, 2}
	_, err = bad.Encode()
	require.ErrorIs(t, err, ErrBounds)
	bad = s
	bad.Rows = append([]Row(nil), s.Rows...)
	bad.Rows[0].RootTurns = 1
	_, err = bad.Encode()
	require.ErrorIs(t, err, ErrBounds)
	bad = s
	bad.Samples = 1
	bad.CollectorWeight = 1
	_, err = bad.Encode()
	require.ErrorIs(t, err, ErrBounds)
	bad = s
	bad.Samples = 1
	require.ErrorIs(t, bad.ValidateAssignment(a), ErrBounds, "quorum-weighted inclusions must be represented")
	bad = s
	bad.Samples = 4
	bad.CollectorWeight = 5
	require.ErrorIs(t, bad.ValidateAssignment(a), ErrBounds)
	bad = s
	bad.Samples = 4
	bad.CollectorWeight = 2
	bad.Rows = append([]Row(nil), s.Rows...)
	for i := range bad.Rows {
		bad.Rows[i].Inclusions = 4
	}
	bad.Rows[0].Lower = Fraction{1, 2}
	require.ErrorIs(t, bad.ValidateAssignment(a), ErrBounds, "half coverage does not narrow interval")
	bad = s
	bad.Rows = append([]Row(nil), s.Rows...)
	bad.Rows[0].RootTurns = 1
	bad.Rows[0].NextCollectorWeight = 5
	require.ErrorIs(t, bad.ValidateAssignment(a), ErrBounds)
}

func TestServiceRestoreRejectsInvalidQueues(t *testing.T) {
	a := assignmentFor(t, 5)
	const epoch = 1
	type A = canonicalcbor.Array
	type U = canonicalcbor.Uint
	type B = canonicalcbor.Bytes
	// Root turns: age in slots (two bytes), next collector, result.
	fixture := func() A {
		return A{U(epoch), B(a.digest[:]), U(4), U(1), A{A{U(1), B{0xf0}}}, A{A{B{0, 3, 1, 1, 0, 1, 1, 0}, A{A{U(1), U(0)}}}, A{B{0, 2, 0, 1, 0, 0, 2, 1}, A{}}, A{B{}, A{}}, A{B{}, A{}}, A{B{}, A{}}}, append(B{0, 1, 0}, make(B, 12)...), U(0)}
	}
	root := func(a A, member int) B { return a[5].(A)[member].(A)[0].(B) }
	valid := canonicalcbor.Marshal(fixture())
	s, err := DecodeState(valid, TestProfile, epoch, a)
	require.NoError(t, err)
	require.Equal(t, valid, s.Encode())
	require.Equal(t, []turn{{slot: 1, success: true, nextCollector: 1}, {slot: 3, nextCollector: 1}}, s.turns[0].root)
	for name, mutate := range map[string]func(A){
		"foreign epoch":               func(a A) { a[0] = U(2) },
		"wrong digest":                func(a A) { a[1] = B(make([]byte, 32)) },
		"unknown collector":           func(a A) { a[4].(A)[0].(A)[0] = U(5) },
		"bitmap padding":              func(a A) { a[4].(A)[0].(A)[1] = B{0xf1} },
		"lack quorum":                 func(a A) { a[4].(A)[0].(A)[1] = B{0xe0} },
		"bitmap width":                func(a A) { a[4].(A)[0].(A)[1] = B{0xff, 0xff} },
		"foreign member count":        func(a A) { a[5] = a[5].(A)[:4] },
		"duplicate slot":              func(a A) { root(a, 1)[1] = 3 },
		"equal age":                   func(a A) { root(a, 0)[5] = 3 },
		"rising age":                  func(a A) { root(a, 0)[1] = 0; root(a, 1)[1], root(a, 1)[5] = 3, 2 },
		"expired slot":                func(a A) { a[2] = U(100); root(a, 0)[1] = 80 },
		"before first slot":           func(a A) { root(a, 0)[1] = 4 },
		"two byte age":                func(a A) { root(a, 0)[0] = 1 },
		"partial turn":                func(a A) { a[5].(A)[0].(A)[0] = root(a, 0)[:7] },
		"bad next collector":          func(a A) { root(a, 0)[6] = 5 },
		"bad collector after success": func(a A) { root(a, 0)[2] = 5 },
		"invalid success bit":         func(a A) { root(a, 0)[3] = 2 },
		"missing latest turn":         func(a A) { a[5].(A)[1].(A)[0] = root(a, 1)[:4] },
		"latest turn missed":          func(a A) { root(a, 1)[7] = 0 },
		"collector on EVM miss":       func(a A) { a[5].(A)[0].(A)[1].(A)[0] = A{U(1), U(0), U(2)} },
		"array of root turns":         func(a A) { a[5].(A)[0].(A)[0] = A{A{U(1), U(1)}, A{U(3), U(0), U(1)}} },
		"EVM result out of range":     func(a A) { a[5].(A)[0].(A)[1].(A)[0] = A{U(1), U(3)} },
		"latest EVM turn passed over": func(a A) { a[5].(A)[0].(A)[1].(A)[0] = A{U(1), U(2)} },
		"passed over before success": func(a A) {
			a[3] = U(3)
			a[5].(A)[0].(A)[1] = A{A{U(2), U(2)}, A{U(3), U(1)}}
		},
		"two passed over in a slot": func(a A) {
			a[5].(A)[1].(A)[1], a[5].(A)[2].(A)[1] = A{A{U(1), U(2)}}, A{A{U(1), U(2)}}
		},
		"short health":               func(a A) { a[6] = a[6].(B)[:14] },
		"absence out of range":       func(a A) { a[6].(B)[0] = 2 },
		"failures out of range":      func(a A) { a[6].(B)[1] = 5 },
		"passed turns out of range":  func(a A) { a[6].(B)[2] = 9 },
		"passed without failure":     func(a A) { a[6].(B)[5] = 1 },
		"unknown member passed over": func(a A) { a[7] = U(32) },
		"too many passed over":       func(a A) { a[7] = U(3) },
		"empty array of root turns":  func(a A) { a[5].(A)[2].(A)[0] = A{} },
	} {
		t.Run(name, func(t *testing.T) {
			f := fixture()
			mutate(f)
			_, err := DecodeState(canonicalcbor.Marshal(f), TestProfile, epoch, a)
			require.Error(t, err)
		})
	}
	_, err = DecodeState(append(valid, 0), TestProfile, epoch, a)
	require.ErrorIs(t, err, ErrCanonical)
	_, err = DecodeState(append([]byte{0x98, 6}, valid[1:]...), TestProfile, epoch, a)
	require.ErrorIs(t, err, ErrCanonical)
	_, err = DecodeState(make([]byte, MaxServiceBytes+1), TestProfile, epoch, a)
	require.ErrorIs(t, err, ErrLength)
}

func TestInvalidEventsLeaveStateUntouchedAndOverflowRefused(t *testing.T) {
	a := assignmentFor(t, 4)
	s, err := NewState(TestProfile, 1, a)
	require.NoError(t, err)
	require.NoError(t, s.ApplyOrdinary(OrdinaryChild{ChildRound: 1, ChildEpoch: 1, Leader: 1, NextCollector: 2}))
	before := s.Encode()
	for _, event := range []OrdinaryChild{
		{ParentRound: 1, ChildRound: 2, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, NextCollector: 3, ParentVoters: []uint64{1, 2}},
		{ParentRound: 1, ChildRound: 2, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, NextCollector: 3, ParentVoters: []uint64{1, 2, 2, 3}},
		{ParentRound: 1, ChildRound: 3, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, NextCollector: 3, MissedLeader: 99},
		{ParentRound: 1, ChildRound: 2, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, ParentVoters: []uint64{1, 2, 3}},
		{ParentRound: 1, ChildRound: 2, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, NextCollector: 99, ParentVoters: []uint64{1, 2, 3}},
	} {
		require.Error(t, s.ApplyOrdinary(event))
		require.Equal(t, before, s.Encode())
	}
	for _, kind := range []Resolution{NoResolution, Cancelled, Recertified} {
		require.NoError(t, s.ApplyEVMResolution(kind, 0, 0))
		require.Equal(t, before, s.Encode())
	}
	require.ErrorIs(t, s.ApplyEVMResolution(Impossible, 99, 99), ErrBounds)
	require.Equal(t, before, s.Encode())
	m := uint64(math.MaxUint64)
	// Authentic service may use the entire u64 counter range. Never wrap on
	// the next input, even if a stale external round is accidentally supplied.
	s.rootSlot, s.evmSlot = uint64(m), uint64(m)
	s.turns[0] = memberTurns{root: []turn{{slot: uint64(m), success: true}}, evm: []turn{{slot: uint64(m), success: false}}}
	s, err = DecodeState(s.Encode(), TestProfile, 1, a)
	require.NoError(t, err)
	before = s.Encode()
	require.ErrorIs(t, s.ApplyOrdinary(OrdinaryChild{ParentRound: 1, ChildRound: 2, ChildEpoch: 1, Leader: 2, NextCollector: 3}), ErrBounds)
	require.ErrorIs(t, s.ApplyEVMResolution(Block, 2, 2), ErrBounds)
	require.Equal(t, before, s.Encode())
}

// The largest state: full windows of sixteen members and turns that wait for a trial, counters at the end of
// their range.
func TestServiceStateSizeLimit(t *testing.T) {
	a := assignmentFor(t, MaxMembers)
	s, err := NewState(MainProfile, math.MaxUint64, a)
	require.NoError(t, err)
	s.rootSlot, s.evmSlot = math.MaxUint64, math.MaxUint64
	for i := range 1024 {
		s.samples = append(s.samples, sample{uint8(i % MaxMembers), []byte{0xff, 0xff}})
	}
	for age := uint64(2048); age > 0; {
		age--
		m := &s.turns[age%MaxMembers]
		m.root = append(m.root, turn{slot: s.rootSlot - age, success: age%3 == 0, nextCollector: uint8(age / 16 % 16)})
		if age >= 128 && age < 1152 {
			m.evm = append(m.evm, turn{slot: s.evmSlot - age, success: age%5 == 0})
		}
	}
	// All but the leader of the last turn wait for a trial.
	for age := uint64(120); age > 0; age-- {
		m := &s.turns[1+age%15]
		m.evm = append(m.evm, turn{slot: s.evmSlot - age, passed: true})
	}
	s.turns[0].evm = append(s.turns[0].evm[1:], turn{slot: s.evmSlot})
	for i := range s.health {
		s.health[i] = health{absent: true, failed: maxFailed, passed: maxPassed}
	}
	s.passedOver = 0xf800
	raw := s.Encode()
	require.Len(t, raw, 26_111)
	require.Less(t, len(raw), MaxServiceBytes)
	got, err := DecodeState(raw, MainProfile, math.MaxUint64, a)
	require.NoError(t, err)
	require.Equal(t, s, got)
	for _, row := range got.Summary(1, 1).Rows {
		require.EqualValues(t, 64, row.RootTurns)
	}
	s.turns[0].root = append([]turn{{slot: s.rootSlot - 2040}}, s.turns[0].root...)
	_, err = DecodeState(s.Encode(), MainProfile, math.MaxUint64, a)
	require.ErrorIs(t, err, ErrLength)
}

// The older half of the root turns must not reach a summary. The reference
// state forgets it after every block, as if only the counted turns were kept.
func TestSummaryCountsNewestTurns(t *testing.T) {
	for _, profile := range []Profile{TestProfile, MainProfile} {
		for _, n := range []int{4, 7, 16} {
			a := assignmentFor(t, n)
			l, _, err := profile.limits()
			require.NoError(t, err)
			horizon := uint64(2 * n * l)
			rng := rand.New(rand.NewPCG(uint64(profile), uint64(n)))
			id := func() uint64 { return a.ids[rng.IntN(n)] }
			long, err := NewState(profile, 1, a)
			require.NoError(t, err)
			short := long.Clone()
			type charge struct {
				slot   uint64
				member int
				turn
			}
			var all []charge
			parent, beyond := uint64(0), false
			for range 5 * n * l {
				gap := []uint64{0, 0, 0, 0, 0, 0, 0, 0, 1, 2}[rng.IntN(10)]
				switch rng.IntN(2 * n * l) {
				case 0:
					gap = horizon - 1
				case 1, 2:
					gap = uint64(4*n + 4)
				case 3, 4:
					gap = uint64(4*n + 5)
				}
				e := OrdinaryChild{ParentRound: parent, ChildRound: parent + gap + 1, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: parent > 0, Leader: id(), MissedLeader: id(), NextCollector: id(), ParentVoters: a.ids}
				parent = e.ChildRound
				index := func(id uint64) uint8 {
					i, err := a.index(id)
					require.NoError(t, err)
					return i
				}
				if gap > 0 && gap <= uint64(4*n+4) {
					all = append(all, charge{parent - 1, int(index(e.MissedLeader)), turn{slot: parent - 1, nextCollector: index(e.Leader)}})
				}
				all = append(all, charge{parent, int(index(e.Leader)), turn{slot: parent, success: true, nextCollector: index(e.NextCollector)}})
				require.NoError(t, long.ApplyOrdinary(e))
				require.NoError(t, short.ApplyOrdinary(e))
				for i := range short.turns {
					short.turns[i].root = trimTurns(short.turns[i].root, 0, l)
					beyond = beyond || len(long.turns[i].root) > l
				}
				want, err := short.Summary(1, parent).Encode()
				require.NoError(t, err)
				got, err := long.Summary(1, parent).Encode()
				require.NoError(t, err)
				require.Equal(t, want, got)
			}
			require.True(t, beyond)
			// What is kept is exactly the newest 2L turns within the horizon.
			for i := range n {
				var want []turn
				for _, c := range all {
					if c.member == i && c.slot+horizon > parent {
						want = append(want, c.turn)
					}
				}
				want = want[max(0, len(want)-2*l):]
				require.Equal(t, want, append([]turn(nil), long.turns[i].root...))
			}
			again, err := DecodeState(long.Encode(), profile, 1, a)
			require.NoError(t, err)
			require.Equal(t, long.Encode(), again.Encode())
		}
	}
}
