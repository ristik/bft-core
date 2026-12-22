package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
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
	require.Len(t, minRaw, 150)
	maxRaw, err := big.Encode()
	require.NoError(t, err)
	require.Len(t, maxRaw, 423)
	minPair, err := EncodePair(small, small)
	require.NoError(t, err)
	require.Len(t, minPair, 302)
	maxPair, err := EncodePair(big, big)
	require.NoError(t, err)
	require.Len(t, maxPair, 848)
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
	for _, bad := range [][]byte{nil, append(maxPair, 0), append([]byte{0, 149}, minPair[2:]...), append([]byte{1, 168}, maxPair[2:]...), append([]byte{0, 151}, minPair[2:]...)} {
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
	fixture := func() A {
		return A{U(epoch), B(a.digest[:]), U(4), U(1), A{A{U(1), B{0xf0}}}, A{A{A{A{U(1), U(1)}, A{U(3), U(0), U(1)}}, A{A{U(1), U(0)}}}, A{A{A{U(2), U(1)}, A{U(4), U(1)}}, A{}}, A{A{}, A{}}, A{A{}, A{}}, A{A{}, A{}}}}
	}
	valid := canonicalcbor.Marshal(fixture())
	s, err := DecodeState(valid, TestProfile, epoch, a)
	require.NoError(t, err)
	require.Equal(t, valid, s.Encode())
	for name, mutate := range map[string]func(A){
		"foreign epoch":         func(a A) { a[0] = U(2) },
		"wrong digest":          func(a A) { a[1] = B(make([]byte, 32)) },
		"unknown collector":     func(a A) { a[4].(A)[0].(A)[0] = U(5) },
		"bitmap padding":        func(a A) { a[4].(A)[0].(A)[1] = B{0xf1} },
		"lack quorum":           func(a A) { a[4].(A)[0].(A)[1] = B{0xe0} },
		"bitmap width":          func(a A) { a[4].(A)[0].(A)[1] = B{0xff, 0xff} },
		"foreign member count":  func(a A) { a[5] = a[5].(A)[:4] },
		"duplicate slot":        func(a A) { a[5].(A)[1].(A)[0].(A)[0].(A)[0] = U(1) },
		"nonincreasing slot":    func(a A) { a[5].(A)[0].(A)[0].(A)[1].(A)[0] = U(1) },
		"expired slot":          func(a A) { a[2] = U(100) },
		"future slot":           func(a A) { a[5].(A)[1].(A)[0].(A)[1].(A)[0] = U(5) },
		"missing collector":     func(a A) { a[5].(A)[0].(A)[0].(A)[1] = A{U(3), U(0)} },
		"bad next collector":    func(a A) { a[5].(A)[0].(A)[0].(A)[1].(A)[2] = U(5) },
		"collector on EVM miss": func(a A) { a[5].(A)[0].(A)[1].(A)[0] = A{U(1), U(0), U(2)} },
		"invalid success bit":   func(a A) { a[5].(A)[0].(A)[0].(A)[0].(A)[1] = U(2) },
		"missing latest turn":   func(a A) { a[5].(A)[1].(A)[0] = A{A{U(2), U(1)}} },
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
	require.NoError(t, s.ApplyOrdinary(OrdinaryChild{ChildRound: 1, ChildEpoch: 1, Leader: 1}))
	before := s.Encode()
	for _, event := range []OrdinaryChild{
		{ParentRound: 1, ChildRound: 2, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, ParentVoters: []uint64{1, 2}},
		{ParentRound: 1, ChildRound: 2, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, ParentVoters: []uint64{1, 2, 2, 3}},
		{ParentRound: 1, ChildRound: 3, ParentEpoch: 1, ChildEpoch: 1, ParentOrdinary: true, Leader: 2, MissedLeader: 99},
	} {
		require.Error(t, s.ApplyOrdinary(event))
		require.Equal(t, before, s.Encode())
	}
	for _, kind := range []Resolution{NoResolution, Cancelled, Recertified} {
		require.NoError(t, s.ApplyEVMResolution(kind, 0))
		require.Equal(t, before, s.Encode())
	}
	require.ErrorIs(t, s.ApplyEVMResolution(Impossible, 99), ErrBounds)
	require.Equal(t, before, s.Encode())
	m := uint64(math.MaxUint64)
	// Authentic service may use the entire u64 counter range. Never wrap on
	// the next input, even if a stale external round is accidentally supplied.
	s.rootSlot, s.evmSlot = uint64(m), uint64(m)
	s.turns[0] = memberTurns{root: []turn{{slot: uint64(m), success: true}}, evm: []turn{{slot: uint64(m), success: false}}}
	s, err = DecodeState(s.Encode(), TestProfile, 1, a)
	require.NoError(t, err)
	before = s.Encode()
	require.ErrorIs(t, s.ApplyOrdinary(OrdinaryChild{ParentRound: 1, ChildRound: 2, ChildEpoch: 1, Leader: 2}), ErrBounds)
	require.ErrorIs(t, s.ApplyEVMResolution(Block, 2), ErrBounds)
	require.Equal(t, before, s.Encode())
}
