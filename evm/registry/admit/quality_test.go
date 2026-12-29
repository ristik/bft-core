package vradmit

import (
	"bytes"
	"fmt"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

func qualityPolicy() assignment.QualityPolicy {
	return assignment.QualityPolicy{PolicyId: 1, ModuleTag: posModuleTag, EconomicDigest: vrword.Keccak([]byte("economics")), Profile: 1, Turns: 8, CollectorMin: 4, TurnMin: 4, HorizonFactor: 2, GapFactor: 4, GapOffset: 4,
		Regular: assignment.QualityInterval{Rounds: 600, UcSeconds: 1200}, EmergencyMin: assignment.QualityInterval{Rounds: 600, UcSeconds: 1200}, MinSeats: 4, MaxSeats: 7, MaxOffers: 20, MaxLots: 1, BondUnit: big.NewInt(1), MinBond: big.NewInt(10), MaxVotingStake: big.NewInt(10), MaxVotes: 65536,
		ShareCap: assignment.QualityRate{Num: 1, Den: 4}, PoorRate: assignment.QualityRate{Num: 1, Den: 2}, HealthyRate: assignment.QualityRate{Num: 7, Den: 8}, Turnover: assignment.QualityRate{Num: 1, Den: 4}, OtherPoorMax: 1, RoutineDistance: assignment.QualityRate{Num: 1, Den: 2}, RepairDistance: assignment.QualityRate{Num: 2, Den: 3}, FirstExclusion: 2, MaxExclusion: 8, NewcomerDeferral: 1}
}

func qualitySeats(t *testing.T, ids []assignment.Identity) []assignment.QualitySeat {
	out := make([]assignment.QualitySeat, len(ids))
	for i, id := range ids {
		m, err := MemberOf(id)
		require.NoError(t, err)
		out[i] = assignment.QualitySeat{Id: m.ID, Generation: m.Generation, Weight: m.Weight, RawWeight: m.RawWeight, RootNodeWord: m.RootNodeWord, RootKeyHash: m.RootKeyHash, EvmNodeWord: m.EVMNodeWord, EvmKeyHash: m.EVMKeyHash, Payee: common.Address(m.Payee), ExposureDigest: m.ExposureDigest, Principal: new(big.Int).Set(id.Principal)}
	}
	return out
}

func governedWorld(t *testing.T, repairShrink ...bool) (*world, assignment.QualityResult) {
	return governedWorldWithWeight(t, 10, len(repairShrink) != 0 && repairShrink[0])
}

func governedWorldWithWeight(t *testing.T, weight uint64, shrink bool) (*world, assignment.QualityResult) {
	w := newWorld(t)
	w.current.PartitionParams[assignment.QualityProfileParam] = "1"
	var err error
	validators := w.succ.Validators
	if shrink {
		w.k = append(w.k, w.identity(5))
		w.j = append([]assignment.Identity(nil), w.k[:4]...)
		validators = append([]*types.NodeInfo(nil), w.current.Validators...)
		m := w.members[5]
		w.current.Validators = append(w.current.Validators, &types.NodeInfo{NodeID: m.evm, SigKey: m.ek.pub, Stake: 1})
	}
	for _, set := range [][]*types.NodeInfo{w.current.Validators, validators} {
		for _, v := range set {
			v.Stake = weight
		}
	}
	for _, ids := range [][]assignment.Identity{w.k, w.j} {
		for i := range ids {
			ids[i].Weight, ids[i].RawWeight = weight, weight
			ids[i].Principal = new(big.Int).SetUint64(weight)
		}
	}
	w.kRoot, w.jRoot = w.roots(w.k), w.roots(w.j)
	w.succ, err = epochtrust.NewSuccessor(w.current, validators)
	require.NoError(t, err)
	kd, err := assignment.IdentitiesDigest(w.k)
	require.NoError(t, err)
	w.baseHash, err = assignment.AssignmentHash(w.current, kd)
	require.NoError(t, err)
	w.build()
	w.cand.RegistryChanges[0].Payload, err = rootregistry.EncodeChange(rootregistry.KindCommitteeLimits, uint64(4), uint64(7), uint64(7))
	require.NoError(t, err)
	base, err := vrschema.ChangesDigestOf(w.cand.RegistryChanges)
	require.NoError(t, err)
	q := assignment.QualityResult{Version: 1, Authority: uint8(continuity.ServicePoS), Mode: uint8(continuity.Routine), ResultId: w.r, Predecessor: w.state.Output.Predecessor, Attempt: w.state.Output.Attempt,
		Origin: vrword.Keccak([]byte("origin")), TrHash: vrword.Keccak([]byte("TR")), StatHash: vrword.Keccak([]byte("stat")), AcknowledgedDigest: assignment.AcknowledgedQualityDigest(w.k), EvidenceDigest: vrword.Keccak([]byte("evidence")), QueueDigest: vrword.Keccak([]byte("queue")), Policy: qualityPolicy(), Classes: assignment.QualityClasses{Healthy: 7, Poor: 8, PoorEvm: 8}, Departures: []uint8{0, 0, 0, 4}, Primary: qualitySeats(t, w.j), Recovery: qualitySeats(t, w.k), BaseSnapshot: w.snap, BaseChanges: base}
	if shrink {
		q.Mode = uint8(continuity.EmergencyRepair)
		q.Classes = assignment.QualityClasses{Healthy: 15, Poor: 16, Silent: 16, PoorEvm: 16}
		q.Departures = []uint8{0, 0, 0, 0, 4}
	}
	q.PolicyDigest, err = q.Policy.Digest()
	require.NoError(t, err)
	return w, q
}

func publishQuality(t *testing.T, w *world, q assignment.QualityResult) {
	raw, err := q.Encode()
	require.NoError(t, err)
	snapshot, err := q.SnapshotDigest()
	require.NoError(t, err)
	ch, err := q.ChangesDigest()
	require.NoError(t, err)
	w.cand.Version = assignment.QualityCandidateVersion
	w.cand.Quality = raw
	w.cand.Authorization.SnapshotDigest = snapshot[:]
	w.cand.Authorization.Policies = q.PolicyDigest[:]
	o := &w.state.Output
	if o.Native {
		o.ModuleTag = vrschema.RegistryNative
	} else {
		o.ModuleTag = q.Policy.ModuleTag
	}
	o.SnapshotDigest = snapshot
	o.PolicyDigest = q.PolicyDigest
	w.commit()
	o.ChangesDigest = ch
	o.OutputCommit = vrschema.OutputCommit(vrschema.OutputCommitInput{Network: w.state.Network, ChainID: w.dep.ChainID, Registry: w.dep.Registry, ResultID: w.r, Predecessor: o.Predecessor, Attempt: o.Attempt, ModuleTag: o.ModuleTag, Native: o.Native, SnapshotDigest: o.SnapshotDigest, PolicyDigest: o.PolicyDigest, MembersDigest: o.MembersDigest, KDigest: o.KDigest, ChangesDigest: o.ChangesDigest})
}

func TestGovernedNativeRangeRepair(t *testing.T) {
	for _, tc := range []struct {
		name             string
		shrinkFixture    bool
		minimum, maximum uint8
		first            bool
	}{
		{"below revised minimum", false, 5, 7, false},
		{"above revised maximum", true, 4, 4, false},
		// The registry counts its own results from 0.
		{"first result of the registry", false, 5, 7, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, q := governedWorld(t, tc.shrinkFixture)
			w.j = append([]assignment.Identity(nil), w.k...)
			w.jRoot = w.roots(w.j)
			var err error
			w.succ, err = epochtrust.NewSuccessor(w.current, w.current.Validators)
			require.NoError(t, err)
			w.native = true
			w.build()
			w.state.Limits = vrschema.CommitteeLimits{NMin: uint32(tc.minimum), NTarget: uint32(tc.minimum), NMax: uint32(tc.maximum)}
			w.cand.RegistryChanges[0].Payload, err = rootregistry.EncodeChange(rootregistry.KindCommitteeLimits, uint64(4), uint64(7), uint64(7))
			require.NoError(t, err)
			q.BaseChanges, err = vrschema.ChangesDigestOf(w.cand.RegistryChanges)
			require.NoError(t, err)
			q.Policy.MinSeats, q.Policy.MaxSeats = tc.minimum, tc.maximum
			q.PolicyDigest, err = q.Policy.Digest()
			require.NoError(t, err)
			q.Authority, q.Mode = uint8(continuity.Native), uint8(continuity.Routine)
			q.Classes = assignment.QualityClasses{}
			q.StatHash, q.EvidenceDigest, q.QueueDigest, q.BaseSnapshot = vrword.Word{}, vrword.Word{}, vrword.Word{}, vrword.Word{}
			q.Primary, q.Recovery = qualitySeats(t, w.j), qualitySeats(t, w.k)
			q.Departures = make([]uint8, len(w.k))
			if tc.first {
				w.state.Output.Attempt, q.Attempt = 0, 0
			}
			publishQuality(t, w, q)
			a := w.admission()
			require.NoError(t, rootregistry.VerifyCandidateRules(a.Candidate, a.Verify, a.Lifecycle))
			_, err = VerifyRegistryOutput(a)
			require.NoError(t, err)
			raw, err := w.cand.Encode()
			require.NoError(t, err)
			_, err = assignment.DecodeCommittedCandidate(raw)
			require.NoError(t, err)

			// A changed full bid can retain exactly the same capped votes. The
			// range exception still requires the acknowledged principal.
			q.Primary[0].Principal = big.NewInt(20)
			publishQuality(t, w, q)
			a = w.admission()
			require.Error(t, rootregistry.VerifyCandidateRules(a.Candidate, a.Verify, a.Lifecycle))
			_, err = VerifyRegistryOutput(a)
			require.ErrorIs(t, err, ErrLimits)
		})
	}
}

func TestGovernedQualityCandidatePrepareFreezeAndRecovery(t *testing.T) {
	w, q := governedWorld(t, true)
	publishQuality(t, w, q)
	a := w.admission()
	a.Lifecycle.Policy = continuity.Policy{MaxM: 0, MaxDistNum: 0, MaxDistDen: 1}
	require.NoError(t, rootregistry.VerifyCandidateRules(a.Candidate, a.Verify, a.Lifecycle))
	_, err := VerifyRegistryOutput(a)
	require.NoError(t, err)
	raw, err := w.cand.Encode()
	require.NoError(t, err)
	decoded, err := rootregistry.DecodeCandidateForProfile(raw, false, 1)
	require.NoError(t, err)
	require.Equal(t, w.cand.Quality, decoded.Quality)
	_, err = rootregistry.DecodeCandidateForProfile(raw, false, 0)
	require.Error(t, err)
	_, err = rootregistry.DecodeCandidateForProfile(raw, true, 1)
	require.Error(t, err)
	installed, err := epochtrust.Activate(w.succ, 40)
	require.NoError(t, err)
	head, err := assignment.DecodeCommittedCandidate(raw)
	require.NoError(t, err)
	lc, succ, roots, bindings, err := assignment.DeriveRecovery(assignment.Head{Candidate: head, Successor: w.succ}, installed)
	require.NoError(t, err)
	pop := assignment.PoPContext{Network: fxNetwork, Attempt: 1, Predecessor: [32]byte{9}}
	supersedes := &assignment.Supersession{SupersededH: bytes.Repeat([]byte{1}, 32), BaseRootEpoch: 1, BaseShardEpoch: 3, BaseActiveHash: bytes.Repeat([]byte{2}, 32), ChainLen: 1, ChainCommitment: bytes.Repeat([]byte{3}, 32)}
	r, err := assignment.NewCandidateWith(epochtrust.UnitRules, pop, roots, installed, succ, nil, supersedes, bindings, lc, nil)
	require.NoError(t, err)
	require.Equal(t, uint64(assignment.QualityRecoveryVersion), r.Version)
	rb, err := r.Encode()
	require.NoError(t, err)
	r, err = assignment.DecodeCandidate(rb)
	require.NoError(t, err)
	ctx := a.Lifecycle
	ctx.Pending = 1
	ctx.Head = &assignment.Head{Candidate: head, Successor: w.succ}
	require.NoError(t, assignment.VerifyLifecycle(r, ctx))
	bad := r
	bad.Quality = bytes.Clone(r.Quality)
	bad.Quality[len(bad.Quality)-1] ^= 1
	require.ErrorIs(t, assignment.VerifyLifecycle(bad, ctx), assignment.ErrRecoveryLineage)
	bad = r
	bad.Identities = append([]assignment.Identity(nil), r.Identities...)
	bad.Identities[0].OperatorPayee = bytes.Repeat([]byte{9}, 20)
	require.Error(t, assignment.VerifyLifecycle(bad, ctx))
	ctx.CommittedRecoveries = 1
	require.ErrorIs(t, assignment.VerifyLifecycle(r, ctx), assignment.ErrRecoveryUsed)
}

func TestGovernedQualityRefusalAtBothAdmissionBoundaries(t *testing.T) {
	w, q := governedWorld(t)
	q.Mode = uint8(continuity.Hold)
	publishQuality(t, w, q)
	a := w.admission()
	err := rootregistry.VerifyCandidateRules(a.Candidate, a.Verify, a.Lifecycle)
	require.ErrorIs(t, err, rootregistry.ErrH3)
	_, freeze := VerifyRegistryOutput(a)
	require.EqualError(t, freeze, err.Error())
	w, q = governedWorld(t)
	publishQuality(t, w, q)
	a = w.admission()
	a.State.Output.ChangesDigest[0] ^= 1
	_, err = VerifyRegistryOutput(a)
	require.ErrorIs(t, err, ErrCommit)
	// A four-seat conversion clips the changed full principal back to the same
	// capped raw and effective votes. The acknowledged snapshot must still win.
	w, q = governedWorld(t)
	q.Recovery[0].Principal = big.NewInt(20)
	publishQuality(t, w, q)
	a = w.admission()
	err = rootregistry.VerifyCandidateRules(a.Candidate, a.Verify, a.Lifecycle)
	require.ErrorContains(t, err, "incumbent principal")
	_, freeze = VerifyRegistryOutput(a)
	require.EqualError(t, freeze, err.Error())
	// An election module counts its results from 1. Only the registry itself starts at 0,
	// so such a result enters neither a candidate nor the voters' check of the commitments.
	w, q = governedWorld(t)
	w.state.Output.Attempt, q.Attempt = 0, 0
	publishQuality(t, w, q)
	_, err = w.cand.Encode()
	require.ErrorIs(t, err, assignment.ErrQualityResult)
	_, err = QualityChangesCommit(w.cand.Quality, w.state, w.cand.RegistryChanges)
	require.ErrorIs(t, err, assignment.ErrQualityResult)
}

func TestGovernedQualityABIAndBounds(t *testing.T) {
	w, q := governedWorld(t)
	publishQuality(t, w, q)
	raw := w.cand.Quality
	got, err := assignment.DecodeQualityResult(raw)
	require.NoError(t, err)
	again, err := got.Encode()
	require.NoError(t, err)
	require.Equal(t, raw, again)
	dirty := bytes.Clone(raw)
	dirty[32] = 1
	offset := bytes.Clone(raw)
	offset[61*32+31] ^= 1
	for _, b := range [][]byte{raw[:len(raw)-1], append(bytes.Clone(raw), make([]byte, 32)...), append([]byte{0xff}, raw[1:]...), dirty, offset} {
		_, err := assignment.DecodeQualityResult(b)
		require.Error(t, err)
	}
	rpcReturn := append(vrword.Encode(vrword.U64(1), vrword.U64(64)), raw[32:]...)
	gotRaw, err := assignment.DecodeQualityOutput(rpcReturn)
	require.NoError(t, err)
	require.Equal(t, raw, gotRaw)
	// Independent ABI words, including the offset of one dynamic tuple argument.
	digest, err := q.Digest()
	require.NoError(t, err)
	require.Equal(t, vrword.Keccak(vrword.Encode(vrword.Keccak([]byte("unicity.vr.quality-result.v1")), vrword.U64(64)), raw[32:]), digest)
	require.Equal(t, vrword.Keccak(vrword.Encode(vrword.Keccak([]byte("unicity.vr.policy.v1"))), raw[13*32:51*32]), q.PolicyDigest)
	ch, err := q.ChangesDigest()
	require.NoError(t, err)
	pre := vrword.Encode(vrword.Keccak([]byte("unicity.vr.changes.v2")), q.BaseChanges, vrword.U64(uint64(q.Authority)), vrword.U64(uint64(q.Mode)), vrword.U64(160), vrword.U64(uint64(len(q.Departures))))
	for _, reason := range q.Departures {
		pre = append(pre, vrword.Encode(vrword.U64(uint64(reason)))...)
	}
	require.Equal(t, vrword.Keccak(pre), ch)
	// The native identity CBOR is the original ten-element array.
	native, err := types.Cbor.Marshal(w.k[0])
	require.NoError(t, err)
	var fields []any
	require.NoError(t, types.Cbor.Unmarshal(native, &fields))
	require.Len(t, fields, 10)
	q.Primary, q.Recovery = make([]assignment.QualitySeat, 16), make([]assignment.QualitySeat, 16)
	q.Departures = make([]uint8, 16)
	for i := range q.Primary {
		q.Primary[i], q.Recovery[i] = got.Primary[0], got.Recovery[0]
	}
	large, err := q.Encode()
	require.NoError(t, err)
	require.Len(t, large, 13984)
	_, err = assignment.DecodeQualityResult(large)
	require.NoError(t, err) // roster semantics are checked at admission
	q.Primary = append(q.Primary, got.Primary[0])
	_, err = q.Encode()
	require.Error(t, err)
}

func TestGovernedStandingCodecAndProfile(t *testing.T) {
	w, q := governedWorld(t)
	publishQuality(t, w, q)
	c := w.cand
	c.Version = assignment.QualityStandingVersion
	c.PoPs = nil
	for i := range c.Identities {
		c.Standing = append(c.Standing, assignment.StandingReference{Version: 1, Digest: vrword.U64(uint64(i + 1))})
	}
	raw, err := c.Encode()
	require.NoError(t, err)
	decoded, err := rootregistry.DecodeCandidateForProfile(raw, true, 1)
	require.NoError(t, err)
	require.Equal(t, c.Quality, decoded.Quality)
	require.Equal(t, uint64(assignment.QualityStandingVersion), decoded.Version)
	_, err = rootregistry.DecodeCandidateForProfile(raw, false, 1)
	require.Error(t, err)
	_, err = rootregistry.DecodeCandidateForProfile(raw, true, 0)
	require.Error(t, err)
	view, err := assignment.DecodeCommittedCandidate(raw)
	require.NoError(t, err)
	require.NoError(t, assignment.VerifyCommittedKind(raw, view, w.succ, true))
	require.Error(t, assignment.VerifyCommittedKind(raw, view, w.succ, false))
	a := w.admission()
	a.Verify.Derived = true
	require.NoError(t, rootregistry.VerifyCandidateRules(decoded, a.Verify, a.Lifecycle))
}

func TestGovernedPoAUsesUnitWeightsAndNoStake(t *testing.T) {
	w, q := governedWorldWithWeight(t, 1, false)
	q.Authority = uint8(continuity.PoA)
	q.Mode = uint8(continuity.Routine)
	q.StatHash, q.EvidenceDigest, q.QueueDigest = vrword.Word{}, vrword.Word{}, vrword.Word{}
	q.Classes = assignment.QualityClasses{}
	q.Departures = []uint8{0, 0, 0, uint8(continuity.GovernanceRemoval)}
	q.Policy.ModuleTag = vrschema.PoaModuleTag
	q.Policy.BondUnit, q.Policy.MinBond = big.NewInt(0), big.NewInt(0)
	for i := range q.Primary {
		q.Primary[i].Principal = big.NewInt(0)
	}
	for i := range q.Recovery {
		q.Recovery[i].Principal = big.NewInt(0)
		w.k[i].Principal = nil
	}
	var err error
	q.PolicyDigest, err = q.Policy.Digest()
	require.NoError(t, err)
	publishQuality(t, w, q)
	_, err = VerifyRegistryOutput(w.admission())
	require.NoError(t, err)
}

func TestGovernedGenesisAndFullWidthPrincipal(t *testing.T) {
	w, q := governedWorld(t)
	unit := new(big.Int).Lsh(big.NewInt(1), 100)
	minimum := new(big.Int).Mul(unit, big.NewInt(10))
	q.Policy.BondUnit, q.Policy.MinBond, q.Policy.MaxVotingStake = unit, minimum, minimum
	for i := range w.k {
		w.k[i].Principal = new(big.Int).Set(minimum)
		q.Recovery[i].Principal = new(big.Int).Set(minimum)
	}
	for i := range q.Primary {
		q.Primary[i].Principal = new(big.Int).Set(minimum)
	}
	// The full bid does not fit u64. Its quotient fits, but the four-seat cap
	// leaves precisely ten backing units and ten effective votes for every seat.
	q.Primary[3].Principal = new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 150), big.NewInt(123))
	var err error
	q.PolicyDigest, err = q.Policy.Digest()
	require.NoError(t, err)
	snapshot, err := assignment.EncodeQualityGenesisPrincipals(w.current.Epoch, w.k)
	require.NoError(t, err)
	w.current.PartitionParams[assignment.QualityGenesisPrincipalsParam] = snapshot
	legacy := append([]assignment.Identity(nil), w.k...)
	for i := range legacy {
		legacy[i].Principal = nil
	}
	restored, err := assignment.BindQualityIncumbent(w.current, w.current.Epoch, legacy)
	require.NoError(t, err)
	for i := range restored {
		require.Equal(t, w.k[i].Principal, restored[i].Principal)
	}
	_, err = assignment.BindQualityIncumbent(w.current, w.current.Epoch+1, legacy)
	require.Error(t, err)
	invalid := append([]assignment.Identity(nil), legacy...)
	invalid[0].Weight++
	_, err = assignment.BindQualityIncumbent(w.current, w.current.Epoch, invalid)
	require.Error(t, err)
	w.succ, err = epochtrust.NewSuccessor(w.current, w.succ.Validators)
	require.NoError(t, err)
	kd, err := assignment.IdentitiesDigest(w.k)
	require.NoError(t, err)
	w.baseHash, err = assignment.AssignmentHash(w.current, kd)
	require.NoError(t, err)
	w.build()
	w.cand.RegistryChanges[0].Payload, err = rootregistry.EncodeChange(rootregistry.KindCommitteeLimits, uint64(4), uint64(7), uint64(7))
	require.NoError(t, err)
	q.BaseChanges, err = vrschema.ChangesDigestOf(w.cand.RegistryChanges)
	require.NoError(t, err)
	publishQuality(t, w, q)
	a := w.admission()
	a.Lifecycle.Incumbent = restored
	_, err = VerifyRegistryOutput(a)
	require.NoError(t, err)
	result, err := assignment.DecodeQualityResult(w.cand.Quality)
	require.NoError(t, err)
	require.Equal(t, q.Primary[3].Principal, result.Primary[3].Principal)
}

// The registry's own result for a timing record keeps the committee, whatever the state of the election. The limits on size and turnover don't
// judge it, so it passes when the committee is out of its range and when a backing principal became smaller.
func TestParameterResultKeepsTheCommittee(t *testing.T) {
	pace, err := certification.PaceOfMillis(800, 500, 1_000, 5_000)
	require.NoError(t, err)
	parameterWorld := func(t *testing.T, change func(w *world, q *assignment.QualityResult)) (*world, Admission) {
		w, q := governedWorld(t)
		for i := range w.k {
			w.k[i].Principal = big.NewInt(19)
		}
		w.j = append([]assignment.Identity(nil), w.k...)
		w.jRoot = w.roots(w.j)
		var err error
		w.succ, err = epochtrust.NewSuccessor(w.current, w.current.Validators)
		require.NoError(t, err)
		w.native = true
		w.j[1].Principal = big.NewInt(13)
		w.build()
		w.state.Limits = vrschema.CommitteeLimits{NMin: 6, NTarget: 6, NMax: 7} // four sit
		payload, err := rootregistry.EncodeChange(rootregistry.KindSetParameters, uint64(1), uint64(900), uint64(500), uint64(1_000), uint64(6_000))
		require.NoError(t, err)
		w.cand.RegistryChanges = []rootregistry.RegistryChange{{ID: 4, Kind: uint64(rootregistry.KindSetParameters), Payload: payload}}
		q.Policy.MinSeats, q.Policy.MaxSeats = 6, 7
		q.PolicyDigest, err = q.Policy.Digest()
		require.NoError(t, err)
		q.Authority, q.Mode = uint8(continuity.Native), uint8(continuity.Routine)
		q.Classes = assignment.QualityClasses{}
		q.StatHash, q.EvidenceDigest, q.QueueDigest, q.BaseSnapshot = vrword.Word{}, vrword.Word{}, vrword.Word{}, vrword.Word{}
		q.Excluded, q.DoubleSigned = 0b0101, 0b0001 // the truth of the moment, nobody leaves
		q.Departures = make([]uint8, len(w.k))
		q.Primary, q.Recovery = qualitySeats(t, w.j), qualitySeats(t, w.k)
		if change != nil {
			change(w, &q)
		}
		q.BaseChanges, err = vrschema.ChangesDigestOf(w.cand.RegistryChanges)
		require.NoError(t, err)
		publishQuality(t, w, q)
		a := w.admission()
		a.Fold.Timing = rootregistry.Timing{Current: pace, Preceding: pace}
		return w, a
	}
	check := func(t *testing.T, a Admission) error {
		rules := rootregistry.VerifyCandidateRules(a.Candidate, a.Verify, a.Lifecycle)
		_, err := VerifyRegistryOutput(a)
		require.Equal(t, rules == nil, err == nil, "the check before the Prepare and the Freeze agree: %v, %v", rules, err)
		return err
	}

	w, a := parameterWorld(t, nil)
	require.NoError(t, check(t, a))
	raw, err := a.Candidate.Encode()
	require.NoError(t, err)
	c, err := assignment.DecodeCommittedCandidate(raw)
	require.NoError(t, err)
	require.True(t, c.Parameters)
	require.EqualValues(t, 13, c.Identities[1].Principal.Uint64())

	for name, change := range map[string]func(w *world, q *assignment.QualityResult){
		"another change with the same seats": func(w *world, _ *assignment.QualityResult) {
			payload, err := rootregistry.EncodeChange(rootregistry.KindCommitteeLimits, uint64(6), uint64(6), uint64(7))
			require.NoError(t, err)
			w.cand.RegistryChanges = []rootregistry.RegistryChange{{ID: 4, Kind: uint64(rootregistry.KindCommitteeLimits), Payload: payload}}
		},
		"a larger principal": func(w *world, q *assignment.QualityResult) {
			q.Primary[1].Principal, w.cand.Identities[1].Principal = big.NewInt(20), big.NewInt(20)
		},
		"a departure":             func(_ *world, q *assignment.QualityResult) { q.Departures[1] = uint8(continuity.VoluntaryExit) },
		"double signing unproven": func(_ *world, q *assignment.QualityResult) { q.DoubleSigned = 0b0010 },
		"an exclusion of nobody":  func(_ *world, q *assignment.QualityResult) { q.Excluded |= 1 << 9 },
	} {
		t.Run(name, func(t *testing.T) {
			_, a := parameterWorld(t, change)
			require.Error(t, check(t, a))
		})
	}

	// The committed result is read again where the next epoch starts, and in its return, which installs K with the principals that it had.
	installed, err := epochtrust.Activate(w.succ, 40)
	require.NoError(t, err)
	for _, standing := range []bool{false, true} {
		t.Run(fmt.Sprintf("committed, standing consent %v", standing), func(t *testing.T) {
			c := a.Candidate
			if standing {
				c.Version, c.PoPs = assignment.QualityStandingVersion, nil
				for i := range c.Identities {
					c.Standing = append(c.Standing, assignment.StandingReference{Version: 1, Digest: vrword.U64(uint64(i + 1))})
				}
			}
			raw, err := c.Encode()
			require.NoError(t, err)
			head, err := assignment.DecodeCommittedCandidate(raw)
			require.NoError(t, err)
			require.NoError(t, assignment.VerifyCommittedKind(raw, head, w.succ, standing))

			lc, succ, roots, bindings, err := assignment.DeriveRecovery(assignment.Head{Candidate: head, Successor: w.succ}, installed)
			require.NoError(t, err)
			supersedes := &assignment.Supersession{SupersededH: bytes.Repeat([]byte{1}, 32), BaseRootEpoch: 1, BaseShardEpoch: 3,
				BaseActiveHash: bytes.Repeat([]byte{2}, 32), ChainLen: 1, ChainCommitment: bytes.Repeat([]byte{3}, 32)}
			back, err := assignment.NewCandidateWith(epochtrust.UnitRules, assignment.PoPContext{Network: fxNetwork, Attempt: 1, Predecessor: [32]byte{9}},
				roots, installed, succ, nil, supersedes, bindings, lc, nil)
			require.NoError(t, err)
			ctx := a.Lifecycle
			ctx.Pending, ctx.Head = 1, &assignment.Head{Candidate: head, Successor: w.succ}
			require.NoError(t, assignment.VerifyLifecycle(back, ctx))
			raw, err = back.Encode()
			require.NoError(t, err)
			back, err = assignment.DecodeCommittedCandidate(raw)
			require.NoError(t, err)
			require.False(t, back.Parameters)
			require.NoError(t, assignment.VerifyCommittedKind(raw, back, succ, standing))
			require.EqualValues(t, 19, back.Identities[1].Principal.Uint64())
		})
	}
}
