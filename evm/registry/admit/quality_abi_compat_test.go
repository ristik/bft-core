package vradmit

import (
	"math"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// The original Ethereum ABI schema is a test-only oracle. This proves that
// the core's fixed-word codec has the same output as the prior implementation.
func field(name, typ string, sub ...abi.ArgumentMarshaling) abi.ArgumentMarshaling {
	return abi.ArgumentMarshaling{Name: name, Type: typ, Components: sub}
}

var rateABI = []abi.ArgumentMarshaling{field("num", "uint16"), field("den", "uint16")}
var intervalABI = []abi.ArgumentMarshaling{field("rounds", "uint64"), field("ucSeconds", "uint64")}
var policyABI = []abi.ArgumentMarshaling{
	field("policyId", "uint32"), field("moduleTag", "bytes32"), field("economicDigest", "bytes32"), field("profile", "uint8"),
	field("turns", "uint8"), field("collectorMin", "uint8"), field("turnMin", "uint8"), field("horizonFactor", "uint8"), field("gapFactor", "uint8"), field("gapOffset", "uint8"),
	field("regular", "tuple", intervalABI...), field("emergencyMin", "tuple", intervalABI...),
	field("minSeats", "uint8"), field("maxSeats", "uint8"), field("maxOffers", "uint8"), field("maxLots", "uint8"), field("bondUnit", "uint128"), field("minBond", "uint128"), field("maxVotingStake", "uint128"), field("maxVotes", "uint64"),
	field("shareCap", "tuple", rateABI...), field("poorRate", "tuple", rateABI...), field("healthyRate", "tuple", rateABI...), field("turnover", "tuple", rateABI...), field("otherPoorMax", "uint8"),
	field("routineDistance", "tuple", rateABI...), field("repairDistance", "tuple", rateABI...), field("firstExclusion", "uint8"), field("maxExclusion", "uint8"), field("newcomerDeferral", "uint8"),
}
var classesABI = []abi.ArgumentMarshaling{
	field("healthy", "uint16"), field("poor", "uint16"), field("unmeasured", "uint16"), field("silent", "uint16"), field("poorVotes", "uint16"), field("poorRoot", "uint16"), field("poorEvm", "uint16"),
}
var seatABI = []abi.ArgumentMarshaling{
	field("id", "uint64"), field("generation", "uint64"), field("weight", "uint64"), field("rawWeight", "uint64"),
	field("rootNodeWord", "bytes32"), field("rootKeyHash", "bytes32"), field("evmNodeWord", "bytes32"), field("evmKeyHash", "bytes32"), field("payee", "address"), field("exposureDigest", "bytes32"), field("principal", "uint256"),
}
var resultABI = []abi.ArgumentMarshaling{
	field("version", "uint8"), field("authority", "uint8"), field("mode", "uint8"), field("resultId", "bytes32"), field("predecessor", "bytes32"), field("attempt", "uint64"),
	field("origin", "bytes32"), field("trHash", "bytes32"), field("statHash", "bytes32"), field("acknowledgedDigest", "bytes32"), field("evidenceDigest", "bytes32"), field("queueDigest", "bytes32"),
	field("policy", "tuple", policyABI...), field("policyDigest", "bytes32"), field("excluded", "uint16"), field("doubleSigned", "uint16"), field("classes", "tuple", classesABI...), field("departures", "uint8[]"), field("primary", "tuple[]", seatABI...), field("recovery", "tuple[]", seatABI...), field("baseSnapshot", "bytes32"), field("baseChanges", "bytes32"),
}

func abiType(t string, components []abi.ArgumentMarshaling) abi.Type {
	a, err := abi.NewType(t, "", components)
	if err != nil {
		panic(err)
	}
	return a
}

var qualityTuple = abiType("tuple", resultABI)
var policyTuple = abiType("tuple", policyABI)
var qualityArguments = abi.Arguments{{Type: qualityTuple}}
var wordABI = abiType("bytes32", nil)

func TestGovernedQualityCoreABIMatchesOriginalEthereumEncoding(t *testing.T) {
	_, base := governedWorld(t)
	referenceChanges := abi.Arguments{{Type: wordABI}, {Type: wordABI}, {Type: abiType("uint8", nil)}, {Type: abiType("uint8", nil)}, {Type: abiType("uint8[]", nil)}}
	domain := func(label string) vrword.Word { return vrword.Keccak([]byte(label)) }
	check := func(q assignment.QualityResult) {
		t.Helper()
		expected, err := qualityArguments.Pack(q)
		require.NoError(t, err)
		actual, err := q.Encode()
		require.NoError(t, err)
		require.Equal(t, expected, actual)
		expectedPolicy, err := (abi.Arguments{{Type: wordABI}, {Type: policyTuple}}).Pack(domain("unicity.vr.policy.v1"), q.Policy)
		require.NoError(t, err)
		policyDigest, err := q.Policy.Digest()
		require.NoError(t, err)
		require.Equal(t, vrword.Keccak(expectedPolicy), policyDigest)
		expectedDigest, err := (abi.Arguments{{Type: wordABI}, {Type: qualityTuple}}).Pack(domain("unicity.vr.quality-result.v1"), q)
		require.NoError(t, err)
		digest, err := q.Digest()
		require.NoError(t, err)
		require.Equal(t, vrword.Keccak(expectedDigest), digest)
		expectedChange, err := referenceChanges.Pack(domain("unicity.vr.changes.v2"), q.BaseChanges, q.Authority, q.Mode, q.Departures)
		require.NoError(t, err)
		changes, err := q.ChangesDigest()
		require.NoError(t, err)
		require.Equal(t, vrword.Keccak(expectedChange), changes)
		snapshot, err := q.SnapshotDigest()
		require.NoError(t, err)
		require.Equal(t, vrword.Keccak(vrword.Encode(domain("unicity.vr.snapshot.v2"), q.BaseSnapshot, digest)), snapshot)
	}
	check(base)
	raw, err := base.Encode()
	require.NoError(t, err)
	decoded, err := assignment.DecodeQualityResult(raw)
	require.NoError(t, err)
	check(decoded)
	// Distinct values at every static position and all possible dynamic array
	// lengths. The encoder's structural bounds are independent of policy semantics.
	for n := 0; n <= 16; n++ {
		q := base
		q.Version, q.Authority, q.Mode = 255, 254, 253
		q.Attempt = math.MaxUint64
		q.ResultId, q.Predecessor, q.Origin, q.TrHash, q.StatHash, q.AcknowledgedDigest, q.EvidenceDigest, q.QueueDigest = vrword.U64(1), vrword.U64(2), vrword.U64(3), vrword.U64(4), vrword.U64(5), vrword.U64(6), vrword.U64(7), vrword.U64(8)
		q.Policy = assignment.QualityPolicy{PolicyId: math.MaxUint32, ModuleTag: vrword.U64(9), EconomicDigest: vrword.U64(10), Profile: 11, Turns: 12, CollectorMin: 13, TurnMin: 14, HorizonFactor: 15, GapFactor: 16, GapOffset: 17,
			Regular: assignment.QualityInterval{Rounds: 18, UcSeconds: 19}, EmergencyMin: assignment.QualityInterval{Rounds: 20, UcSeconds: 21}, MinSeats: 22, MaxSeats: 23, MaxOffers: 24, MaxLots: 25,
			BondUnit: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1)), MinBond: new(big.Int).Lsh(big.NewInt(1), 100), MaxVotingStake: big.NewInt(1234), MaxVotes: math.MaxUint64 - 1,
			ShareCap: assignment.QualityRate{Num: 26, Den: 27}, PoorRate: assignment.QualityRate{Num: 28, Den: 29}, HealthyRate: assignment.QualityRate{Num: 30, Den: 31}, Turnover: assignment.QualityRate{Num: 32, Den: 33}, OtherPoorMax: 34,
			RoutineDistance: assignment.QualityRate{Num: 35, Den: 36}, RepairDistance: assignment.QualityRate{Num: 37, Den: 38}, FirstExclusion: 39, MaxExclusion: 40, NewcomerDeferral: 41}
		q.Excluded, q.DoubleSigned = 7, 5
		q.Classes = assignment.QualityClasses{Healthy: 42, Poor: 43, Unmeasured: 44, Silent: 45, PoorVotes: 46, PoorRoot: 47, PoorEvm: math.MaxUint16}
		q.PolicyDigest, q.BaseSnapshot, q.BaseChanges = vrword.U64(48), vrword.U64(49), vrword.U64(50)
		q.Departures = make([]uint8, n)
		q.Primary = make([]assignment.QualitySeat, n)
		q.Recovery = make([]assignment.QualitySeat, 16-n)
		for i := range q.Departures {
			q.Departures[i] = uint8(255 - i)
		}
		for _, list := range [][]assignment.QualitySeat{q.Primary, q.Recovery} {
			for i := range list {
				list[i] = assignment.QualitySeat{Id: uint64(i + 1), Generation: math.MaxUint64, Weight: 52, RawWeight: 53, RootNodeWord: vrword.U64(54), RootKeyHash: vrword.U64(55), EvmNodeWord: vrword.U64(56), EvmKeyHash: vrword.U64(57), Payee: [20]byte{0xff, 58}, ExposureDigest: vrword.U64(59), Principal: new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))}
			}
		}
		check(q)
	}
}
