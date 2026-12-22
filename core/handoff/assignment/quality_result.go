package assignment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

var ErrQualityResult = errors.New("evmassign: invalid quality result")

const QualityResultVersion = 1

// QualityPolicy is the static PolicySpec tuple, including the two separate
// clocks and the full-width economic parameters.
type QualityRate struct{ Num, Den uint16 }
type QualityInterval struct{ Rounds, UcSeconds uint64 }
type QualityPolicy struct {
	PolicyId                                                                   uint32
	ModuleTag, EconomicDigest                                                  vrword.Word
	Profile, Turns, CollectorMin, TurnMin, HorizonFactor, GapFactor, GapOffset uint8
	Regular, EmergencyMin                                                      QualityInterval
	MinSeats, MaxSeats, MaxOffers, MaxLots                                     uint8
	BondUnit, MinBond                                                          *big.Int
	MaxVotes                                                                   uint64
	ShareCap, PoorRate, HealthyRate, Turnover                                  QualityRate
	OtherPoorMax                                                               uint8
	RoutineDistance, RepairDistance                                            QualityRate
	FirstExclusion, MaxExclusion, NewcomerDeferral                             uint8
}

type QualityClasses struct {
	Healthy, Poor, Unmeasured, Silent, PoorVotes, PoorRoot, PoorEvm uint16
}

// QualitySeat appends the full frozen principal to the existing ten-word VR
// member projection. Its binding fields are hashes of the native preimages.
type QualitySeat struct {
	Id, Generation, Weight, RawWeight                  uint64
	RootNodeWord, RootKeyHash, EvmNodeWord, EvmKeyHash vrword.Word
	Payee                                              common.Address
	ExposureDigest                                     vrword.Word
	Principal                                          *big.Int
}

type QualityResult struct {
	Version, Authority, Mode                                                  uint8
	ResultId, Predecessor                                                     vrword.Word
	Attempt                                                                   uint64
	Origin, TrHash, StatHash, AcknowledgedDigest, EvidenceDigest, QueueDigest vrword.Word
	Policy                                                                    QualityPolicy
	PolicyDigest                                                              vrword.Word
	Classes                                                                   QualityClasses
	Departures                                                                []uint8
	Primary, Recovery                                                         []QualitySeat
	BaseSnapshot, BaseChanges                                                 vrword.Word
}

func field(name, typ string, sub ...abi.ArgumentMarshaling) abi.ArgumentMarshaling {
	return abi.ArgumentMarshaling{Name: name, Type: typ, Components: sub}
}

var rateABI = []abi.ArgumentMarshaling{field("num", "uint16"), field("den", "uint16")}
var intervalABI = []abi.ArgumentMarshaling{field("rounds", "uint64"), field("ucSeconds", "uint64")}
var policyABI = []abi.ArgumentMarshaling{
	field("policyId", "uint32"), field("moduleTag", "bytes32"), field("economicDigest", "bytes32"), field("profile", "uint8"),
	field("turns", "uint8"), field("collectorMin", "uint8"), field("turnMin", "uint8"), field("horizonFactor", "uint8"), field("gapFactor", "uint8"), field("gapOffset", "uint8"),
	field("regular", "tuple", intervalABI...), field("emergencyMin", "tuple", intervalABI...),
	field("minSeats", "uint8"), field("maxSeats", "uint8"), field("maxOffers", "uint8"), field("maxLots", "uint8"), field("bondUnit", "uint128"), field("minBond", "uint128"), field("maxVotes", "uint64"),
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
	field("policy", "tuple", policyABI...), field("policyDigest", "bytes32"), field("classes", "tuple", classesABI...), field("departures", "uint8[]"), field("primary", "tuple[]", seatABI...), field("recovery", "tuple[]", seatABI...), field("baseSnapshot", "bytes32"), field("baseChanges", "bytes32"),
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

// One dynamic tuple argument contributes its own offset. Bound the exact
// head and every array count before the ABI decoder may allocate a tuple.
const qualityHeadWords = 62
const maxQualityBytes = 32 * (1 + qualityHeadWords + 3 + continuity.MaxGovernedSeats*(1+11+11))

func qualityFrame(raw []byte) bool {
	if len(raw) < 32*(1+qualityHeadWords+3) || len(raw) > maxQualityBytes || len(raw)%32 != 0 || vrword.At(raw, 0) != vrword.U64(32) {
		return false
	}
	body := raw[32:]
	next := uint64(qualityHeadWords * 32)
	for i, width := range []uint64{1, 11, 11} {
		off, err := vrword.WordU64(vrword.At(body, 57+i))
		if err != nil || off != next || off+32 > uint64(len(body)) {
			return false
		}
		n, err := vrword.WordU64(vrword.At(body[off:], 0))
		if err != nil || n > continuity.MaxGovernedSeats {
			return false
		}
		next += 32 * (1 + n*width)
	}
	return next == uint64(len(body))
}

func uintFits(x *big.Int, bits int) bool { return x != nil && x.Sign() >= 0 && x.BitLen() <= bits }

func (r QualityResult) Encode() ([]byte, error) {
	if !uintFits(r.Policy.BondUnit, 128) || !uintFits(r.Policy.MinBond, 128) || len(r.Primary) > continuity.MaxGovernedSeats || len(r.Recovery) > continuity.MaxGovernedSeats || len(r.Departures) > continuity.MaxGovernedSeats {
		return nil, ErrQualityResult
	}
	for _, roster := range [][]QualitySeat{r.Primary, r.Recovery} {
		for _, s := range roster {
			if !uintFits(s.Principal, 256) {
				return nil, ErrQualityResult
			}
		}
	}
	b, err := qualityArguments.Pack(r)
	if err != nil || !qualityFrame(b) {
		return nil, errors.Join(ErrQualityResult, err)
	}
	return b, nil
}

func DecodeQualityResult(raw []byte) (QualityResult, error) {
	if !qualityFrame(raw) {
		return QualityResult{}, ErrQualityResult
	}
	values, err := qualityArguments.Unpack(raw)
	if err != nil || len(values) != 1 {
		return QualityResult{}, errors.Join(ErrQualityResult, err)
	}
	r := *abi.ConvertType(values[0], new(QualityResult)).(*QualityResult)
	b, err := r.Encode()
	if err != nil || !bytes.Equal(b, raw) {
		return QualityResult{}, ErrQualityResult
	}
	return r, nil
}

func domain(label string) vrword.Word { return vrword.Keccak([]byte(label)) }

func (p QualityPolicy) Digest() (vrword.Word, error) {
	if !uintFits(p.BondUnit, 128) || !uintFits(p.MinBond, 128) {
		return vrword.Word{}, ErrQualityResult
	}
	b, err := (abi.Arguments{{Type: wordABI}, {Type: policyTuple}}).Pack(domain("unicity.vr.policy.v1"), p)
	return vrword.Keccak(b), err
}

func (r QualityResult) Digest() (vrword.Word, error) {
	if _, err := r.Encode(); err != nil {
		return vrword.Word{}, err
	}
	b, err := (abi.Arguments{{Type: wordABI}, {Type: qualityTuple}}).Pack(domain("unicity.vr.quality-result.v1"), r)
	return vrword.Keccak(b), err
}

func (r QualityResult) SnapshotDigest() (vrword.Word, error) {
	d, err := r.Digest()
	if err != nil {
		return vrword.Word{}, err
	}
	return vrword.Keccak(vrword.Encode(domain("unicity.vr.snapshot.v2"), r.BaseSnapshot, d)), nil
}

func (r QualityResult) ChangesDigest() (vrword.Word, error) {
	args := abi.Arguments{{Type: wordABI}, {Type: wordABI}, {Type: abiType("uint8", nil)}, {Type: abiType("uint8", nil)}, {Type: abiType("uint8[]", nil)}}
	b, err := args.Pack(domain("unicity.vr.changes.v2"), r.BaseChanges, r.Authority, r.Mode, r.Departures)
	return vrword.Keccak(b), err
}

func reduced(r QualityRate) bool {
	if r.Num == 0 || r.Num >= r.Den {
		return false
	}
	a, b := r.Num, r.Den
	for b != 0 {
		a, b = b, a%b
	}
	return a == 1
}

func (p QualityPolicy) validate() error {
	l := uint8(8)
	if p.Profile == 2 {
		l = 64
	}
	if (p.Profile != 1 && p.Profile != 2) || p.Turns != l || p.CollectorMin != l/2 || p.TurnMin == 0 || p.TurnMin > l || p.HorizonFactor != 2 || p.GapFactor != 4 || p.GapOffset != 4 ||
		p.MinSeats < 4 || p.MaxSeats > 16 || p.MinSeats > p.MaxSeats || p.MaxOffers != 20 || p.MaxLots != 1 || p.BondUnit.Sign() == 0 || p.MinBond.Sign() == 0 || p.MaxVotes != 65536 ||
		p.ShareCap != (QualityRate{1, 4}) || p.Turnover != (QualityRate{1, 4}) || p.RoutineDistance != (QualityRate{1, 2}) || p.RepairDistance != (QualityRate{2, 3}) ||
		!reduced(p.PoorRate) || !reduced(p.HealthyRate) || uint32(p.PoorRate.Num)*uint32(p.HealthyRate.Den) >= uint32(p.HealthyRate.Num)*uint32(p.PoorRate.Den) || p.OtherPoorMax != 1 ||
		p.FirstExclusion != 2 || p.MaxExclusion != 8 || p.NewcomerDeferral != 1 || p.Regular.Rounds == 0 || p.Regular.Rounds > p.Regular.UcSeconds/2 || p.Regular != p.EmergencyMin {
		return fmt.Errorf("%w: policy", ErrQualityResult)
	}
	return nil
}

func (r QualityResult) validate() error {
	zero := vrword.Word{}
	if r.Version != QualityResultVersion || r.Authority < uint8(continuity.ServicePoS) || r.Authority > uint8(continuity.Hybrid) || r.Mode > uint8(continuity.EmergencyRepair) ||
		r.ResultId == zero || r.Predecessor == zero || r.Attempt == 0 || r.Origin == zero || r.TrHash == zero || r.AcknowledgedDigest == zero {
		return ErrQualityResult
	}
	if r.Authority == uint8(continuity.ServicePoS) {
		if r.StatHash == zero || r.EvidenceDigest == zero || r.QueueDigest == zero {
			return fmt.Errorf("%w: missing service commitment", ErrQualityResult)
		}
	} else if r.Mode != uint8(continuity.Routine) || r.StatHash != zero || r.EvidenceDigest != zero || r.QueueDigest != zero || r.Classes != (QualityClasses{}) {
		return fmt.Errorf("%w: non-service decision", ErrQualityResult)
	}
	if r.Authority == uint8(continuity.Native) && r.BaseSnapshot != zero {
		return fmt.Errorf("%w: native snapshot", ErrQualityResult)
	}
	pd, err := r.Policy.Digest()
	if err != nil || pd != r.PolicyDigest {
		return fmt.Errorf("%w: policy commitment", ErrQualityResult)
	}
	return r.Policy.validate()
}

func qualitySeatMatches(s QualitySeat, i Identity) bool {
	return len(i.StakingID) == 32 && isZero(i.StakingID[:24]) && s.Id != 0 && s.Id == binary.BigEndian.Uint64(i.StakingID[24:]) && s.Generation == i.Generation &&
		s.Weight == i.Weight && s.RawWeight == i.RawWeight && s.RootNodeWord == vrword.Keccak([]byte(i.RootNodeID)) && s.RootKeyHash == vrword.Keccak(i.RootKey) && s.EvmNodeWord == vrword.Keccak([]byte(i.EVMNodeID)) && s.EvmKeyHash == vrword.Keccak(i.EVMKey) && bytes.Equal(s.Payee[:], i.OperatorPayee) && bytes.Equal(s.ExposureDigest[:], i.ExposureDigest)
}

func (r QualityResult) verifyRoster(seats []QualitySeat, ids []Identity) error {
	if len(seats) != len(ids) || len(seats) < continuity.MinGovernedSeats || len(seats) > continuity.MaxGovernedSeats {
		return fmt.Errorf("%w: seat count", ErrQualityResult)
	}
	pos := r.Authority == uint8(continuity.ServicePoS) || r.Authority == uint8(continuity.Native)
	units := make([]uint64, len(seats))
	for j, s := range seats {
		if !qualitySeatMatches(s, ids[j]) || (j > 0 && seats[j-1].Id >= s.Id) {
			return fmt.Errorf("%w: seat projection", ErrQualityResult)
		}
		if pos {
			if s.Principal.Cmp(r.Policy.MinBond) < 0 {
				return fmt.Errorf("%w: min bond", ErrQualityResult)
			}
			x := new(big.Int).Quo(s.Principal, r.Policy.BondUnit)
			if !x.IsUint64() || x.Sign() == 0 {
				return fmt.Errorf("%w: principal units", ErrQualityResult)
			}
			units[j] = x.Uint64()
		} else if s.Principal.Sign() != 0 || (r.Authority == uint8(continuity.PoA) && (s.Weight != 1 || s.RawWeight != 1)) {
			return fmt.Errorf("%w: non-PoS weight or principal", ErrQualityResult)
		}
	}
	if !pos {
		return CheckQuantized(ids)
	}
	y, b, err := continuity.CappedVotes(units)
	if err != nil {
		return errors.Join(ErrQualityResult, err)
	}
	for j, s := range seats {
		if s.RawWeight != y[j] || s.Weight != b[j] {
			return fmt.Errorf("%w: capped conversion at seat %d", ErrQualityResult, j)
		}
	}
	return nil
}

// AcknowledgedQualityDigest is the SHA-256 of the native assignment binding
// preimage in the interface specification, separate from the VR member digest.
func AcknowledgedQualityDigest(ids []Identity) vrword.Word {
	rows := make(canonicalcbor.Array, 0, len(ids))
	for _, i := range ids {
		rows = append(rows, canonicalcbor.Array{canonicalcbor.Bytes(i.StakingID), canonicalcbor.Bytes(i.RootNodeID), canonicalcbor.Bytes(i.RootKey), canonicalcbor.Bytes(i.EVMNodeID), canonicalcbor.Bytes(i.EVMKey), canonicalcbor.Uint(i.Weight)})
	}
	return sha256.Sum256(canonicalcbor.Marshal(rows))
}

// VerifyQualityResult checks the frozen seats and certified continuity decision.
// Evidence and queue contents were judged by execution and are commitments here.
func VerifyQualityResult(raw []byte, primary, incumbent []Identity) (QualityResult, error) {
	r, err := DecodeQualityResult(raw)
	if err != nil {
		return r, err
	}
	if err = r.validate(); err != nil {
		return r, err
	}
	if r.AcknowledgedDigest != AcknowledgedQualityDigest(incumbent) {
		return r, fmt.Errorf("%w: acknowledged digest", ErrQualityResult)
	}
	if err = errors.Join(r.verifyRoster(r.Primary, primary), r.verifyRoster(r.Recovery, incumbent)); err != nil {
		return r, err
	}
	for i, s := range r.Recovery {
		if incumbent[i].Principal == nil || incumbent[i].Principal.Cmp(s.Principal) != 0 {
			return r, fmt.Errorf("%w: incumbent principal", ErrQualityResult)
		}
	}
	if !continuity.TowardRange(len(incumbent), len(primary), int(r.Policy.MinSeats), int(r.Policy.MaxSeats)) {
		return r, fmt.Errorf("%w: governed size range", ErrQualityResult)
	}
	c := r.Classes
	d := continuity.Decision{Authority: continuity.Authority(r.Authority), Mode: continuity.Mode(r.Mode), Classes: continuity.Classes{Healthy: c.Healthy, Poor: c.Poor, Unmeasured: c.Unmeasured, Silent: c.Silent, PoorVotes: c.PoorVotes, PoorRoot: c.PoorRoot, PoorEVM: c.PoorEvm}, Reasons: make([]continuity.Departure, len(r.Departures))}
	for i, reason := range r.Departures {
		d.Reasons[i] = continuity.Departure(reason)
	}
	return r, continuity.CheckGoverned(Members(incumbent), Members(primary), d)
}
