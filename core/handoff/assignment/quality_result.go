package assignment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"math/big"
	"unicode/utf8"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/weightcap"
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
	if err = r.validate(); err != nil {
		return QualityResult{}, err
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

func (r QualityResult) posAuthority() bool {
	return r.Authority == uint8(continuity.ServicePoS) || (r.Authority == uint8(continuity.Native) && r.Policy.ModuleTag == domain("unicity.vr.pos-p85.v1"))
}

func (p QualityPolicy) validate(pos bool) error {
	if (p.Profile != 1 && p.Profile != 2) || p.MinSeats < 4 || p.MaxSeats > 16 || p.MinSeats > p.MaxSeats || p.MaxVotes != 65536 || p.ShareCap != (QualityRate{1, 4}) || p.Turnover != (QualityRate{1, 4}) || p.RoutineDistance != (QualityRate{1, 2}) || p.RepairDistance != (QualityRate{2, 3}) {
		return fmt.Errorf("%w: hard policy limits", ErrQualityResult)
	}
	// The other authorities have their own module policies. Their service and
	// collateral parameters are inapplicable to the hard continuity checks.
	if !pos {
		return nil
	}
	l := uint8(8)
	if p.Profile == 2 {
		l = 64
	}
	if p.Turns != l || p.CollectorMin != l/2 || p.TurnMin == 0 || p.TurnMin > l || p.HorizonFactor != 2 || p.GapFactor != 4 || p.GapOffset != 4 || p.MaxOffers != 20 || p.MaxLots != 1 || p.BondUnit.Sign() == 0 || p.MinBond.Sign() == 0 ||
		!reduced(p.PoorRate) || !reduced(p.HealthyRate) || uint32(p.PoorRate.Num)*uint32(p.HealthyRate.Den) >= uint32(p.HealthyRate.Num)*uint32(p.PoorRate.Den) || p.OtherPoorMax != 1 || p.FirstExclusion != 2 || p.MaxExclusion != 8 || p.NewcomerDeferral != 1 || p.Regular.Rounds == 0 || p.Regular.Rounds > p.Regular.UcSeconds/2 || p.Regular != p.EmergencyMin {
		return fmt.Errorf("%w: PoS policy", ErrQualityResult)
	}
	return nil
}

func (r QualityResult) validate() error {
	zero := vrword.Word{}
	if r.Version != QualityResultVersion || r.Authority < uint8(continuity.ServicePoS) || r.Authority > uint8(continuity.Hybrid) || r.Mode > uint8(continuity.EmergencyRepair) ||
		r.ResultId == zero || r.Predecessor == zero || r.Attempt == 0 || r.Origin == zero || r.TrHash == zero || r.AcknowledgedDigest == zero {
		return ErrQualityResult
	}
	if len(r.Primary) < continuity.MinGovernedSeats || len(r.Recovery) < continuity.MinGovernedSeats || len(r.Primary) > continuity.MaxGovernedSeats || len(r.Recovery) > continuity.MaxGovernedSeats || len(r.Departures) != len(r.Recovery) {
		return fmt.Errorf("%w: committee or reasons length", ErrQualityResult)
	}
	c := r.Classes
	if uint32(c.Healthy|c.Poor|c.Unmeasured|c.Silent|c.PoorVotes|c.PoorRoot|c.PoorEvm)>>len(r.Recovery) != 0 || c.Poor != c.PoorVotes|c.PoorRoot|c.PoorEvm || c.Silent & ^c.Poor != 0 || c.Poor&c.Unmeasured != 0 || c.Healthy&(c.Poor|c.Unmeasured) != 0 {
		return fmt.Errorf("%w: classes", ErrQualityResult)
	}
	for _, reason := range r.Departures {
		if reason > uint8(continuity.AuthorizedRebinding) {
			return fmt.Errorf("%w: unknown departure reason", ErrQualityResult)
		}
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
	return r.Policy.validate(r.posAuthority())
}

func qualitySeatMatches(s QualitySeat, i Identity) bool {
	return len(i.StakingID) == 32 && isZero(i.StakingID[:24]) && s.Id != 0 && s.Id == binary.BigEndian.Uint64(i.StakingID[24:]) && s.Generation == i.Generation &&
		s.Weight == i.Weight && s.RawWeight == i.RawWeight && s.RootNodeWord == vrword.Keccak([]byte(i.RootNodeID)) && s.RootKeyHash == vrword.Keccak(i.RootKey) && s.EvmNodeWord == vrword.Keccak([]byte(i.EVMNodeID)) && s.EvmKeyHash == vrword.Keccak(i.EVMKey) && bytes.Equal(s.Payee[:], i.OperatorPayee) && bytes.Equal(s.ExposureDigest[:], i.ExposureDigest)
}

func (r QualityResult) verifyRoster(seats []QualitySeat, ids []Identity) error {
	if len(seats) != len(ids) {
		return fmt.Errorf("%w: seat count", ErrQualityResult)
	}
	if err := r.verifySeatWeights(seats); err != nil {
		return err
	}
	for j, s := range seats {
		if !qualitySeatMatches(s, ids[j]) {
			return fmt.Errorf("%w: seat projection", ErrQualityResult)
		}
		for _, node := range []string{ids[j].RootNodeID, ids[j].EVMNodeID} {
			if len(node) == 0 || len(node) > 128 || !utf8.ValidString(node) {
				return fmt.Errorf("%w: node binding", ErrQualityResult)
			}
		}
		for _, key := range [][]byte{ids[j].RootKey, ids[j].EVMKey} {
			if len(key) != 33 {
				return fmt.Errorf("%w: key binding", ErrQualityResult)
			}
			if _, err := abcrypto.NewVerifierSecp256k1(key); err != nil {
				return fmt.Errorf("%w: key point", ErrQualityResult)
			}
		}
	}
	return nil
}

// The result's hashed bindings and full principal survive into a recovery,
// even though that candidate has native key preimages only for K.
func (r QualityResult) verifySeatWeights(seats []QualitySeat) error {
	if len(seats) < continuity.MinGovernedSeats || len(seats) > continuity.MaxGovernedSeats {
		return fmt.Errorf("%w: seat count", ErrQualityResult)
	}
	pos := r.posAuthority()
	units := make([]uint64, len(seats))
	nodes, keys := map[vrword.Word]bool{}, map[vrword.Word]bool{}
	for j, s := range seats {
		if s.Id == 0 || (j > 0 && seats[j-1].Id >= s.Id) || nodes[s.RootNodeWord] || nodes[s.EvmNodeWord] || s.RootNodeWord == s.EvmNodeWord || keys[s.RootKeyHash] || keys[s.EvmKeyHash] || s.RootKeyHash == s.EvmKeyHash {
			return fmt.Errorf("%w: seat authority", ErrQualityResult)
		}
		nodes[s.RootNodeWord], nodes[s.EvmNodeWord] = true, true
		keys[s.RootKeyHash], keys[s.EvmKeyHash] = true, true
		if pos {
			if s.Principal.Cmp(r.Policy.MinBond) < 0 {
				return fmt.Errorf("%w: min bond", ErrQualityResult)
			}
			x := new(big.Int).Quo(s.Principal, r.Policy.BondUnit)
			if !x.IsUint64() || x.Sign() == 0 {
				return fmt.Errorf("%w: principal units", ErrQualityResult)
			}
			units[j] = x.Uint64()
		} else {
			if s.Principal.Sign() != 0 || ((r.Authority == uint8(continuity.PoA) || r.Policy.ModuleTag == domain("unicity.vr.poa.v1")) && (s.Weight != 1 || s.RawWeight != 1)) {
				return fmt.Errorf("%w: non-PoS weight or principal", ErrQualityResult)
			}
			units[j] = s.RawWeight
		}
	}
	var raw, votes []uint64
	var err error
	if pos {
		raw, votes, err = continuity.CappedVotes(units)
	} else {
		raw = units
		votes, _, err = Quantize(units, weightcap.B)
	}
	if err != nil {
		return errors.Join(ErrQualityResult, err)
	}
	for j, s := range seats {
		if s.RawWeight != raw[j] || s.Weight != votes[j] {
			return fmt.Errorf("%w: weight conversion at seat %d", ErrQualityResult, j)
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
	if r.AcknowledgedDigest != AcknowledgedQualityDigest(incumbent) {
		return r, fmt.Errorf("%w: acknowledged digest", ErrQualityResult)
	}
	if err = errors.Join(r.verifyRoster(r.Primary, primary), r.verifyRoster(r.Recovery, incumbent)); err != nil {
		return r, err
	}
	for i, s := range r.Recovery {
		if (incumbent[i].Principal == nil && (r.posAuthority() || s.Principal.Sign() != 0)) || (incumbent[i].Principal != nil && incumbent[i].Principal.Cmp(s.Principal) != 0) {
			return r, fmt.Errorf("%w: incumbent principal", ErrQualityResult)
		}
	}
	return r, r.checkLimits(Members(incumbent), Members(primary))
}

func (r QualityResult) checkLimits(old, next []continuity.Member) error {
	if !continuity.TowardRange(len(old), len(next), int(r.Policy.MinSeats), int(r.Policy.MaxSeats)) {
		return fmt.Errorf("%w: governed size range", ErrQualityResult)
	}
	c := r.Classes
	d := continuity.Decision{Authority: continuity.Authority(r.Authority), Mode: continuity.Mode(r.Mode), Classes: continuity.Classes{Healthy: c.Healthy, Poor: c.Poor, Unmeasured: c.Unmeasured, Silent: c.Silent, PoorVotes: c.PoorVotes, PoorRoot: c.PoorRoot, PoorEVM: c.PoorEvm}, Reasons: make([]continuity.Departure, len(r.Departures))}
	for i, reason := range r.Departures {
		d.Reasons[i] = continuity.Departure(reason)
	}
	return continuity.CheckGoverned(old, next, d)
}

func qualityMembers(seats []QualitySeat) []continuity.Member {
	out := make([]continuity.Member, len(seats))
	for i, s := range seats {
		m := &out[i]
		binary.BigEndian.PutUint64(m.ID[24:], s.Id)
		m.RootNodeID = string(s.RootNodeWord[:])
		m.RootKey = bytes.Clone(s.RootKeyHash[:])
		m.EVMNodeID = string(s.EvmNodeWord[:])
		m.EVMKey = bytes.Clone(s.EvmKeyHash[:])
		m.Weight = s.Weight
	}
	return out
}

// A signed candidate at installation still carries the original direction's
// exact result. Hash equality is the same authority comparison because the
// native binding preimages were checked at the primary's admission.
func verifyCommittedQuality(c Candidate) error {
	if !CandidateQualityVersion(c.Version) {
		return nil
	}
	r, err := DecodeQualityResult(c.Quality)
	if err != nil {
		return err
	}
	if err = errors.Join(r.verifySeatWeights(r.Primary), r.verifySeatWeights(r.Recovery)); err != nil {
		return err
	}
	return r.checkLimits(qualityMembers(r.Recovery), qualityMembers(r.Primary))
}

// DecodeQualityOutput extracts the one-tuple preimage from qualityOutput's
// (exists, result) ABI return. The tuple offset and exact return length are
// canonical. Publication requires exists=true.
func DecodeQualityOutput(raw []byte) ([]byte, error) {
	if len(raw) < 64 || len(raw) > maxQualityBytes+32 || vrword.At(raw, 0) != vrword.U64(1) || vrword.At(raw, 1) != vrword.U64(64) {
		return nil, ErrQualityResult
	}
	b := append(vrword.Encode(vrword.U64(32)), raw[64:]...)
	if _, err := DecodeQualityResult(b); err != nil {
		return nil, err
	}
	return b, nil
}
