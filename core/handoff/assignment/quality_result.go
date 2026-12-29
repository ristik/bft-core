package assignment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"unicode/utf8"

	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/weightcap"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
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
	BondUnit, MinBond, MaxVotingStake                                          *big.Int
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
	Payee                                              [20]byte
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
	Excluded, DoubleSigned                                                    uint16
	Classes                                                                   QualityClasses
	Departures                                                                []uint8
	Primary, Recovery                                                         []QualitySeat
	BaseSnapshot, BaseChanges                                                 vrword.Word
}

func (r QualityResult) posAuthority() bool {
	return r.Authority == uint8(continuity.ServicePoS) || (r.Authority == uint8(continuity.Native) && r.Policy.ModuleTag == domain("unicity.vr.pos-p85.v1"))
}

// HasStakes tells whether the seats of the result are backed by stakes.
func (r QualityResult) HasStakes() bool { return r.posAuthority() }

func (p QualityPolicy) validate(pos bool) error {
	if (p.Profile != 1 && p.Profile != 2) || p.MinSeats < 4 || p.MaxSeats > 16 || p.MinSeats > p.MaxSeats || p.MaxVotes != 65536 || p.ShareCap != (QualityRate{1, 4}) || p.Turnover != (QualityRate{1, 4}) || p.RoutineDistance != (QualityRate{1, 2}) || p.RepairDistance != (QualityRate{2, 3}) {
		return fmt.Errorf("%w: hard policy limits", ErrQualityResult)
	}
	// The other authorities have their own module policies. Their service and
	// collateral parameters are inapplicable to the hard continuity checks.
	if !pos {
		return nil
	}
	if !uintFits(p.BondUnit, 128) || !uintFits(p.MinBond, 128) || !uintFits(p.MaxVotingStake, 128) {
		return fmt.Errorf("%w: PoS amounts", ErrQualityResult)
	}
	if !coarseVotes(p.MaxVotingStake, p.BondUnit) && !StakeValuesValid(p.MinBond, p.MaxVotingStake, p.BondUnit) {
		return fmt.Errorf("%w: minimum bond and voting limit", ErrQualityResult)
	}
	// The root judges service with these thresholds and the contract accepts
	// no others.
	l := uint8(8)
	if p.Profile == 2 {
		l = 64
	}
	if p.Turns != l || p.CollectorMin != l/2 || p.TurnMin != l/2 || p.HorizonFactor != 2 || p.GapFactor != 4 || p.GapOffset != 4 || p.MaxOffers != 20 || p.MaxLots != 1 || p.BondUnit.Sign() == 0 || p.MinBond.Sign() == 0 || p.MaxVotingStake.Cmp(p.MinBond) < 0 || p.MaxVotingStake.Cmp(p.BondUnit) < 0 ||
		p.PoorRate != (QualityRate{1, 2}) || p.HealthyRate != (QualityRate{7, 8}) || p.OtherPoorMax != 1 || p.FirstExclusion != 2 || p.MaxExclusion != 8 || p.NewcomerDeferral != 1 || p.Regular.Rounds == 0 || p.Regular.Rounds > p.Regular.UcSeconds/2 || p.Regular != p.EmergencyMin {
		return fmt.Errorf("%w: PoS policy", ErrQualityResult)
	}
	return nil
}

func (r QualityResult) validate() error {
	zero := vrword.Word{}
	// The registry counts its own results from 0. An election module counts from 1.
	if r.Version != QualityResultVersion || r.Authority < uint8(continuity.ServicePoS) || r.Authority > uint8(continuity.Hybrid) || r.Mode > uint8(continuity.EmergencyRepair) ||
		r.ResultId == zero || r.Predecessor == zero || (r.Attempt == 0 && r.Authority != uint8(continuity.Native)) || r.Origin == zero || r.TrHash == zero || r.AcknowledgedDigest == zero {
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
func minStake(principal, cap *big.Int) *big.Int {
	if principal.Cmp(cap) > 0 {
		return cap
	}
	return principal
}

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
			// checkStakeValues measures the new committee against the minimum and the limit. The one that sits already is not measured.
			if s.RawWeight == 0 || s.RawWeight > r.Policy.votingUnits(s.Principal, false) {
				return fmt.Errorf("%w: principal units", ErrQualityResult)
			}
			// The candidate may award fewer backed units. Recompute the
			// quarter ceiling and quantization from that allocation.
			units[j] = s.RawWeight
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

// votingUnits are the votes that a stake backs, limited by the voting limit or not. The result saturates.
func (p QualityPolicy) votingUnits(principal *big.Int, limited bool) uint64 {
	if limited {
		principal = minStake(principal, p.MaxVotingStake)
	}
	if x := new(big.Int).Quo(principal, p.BondUnit); x.IsUint64() {
		return x.Uint64()
	}
	return math.MaxUint64
}

// checkStakeValues measures the seats of the new committee against the minimum bond and the voting limit of the policy. After a change of these
// values a seat below the minimum or above the limit can only stay if the member keeps its keys and neither raw weight nor votes increase.
func (r QualityResult) checkStakeValues() error {
	if !r.posAuthority() {
		return nil
	}
	sitting := make(map[uint64]QualitySeat, len(r.Recovery))
	for _, s := range r.Recovery {
		sitting[s.Id] = s
	}
	for j, s := range r.Primary {
		if s.Principal.Cmp(r.Policy.MinBond) >= 0 && s.RawWeight <= r.Policy.votingUnits(s.Principal, true) {
			continue
		}
		o, ok := sitting[s.Id]
		if !ok || o.RootNodeWord != s.RootNodeWord || o.RootKeyHash != s.RootKeyHash || o.EvmNodeWord != s.EvmNodeWord || o.EvmKeyHash != s.EvmKeyHash ||
			s.RawWeight > o.RawWeight || s.Weight > o.Weight {
			return fmt.Errorf("%w: seat %d is below the minimum bond or above the voting limit", ErrQualityResult, j)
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
	r, err := verifyQualitySeats(raw, primary, incumbent)
	if err != nil {
		return r, err
	}
	return r, r.checkLimits(Members(incumbent), Members(primary))
}

// VerifyParameterResult checks the registry's own result for a timing record.
func VerifyParameterResult(raw []byte, primary, incumbent []Identity) (QualityResult, error) {
	r, err := verifyQualitySeats(raw, primary, incumbent)
	if err != nil {
		return r, err
	}
	return r, r.checkParameters()
}

// checkParameters is the rule for the seats of a parameter result, at its admission and wherever a committed result is read again. The result
// takes no service decision and comes in every state of the election, so instead of the limits on size, turnover and uncertainty there is one
// rule: the committee is the acknowledged one. Only the exposures can differ, and a principal can be smaller, since a new reservation reads both
// afresh.
func (r QualityResult) checkParameters() error {
	n := len(r.Recovery)
	if r.Authority != uint8(continuity.Native) || r.Mode != uint8(continuity.Routine) || r.Classes != (QualityClasses{}) ||
		uint32(r.Excluded)>>n != 0 || r.DoubleSigned&^r.Excluded != 0 {
		return fmt.Errorf("%w: header of a parameter result", ErrQualityResult)
	}
	if len(r.Primary) != n || len(r.Departures) != n {
		return fmt.Errorf("%w: a parameter result changes the committee size", ErrQualityResult)
	}
	for i, old := range r.Recovery {
		next := r.Primary[i]
		if r.Departures[i] != uint8(continuity.Retained) {
			return fmt.Errorf("%w: a parameter result removes member %d", ErrQualityResult, i)
		}
		if old.Principal == nil || next.Principal == nil || next.Principal.Cmp(old.Principal) > 0 {
			return fmt.Errorf("%w: a parameter result raises the principal of member %d", ErrQualityResult, i)
		}
		old.Principal, next.Principal = nil, nil
		old.ExposureDigest, next.ExposureDigest = vrword.Word{}, vrword.Word{}
		if old != next {
			return fmt.Errorf("%w: a parameter result changes member %d", ErrQualityResult, i)
		}
	}
	return nil
}

// keepsCommittee is the rule of checkParameters for a candidate without a governed result.
func keepsCommittee(old, next []Identity) error {
	if len(old) != len(next) {
		return fmt.Errorf("%w: a parameter result changes the committee size", ErrQualityResult)
	}
	for i, o := range old {
		n := next[i]
		if !bytes.Equal(o.StakingID, n.StakingID) || o.Generation != n.Generation || o.RootNodeID != n.RootNodeID || !bytes.Equal(o.RootKey, n.RootKey) ||
			o.EVMNodeID != n.EVMNodeID || !bytes.Equal(o.EVMKey, n.EVMKey) || !bytes.Equal(o.OperatorPayee, n.OperatorPayee) ||
			o.Weight != n.Weight || o.RawWeight != n.RawWeight || (o.Principal != nil && n.Principal != nil && n.Principal.Cmp(o.Principal) > 0) {
			return fmt.Errorf("%w: a parameter result changes member %d", ErrQualityResult, i)
		}
	}
	return nil
}

func verifyQualitySeats(raw []byte, primary, incumbent []Identity) (QualityResult, error) {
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
	if err = r.checkStakeValues(); err != nil {
		return r, err
	}
	for i, s := range r.Recovery {
		if (incumbent[i].Principal == nil && (r.posAuthority() || s.Principal.Sign() != 0)) || (incumbent[i].Principal != nil && incumbent[i].Principal.Cmp(s.Principal) != 0) {
			return r, fmt.Errorf("%w: incumbent principal", ErrQualityResult)
		}
	}
	return r, nil
}

// NativeRangeRepair reports the narrow size-range exception for a native
// governance boundary. Its new exposure references may differ, but the
// complete installed membership, binding, principal and weights must agree.
// The independently verified changes preimage must contain scheduled work.
func (r QualityResult) NativeRangeRepair() bool {
	if r.Authority != uint8(continuity.Native) || r.Mode != uint8(continuity.Routine) || len(r.Primary) != len(r.Recovery) || len(r.Primary) != len(r.Departures) {
		return false
	}
	empty := vrword.Keccak(vrword.Encode(domain("unicity.vr.changes.v1"), vrword.U64(0)))
	if r.BaseChanges == (vrword.Word{}) || r.BaseChanges == empty {
		return false
	}
	for i, old := range r.Recovery {
		next := r.Primary[i]
		if r.Departures[i] != uint8(continuity.Retained) || old.Principal == nil || next.Principal == nil || old.Principal.Cmp(next.Principal) != 0 {
			return false
		}
		old.Principal, next.Principal = nil, nil
		old.ExposureDigest, next.ExposureDigest = vrword.Word{}, vrword.Word{}
		if old != next {
			return false
		}
	}
	return true
}

func (r QualityResult) checkLimits(old, next []continuity.Member) error {
	if !continuity.TowardRange(len(old), len(next), int(r.Policy.MinSeats), int(r.Policy.MaxSeats)) && !r.NativeRangeRepair() {
		return fmt.Errorf("%w: governed size range", ErrQualityResult)
	}
	c := r.Classes
	d := continuity.Decision{Authority: continuity.Authority(r.Authority), Mode: continuity.Mode(r.Mode), Classes: continuity.Classes{Healthy: c.Healthy, Poor: c.Poor, Unmeasured: c.Unmeasured, Silent: c.Silent, PoorVotes: c.PoorVotes, PoorRoot: c.PoorRoot, PoorEVM: c.PoorEvm}, Reasons: make([]continuity.Departure, len(r.Departures))}
	for i, reason := range r.Departures {
		d.Reasons[i] = continuity.Departure(reason)
	}
	d.Excluded, d.DoubleSigned = r.Excluded, r.DoubleSigned
	if r.posAuthority() && r.Policy.MaxVotingStake != nil {
		// Reconstruct the uncut input for each retained seat. A lower
		// principal, a lower voting limit or the common quarter cap may clip it naturally.
		// Only proven double signing authorizes an additional reduction.
		units := make([]uint64, len(r.Primary))
		for i, s := range r.Primary {
			units[i] = s.RawWeight
			if s.Principal.Cmp(r.Policy.MaxVotingStake) > 0 || r.Policy.votingUnits(s.Principal, false) > s.RawWeight {
				d.Capped |= 1 << i
			}
			for j, o := range r.Recovery {
				if s.Id != o.Id || d.Reasons[j] != continuity.Retained || d.DoubleSigned&(1<<j) != 0 || s.RawWeight >= o.RawWeight {
					continue
				}
				units[i] = r.Policy.votingUnits(s.Principal, true)
				// Still above the limit, it was only clipped by the quarter cap.
				if s.RawWeight > units[i] {
					units[i] = r.Policy.votingUnits(s.Principal, false)
				}
				units[i] = min(o.RawWeight, units[i])
			}
		}
		raw, _, err := continuity.CappedVotes(units)
		if err != nil {
			return errors.Join(ErrQualityResult, err)
		}
		for i, s := range r.Primary {
			if raw[i] != s.RawWeight {
				return fmt.Errorf("%w: unsupported reduction at seat %d", ErrQualityResult, i)
			}
		}
	} else if d.Excluded != 0 || d.DoubleSigned != 0 {
		return ErrQualityResult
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
	if err = r.checkStakeValues(); err != nil {
		return err
	}
	if c.Parameters {
		return r.checkParameters()
	}
	// A recovery carries the result of the primary that it replaces, but not its changes. The admission of that primary has applied the rule of
	// its kind, and the recovery installs exactly the Recovery seats, so either rule will do here.
	if c.Kind == KindRecovery && r.checkParameters() == nil {
		return nil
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
