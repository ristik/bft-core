package assignment

import (
	"bytes"
	"math/big"

	"github.com/unicitynetwork/bft-core/core/continuity"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// One dynamic tuple argument contributes its own offset. Bound the exact
// head and every array count before decoding any of the dynamic tails.
const qualityHeadWords = 65
const maxQualityBytes = 32 * (1 + qualityHeadWords + 3 + continuity.MaxGovernedSeats*(1+11+11))

func qualityFrame(raw []byte) bool {
	if len(raw) < 32*(1+qualityHeadWords+3) || len(raw) > maxQualityBytes || len(raw)%32 != 0 || vrword.At(raw, 0) != vrword.U64(32) {
		return false
	}
	body := raw[32:]
	next := uint64(qualityHeadWords * 32)
	for i, width := range []uint64{1, 11, 11} {
		off, err := vrword.WordU64(vrword.At(body, 60+i))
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

// wideQualityWord requires a previously checked nonnegative ABI integer.
func wideQualityWord(x *big.Int) (w vrword.Word) {
	x.FillBytes(w[:])
	return w
}

// PolicySpec is a static 38-word tuple. Both Interval and Rate subtuples
// occupy two consecutive words inline.
func qualityPolicyWords(p QualityPolicy) [38]vrword.Word {
	return [38]vrword.Word{
		vrword.U64(uint64(p.PolicyId)), p.ModuleTag, p.EconomicDigest,
		vrword.U64(uint64(p.Profile)), vrword.U64(uint64(p.Turns)), vrword.U64(uint64(p.CollectorMin)), vrword.U64(uint64(p.TurnMin)),
		vrword.U64(uint64(p.HorizonFactor)), vrword.U64(uint64(p.GapFactor)), vrword.U64(uint64(p.GapOffset)),
		vrword.U64(p.Regular.Rounds), vrword.U64(p.Regular.UcSeconds), vrword.U64(p.EmergencyMin.Rounds), vrword.U64(p.EmergencyMin.UcSeconds),
		vrword.U64(uint64(p.MinSeats)), vrword.U64(uint64(p.MaxSeats)), vrword.U64(uint64(p.MaxOffers)), vrword.U64(uint64(p.MaxLots)),
		wideQualityWord(p.BondUnit), wideQualityWord(p.MinBond), wideQualityWord(p.MaxVotingStake), vrword.U64(p.MaxVotes),
		vrword.U64(uint64(p.ShareCap.Num)), vrword.U64(uint64(p.ShareCap.Den)), vrword.U64(uint64(p.PoorRate.Num)), vrword.U64(uint64(p.PoorRate.Den)),
		vrword.U64(uint64(p.HealthyRate.Num)), vrword.U64(uint64(p.HealthyRate.Den)), vrword.U64(uint64(p.Turnover.Num)), vrword.U64(uint64(p.Turnover.Den)),
		vrword.U64(uint64(p.OtherPoorMax)), vrword.U64(uint64(p.RoutineDistance.Num)), vrword.U64(uint64(p.RoutineDistance.Den)),
		vrword.U64(uint64(p.RepairDistance.Num)), vrword.U64(uint64(p.RepairDistance.Den)),
		vrword.U64(uint64(p.FirstExclusion)), vrword.U64(uint64(p.MaxExclusion)), vrword.U64(uint64(p.NewcomerDeferral)),
	}
}

func qualityDepartureWords(departures []uint8) []byte {
	words := make([]vrword.Word, 1, 1+len(departures))
	words[0] = vrword.U64(uint64(len(departures)))
	for _, reason := range departures {
		words = append(words, vrword.U64(uint64(reason)))
	}
	return vrword.Encode(words...)
}

func qualityRosterWords(roster []QualitySeat) []byte {
	words := make([]vrword.Word, 1, 1+11*len(roster))
	words[0] = vrword.U64(uint64(len(roster)))
	for _, s := range roster {
		words = append(words, vrword.U64(s.Id), vrword.U64(s.Generation), vrword.U64(s.Weight), vrword.U64(s.RawWeight),
			s.RootNodeWord, s.RootKeyHash, s.EvmNodeWord, s.EvmKeyHash, vrword.AddrWord(s.Payee), s.ExposureDigest, wideQualityWord(s.Principal))
	}
	return vrword.Encode(words...)
}

func (r QualityResult) Encode() ([]byte, error) {
	if !uintFits(r.Policy.BondUnit, 128) || !uintFits(r.Policy.MinBond, 128) || !uintFits(r.Policy.MaxVotingStake, 128) || len(r.Primary) > continuity.MaxGovernedSeats || len(r.Recovery) > continuity.MaxGovernedSeats || len(r.Departures) > continuity.MaxGovernedSeats {
		return nil, ErrQualityResult
	}
	for _, roster := range [][]QualitySeat{r.Primary, r.Recovery} {
		for _, s := range roster {
			if !uintFits(s.Principal, 256) {
				return nil, ErrQualityResult
			}
		}
	}
	departures, primary, recovery := qualityDepartureWords(r.Departures), qualityRosterWords(r.Primary), qualityRosterWords(r.Recovery)
	policy := qualityPolicyWords(r.Policy)
	words := make([]vrword.Word, 0, 1+qualityHeadWords)
	words = append(words, vrword.U64(32), vrword.U64(uint64(r.Version)), vrword.U64(uint64(r.Authority)), vrword.U64(uint64(r.Mode)), r.ResultId, r.Predecessor, vrword.U64(r.Attempt),
		r.Origin, r.TrHash, r.StatHash, r.AcknowledgedDigest, r.EvidenceDigest, r.QueueDigest)
	words = append(words, policy[:]...)
	words = append(words, r.PolicyDigest, vrword.U64(uint64(r.Excluded)), vrword.U64(uint64(r.DoubleSigned)),
		vrword.U64(uint64(r.Classes.Healthy)), vrword.U64(uint64(r.Classes.Poor)), vrword.U64(uint64(r.Classes.Unmeasured)), vrword.U64(uint64(r.Classes.Silent)),
		vrword.U64(uint64(r.Classes.PoorVotes)), vrword.U64(uint64(r.Classes.PoorRoot)), vrword.U64(uint64(r.Classes.PoorEvm)),
		vrword.U64(32*qualityHeadWords), vrword.U64(uint64(32*qualityHeadWords+len(departures))), vrword.U64(uint64(32*qualityHeadWords+len(departures)+len(primary))),
		r.BaseSnapshot, r.BaseChanges)
	b := vrword.Encode(words...)
	b = append(b, departures...)
	b = append(b, primary...)
	b = append(b, recovery...)
	if !qualityFrame(b) {
		return nil, ErrQualityResult
	}
	return b, nil
}

// Reads the already framed tuple in word order. The first failing narrow
// integer or address is sticky; a caller must check err before using fields.
type qualityWordReader struct {
	remaining []byte
	err       error
}

func (r *qualityWordReader) word() vrword.Word {
	if len(r.remaining) < 32 {
		r.err = ErrQualityResult
		return vrword.Word{}
	}
	w := vrword.At(r.remaining, 0)
	r.remaining = r.remaining[32:]
	return w
}

func (r *qualityWordReader) uint(bits int) uint64 {
	v, err := vrword.WordUint(r.word(), bits)
	if err != nil {
		r.err = ErrQualityResult
	}
	return v
}

func (r *qualityWordReader) wideUint(bits int) *big.Int {
	w := r.word()
	x := new(big.Int).SetBytes(w[:])
	if x.BitLen() > bits {
		r.err = ErrQualityResult
	}
	return x
}

func (r *qualityWordReader) address() [20]byte {
	a, err := vrword.WordAddr(r.word())
	if err != nil {
		r.err = ErrQualityResult
	}
	return a
}

func (r *qualityWordReader) rate() QualityRate {
	return QualityRate{Num: uint16(r.uint(16)), Den: uint16(r.uint(16))}
}

func (r *qualityWordReader) interval() QualityInterval {
	return QualityInterval{Rounds: r.uint(64), UcSeconds: r.uint(64)}
}

func (r *qualityWordReader) policy() QualityPolicy {
	return QualityPolicy{
		PolicyId: uint32(r.uint(32)), ModuleTag: r.word(), EconomicDigest: r.word(),
		Profile: uint8(r.uint(8)), Turns: uint8(r.uint(8)), CollectorMin: uint8(r.uint(8)), TurnMin: uint8(r.uint(8)),
		HorizonFactor: uint8(r.uint(8)), GapFactor: uint8(r.uint(8)), GapOffset: uint8(r.uint(8)),
		Regular: r.interval(), EmergencyMin: r.interval(),
		MinSeats: uint8(r.uint(8)), MaxSeats: uint8(r.uint(8)), MaxOffers: uint8(r.uint(8)), MaxLots: uint8(r.uint(8)),
		BondUnit: r.wideUint(128), MinBond: r.wideUint(128), MaxVotingStake: r.wideUint(128), MaxVotes: r.uint(64),
		ShareCap: r.rate(), PoorRate: r.rate(), HealthyRate: r.rate(), Turnover: r.rate(),
		OtherPoorMax: uint8(r.uint(8)), RoutineDistance: r.rate(), RepairDistance: r.rate(),
		FirstExclusion: uint8(r.uint(8)), MaxExclusion: uint8(r.uint(8)), NewcomerDeferral: uint8(r.uint(8)),
	}
}

func (r *qualityWordReader) classes() QualityClasses {
	return QualityClasses{Healthy: uint16(r.uint(16)), Poor: uint16(r.uint(16)), Unmeasured: uint16(r.uint(16)), Silent: uint16(r.uint(16)),
		PoorVotes: uint16(r.uint(16)), PoorRoot: uint16(r.uint(16)), PoorEvm: uint16(r.uint(16))}
}

func (r *qualityWordReader) departures() []uint8 {
	out := make([]uint8, int(r.uint(64))) // count bounded by qualityFrame
	for i := range out {
		out[i] = uint8(r.uint(8))
	}
	return out
}

func (r *qualityWordReader) roster() []QualitySeat {
	out := make([]QualitySeat, int(r.uint(64))) // count bounded by qualityFrame
	for i := range out {
		out[i] = QualitySeat{Id: r.uint(64), Generation: r.uint(64), Weight: r.uint(64), RawWeight: r.uint(64),
			RootNodeWord: r.word(), RootKeyHash: r.word(), EvmNodeWord: r.word(), EvmKeyHash: r.word(), Payee: r.address(), ExposureDigest: r.word(), Principal: r.wideUint(256)}
	}
	return out
}

func DecodeQualityResult(raw []byte) (QualityResult, error) {
	r, err := decodeQualityFrame(raw)
	if err != nil {
		return QualityResult{}, err
	}
	if err = r.validate(); err != nil {
		return QualityResult{}, err
	}
	return r, nil
}

// decodeQualityFrame checks the canonical ABI encoding. DecodeQualityResult also checks the result and policy.
func decodeQualityFrame(raw []byte) (QualityResult, error) {
	if !qualityFrame(raw) {
		return QualityResult{}, ErrQualityResult
	}
	d := qualityWordReader{remaining: raw[32:]}
	r := QualityResult{
		Version: uint8(d.uint(8)), Authority: uint8(d.uint(8)), Mode: uint8(d.uint(8)), ResultId: d.word(), Predecessor: d.word(), Attempt: d.uint(64),
		Origin: d.word(), TrHash: d.word(), StatHash: d.word(), AcknowledgedDigest: d.word(), EvidenceDigest: d.word(), QueueDigest: d.word(),
		Policy: d.policy(), PolicyDigest: d.word(), Excluded: uint16(d.uint(16)), DoubleSigned: uint16(d.uint(16)), Classes: d.classes(),
	}
	// The three offsets were checked against the exact canonical tails.
	for range 3 {
		d.word()
	}
	r.BaseSnapshot, r.BaseChanges = d.word(), d.word()
	r.Departures, r.Primary, r.Recovery = d.departures(), d.roster(), d.roster()
	if d.err != nil || len(d.remaining) != 0 {
		return QualityResult{}, ErrQualityResult
	}
	b, err := r.Encode()
	if err != nil || !bytes.Equal(b, raw) {
		return QualityResult{}, ErrQualityResult
	}
	return r, nil
}

func domain(label string) vrword.Word { return vrword.Keccak([]byte(label)) }

func (p QualityPolicy) Digest() (vrword.Word, error) {
	if !uintFits(p.BondUnit, 128) || !uintFits(p.MinBond, 128) || !uintFits(p.MaxVotingStake, 128) {
		return vrword.Word{}, ErrQualityResult
	}
	policy := qualityPolicyWords(p)
	return vrword.Keccak(vrword.Encode(domain("unicity.vr.policy.v1")), vrword.Encode(policy[:]...)), nil
}

func (r QualityResult) Digest() (vrword.Word, error) {
	b, err := r.Encode()
	if err != nil {
		return vrword.Word{}, err
	}
	return vrword.Keccak(vrword.Encode(domain("unicity.vr.quality-result.v1"), vrword.U64(64)), b[32:]), nil
}

func (r QualityResult) SnapshotDigest() (vrword.Word, error) {
	d, err := r.Digest()
	if err != nil {
		return vrword.Word{}, err
	}
	return vrword.Keccak(vrword.Encode(domain("unicity.vr.snapshot.v2"), r.BaseSnapshot, d)), nil
}

func (r QualityResult) ChangesDigest() (vrword.Word, error) {
	return vrword.Keccak(vrword.Encode(domain("unicity.vr.changes.v2"), r.BaseChanges, vrword.U64(uint64(r.Authority)), vrword.U64(uint64(r.Mode)), vrword.U64(160)), qualityDepartureWords(r.Departures)), nil
}
