package vrclient

import (
	"context"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rpc"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// QualityClock and QualityInterval use the certified progress and UC-time
// axes of the governed registry. Thresholds are printed as decimal integers
// because the Solidity threshold calculation is uint256.
type QualityClock struct {
	Progress uint64 `json:"progress"`
	UCTime   uint64 `json:"ucTime"`
}
type QualityInterval struct {
	Rounds    uint64 `json:"rounds"`
	UCSeconds uint64 `json:"ucSeconds"`
}
type QualityStatusSeat struct {
	ID         uint64 `json:"id"`
	Generation uint64 `json:"generation"`
	Weight     uint64 `json:"weight"`
	RawWeight  uint64 `json:"rawWeight"`
	Principal  string `json:"principal"`
}
type QualityAssessmentStatus struct {
	Attempt          uint64       `json:"attempt"`
	ResultID         common.Hash  `json:"resultId"`
	EvaluatedAt      QualityClock `json:"evaluatedAt"`
	Mode             string       `json:"mode"`
	Outcome          uint64       `json:"outcome"`
	Reason           uint64       `json:"reason"`
	EvidenceDigest   common.Hash  `json:"evidenceDigest"`
	Origin           common.Hash  `json:"origin"`
	AssignmentID     common.Hash  `json:"assignmentId"`
	AssignmentDigest common.Hash  `json:"assignmentDigest"`
	RootEpoch        uint64       `json:"rootEpoch"`
	ShardEpoch       uint64       `json:"shardEpoch"`
	ObservationRound uint64       `json:"observationRound"`
	AuthorizedRound  uint64       `json:"authorizedRound"`
	EvaluatedSeats   uint64       `json:"evaluatedSeats"`
	Samples          uint64       `json:"samples"`
	CollectorWeight  uint64       `json:"collectorWeight"`
	CountedMembers   uint64       `json:"countedMembers"` // bit i is seat i; zero unless one collector group explains the failures
	Historical       bool         `json:"historical"`
	AgeProgress      uint64       `json:"ageProgress"`
	AgeUCSeconds     uint64       `json:"ageUCSeconds"`
}

// QualityOfferStatus is the governed identity's actual eligibility state.
// The two thresholds are uint256 and must both be satisfied.
type QualityOfferStatus struct {
	ID               uint64 `json:"id"`
	Generation       uint64 `json:"generation"`
	Eligible         bool   `json:"eligible"`
	ExitPending      bool   `json:"exitPending"`
	SilentMarked     bool   `json:"silentMarked,omitempty"`
	ExitWaited       bool   `json:"exitWaited,omitempty"`
	Removals         uint64 `json:"removals"`
	EligibleProgress string `json:"eligibleProgress"`
	EligibleTime     string `json:"eligibleTime"`
	DeferNext        bool   `json:"deferNext"`
	// Applied is a complete application (completeAt is set). A removal for poor service, or a pause, clears it.
	Applied bool `json:"applied"`
	// Principal is the open stake in base units, decimal.
	Principal string `json:"-"`
}

// Cancelled reports that the network removed the identity for poor service and it has not applied again: the election takes a new
// application (admitDelegation) once both thresholds have passed, never earlier.
func (o *QualityOfferStatus) Cancelled() bool {
	return o != nil && o.Removals > 0 && !o.Applied && !o.Eligible && !o.ExitPending
}

// EligibleAt reports whether both thresholds have passed at the certified clock.
func (o *QualityOfferStatus) EligibleAt(progress, ucTime uint64) bool {
	p, ok1 := new(big.Int).SetString(o.EligibleProgress, 10)
	t, ok2 := new(big.Int).SetString(o.EligibleTime, 10)
	return ok1 && ok2 && p.Cmp(new(big.Int).SetUint64(progress)) <= 0 && t.Cmp(new(big.Int).SetUint64(ucTime)) <= 0
}

type QualityOverview struct {
	Profile          uint64                   `json:"profile"`
	Turns            uint64                   `json:"turns"` // turns in a full observation window per member
	Operational      bool                     `json:"operational"`
	CaughtUp         bool                     `json:"caughtUp"`
	Acknowledged     bool                     `json:"acknowledged"`
	Health           uint64                   `json:"health"`
	AssignmentID     common.Hash              `json:"assignmentId"`
	AssignmentDigest common.Hash              `json:"assignmentDigest"`
	RootEpoch        uint64                   `json:"rootEpoch"`
	ShardEpoch       uint64                   `json:"shardEpoch"`
	Seats            []QualityStatusSeat      `json:"seats"`
	PolicyID         uint64                   `json:"policyId"`
	PolicyDigest     common.Hash              `json:"policyDigest"`
	Now              QualityClock             `json:"now"`
	LastAck          QualityClock             `json:"lastAck"`
	LastAttempt      QualityClock             `json:"lastAttempt"`
	Regular          QualityInterval          `json:"regular"`
	EmergencyMinimum QualityInterval          `json:"emergencyMinimum"`
	DueProgress      string                   `json:"dueProgress"`
	DueTime          string                   `json:"dueTime"`
	LastAssessment   *QualityAssessmentStatus `json:"lastAssessment"`
	IdentityOffer    *QualityOfferStatus      `json:"identityOffer,omitempty"`
	BondUnit         string                   `json:"-"`
	MaxVotingStake   string                   `json:"-"`
}

// QualityPolicyWords is the length of qualityPolicy()'s answer, the static tuple PolicySpec, in ABI words.
const QualityPolicyWords = 38

// QualityProfile discovers the configured quality policy at the pinned block.
// The legacy deployment has no qualityPolicy selector and returns an empty
// execution revert. Transport failures and malformed responses remain errors.
func (c *Client) QualityProfile(ctx context.Context) (uint8, error) {
	raw, err := c.qualityWords(ctx, "qualityPolicy()", QualityPolicyWords*32)
	if err != nil {
		var re rpc.Error
		var de rpc.DataError
		if errors.As(err, &re) && re.ErrorCode() == 3 &&
			(!errors.As(err, &de) || de.ErrorData() == nil || de.ErrorData() == "0x") {
			return 0, nil
		}
		return 0, err
	}
	if len(raw) != QualityPolicyWords*32 {
		return 0, fmt.Errorf("qualityPolicy: invalid length")
	}
	r := qualityWordReader{raw: raw}
	profile := r.uint(3, 8)
	if r.err != nil || profile > 2 {
		return 0, fmt.Errorf("qualityPolicy: invalid profile")
	}
	return uint8(profile), nil
}

// StakeValues reads the minimum bond and the voting limit in force, with the bond unit. They are nil if the registry has no stakes. The custody
// contract and the election contract keep the values of the genesis.
func (c *Client) StakeValues(ctx context.Context) (*assignment.StakeValues, error) {
	if profile, err := c.QualityProfile(ctx); err != nil || profile == 0 {
		return nil, err
	}
	raw, err := c.qualityWords(ctx, "qualityPolicy()", QualityPolicyWords*32)
	if err != nil {
		return nil, err
	}
	if len(raw) != QualityPolicyWords*32 {
		return nil, fmt.Errorf("qualityPolicy: invalid length")
	}
	word := func(i int) *big.Int { w := vrword.At(raw, i); return new(big.Int).SetBytes(w[:]) }
	v := &assignment.StakeValues{BondUnit: word(18), MinBond: word(19), VotingLimit: word(20)}
	if v.BondUnit.Sign() == 0 {
		return nil, nil
	}
	return v, nil
}

// QualityOffer reads the governed registry's eligibility, which uses both
// certified progress and time rather than the old election's parkedUntil.
func (c *Client) QualityOffer(ctx context.Context, id uint64) (*QualityOfferStatus, error) {
	selector := vrword.Keccak([]byte("qualityOffer(uint64)"))
	raw, err := c.CallRaw(ctx, c.Registry, append(selector[:4:4], vrword.Encode(vrword.U64(id))...))
	if err != nil {
		return nil, fmt.Errorf("qualityOffer: %w", err)
	}
	if len(raw) != 17*32 && len(raw) != 18*32 {
		return nil, fmt.Errorf("qualityOffer: invalid length")
	}
	r := qualityWordReader{raw: raw}
	known := r.boolean(0)
	if r.err != nil {
		return nil, r.err
	}
	if !known {
		return nil, nil
	}
	o := &QualityOfferStatus{ID: r.uint(1, 64), Generation: r.uint(2, 64), Eligible: r.boolean(9),
		ExitPending: r.boolean(10), Removals: r.uint(13, 64), EligibleProgress: r.decimal(14),
		EligibleTime: r.decimal(15), DeferNext: r.boolean(16), Applied: r.uint(8, 64) != 0, Principal: r.decimal(3)}
	if len(raw) == 18*32 {
		marks := r.uint(17, 8)
		if marks > 3 || marks&2 != 0 && !o.ExitPending {
			return nil, fmt.Errorf("qualityOffer: invalid election marks")
		}
		o.SilentMarked = marks&1 != 0
		o.ExitWaited = marks&2 != 0
	}
	if r.err != nil || o.ID != id {
		return nil, fmt.Errorf("qualityOffer: invalid identity or fields")
	}
	return o, nil
}

// QualityOverview reads the bounded governed status views at the same
// already-pinned block as the caller's other registry observations.
func (c *Client) QualityOverview(ctx context.Context, profile uint8) (*QualityOverview, error) {
	if profile != 1 && profile != 2 {
		return nil, fmt.Errorf("invalid quality profile %d", profile)
	}
	status, err := c.qualityWords(ctx, "qualityStatus()", 21*32)
	if err != nil {
		return nil, err
	}
	if len(status) != 21*32 {
		return nil, fmt.Errorf("qualityStatus: invalid length")
	}
	policy, err := c.qualityWords(ctx, "qualityPolicy()", QualityPolicyWords*32)
	if err != nil {
		return nil, err
	}
	if len(policy) != QualityPolicyWords*32 {
		return nil, fmt.Errorf("qualityPolicy: invalid length")
	}
	domain := vrword.Keccak([]byte("unicity.vr.policy.v1"))
	if vrword.Keccak(domain[:], policy) != vrword.At(status, 20) {
		return nil, fmt.Errorf("quality policy digest mismatch")
	}
	p := qualityWordReader{raw: policy}
	r := qualityWordReader{raw: status}
	out := &QualityOverview{Profile: p.uint(3, 8), PolicyID: r.uint(19, 32), PolicyDigest: r.hash(20), Health: r.uint(0, 8), Operational: r.boolean(1), CaughtUp: r.boolean(2), Acknowledged: r.boolean(3), AssignmentDigest: r.hash(4), Now: r.clock(7), LastAck: r.clock(9), LastAttempt: r.clock(11), DueProgress: r.decimal(13), DueTime: r.decimal(14), Regular: r.interval(15), EmergencyMinimum: r.interval(17)}
	out.Turns = p.uint(4, 8)
	if out.Profile != uint64(profile) || out.PolicyID != p.uint(0, 32) || out.Regular != p.interval(10) || out.EmergencyMinimum != p.interval(12) || r.err != nil || p.err != nil {
		return nil, fmt.Errorf("quality status differs from the selected policy")
	}
	out.BondUnit, out.MaxVotingStake = p.decimal(18), p.decimal(20)
	raw, err := c.qualityWords(ctx, "qualityAssignment()", (6+16*11)*32)
	if err != nil {
		return nil, err
	}
	if err = out.readAssignment(raw); err != nil {
		return nil, err
	}
	raw, err = c.qualityWords(ctx, "lastAssessment()", 128*1024)
	if err != nil {
		return nil, err
	}
	out.LastAssessment, err = readQualityAssessment(raw)
	if err != nil {
		return nil, err
	}
	if a := out.LastAssessment; a != nil {
		if a.EvaluatedAt.Progress > out.Now.Progress || a.EvaluatedAt.UCTime > out.Now.UCTime {
			return nil, fmt.Errorf("lastAssessment: evaluation is ahead of the certified clock")
		}
		a.Historical = a.RootEpoch != out.RootEpoch || a.ShardEpoch != out.ShardEpoch || a.AssignmentID != out.AssignmentID || a.AssignmentDigest != out.AssignmentDigest
		a.AgeProgress = out.Now.Progress - a.EvaluatedAt.Progress
		a.AgeUCSeconds = out.Now.UCTime - a.EvaluatedAt.UCTime
	}
	return out, nil
}

// ReservedStake reads the primary snapshot. Before publication the registry
// has no qualityOutput yet, but the election has already locked the assignment.
func (c *Client) ReservedStake(ctx context.Context, m ModuleView, rid [32]byte, output OutputView, id uint64) (*QualityStatusSeat, error) {
	if output.OutputCommit != ([32]byte{}) {
		sel := vrword.Keccak([]byte("qualityOutput(bytes32)"))
		raw, err := c.CallRaw(ctx, c.Registry, append(sel[:4:4], rid[:]...))
		if err != nil {
			return nil, err
		}
		body, err := assignment.DecodeQualityOutput(raw)
		if err != nil {
			return nil, err
		}
		result, err := assignment.DecodeQualityResult(body)
		if err != nil || result.ResultId != rid || result.Attempt != output.Attempt {
			return nil, fmt.Errorf("inconsistent quality output for %x", rid)
		}
		for _, seat := range result.Primary {
			if seat.Id == id {
				return &QualityStatusSeat{ID: id, Generation: seat.Generation, Principal: seat.Principal.String(), Weight: seat.Weight, RawWeight: seat.RawWeight}, nil
			}
		}
		return nil, nil
	}
	custody, election, err := c.PosContracts(ctx, m)
	if err != nil {
		return nil, err
	}
	r, err := c.Result(ctx, election, rid)
	if err != nil {
		return nil, err
	}
	if r.AssignmentID == ([32]byte{}) || r.Attempt != output.Attempt {
		return nil, fmt.Errorf("no matching reserved assignment")
	}
	seats, err := c.FrozenMembers(ctx, election, rid)
	if err != nil {
		return nil, err
	}
	for _, seat := range seats {
		if seat.Id == id {
			var principal *big.Int
			if err = c.CallPos(ctx, custody, CustodyABI, "assignmentPrincipal", &principal, r.AssignmentID, id); err != nil {
				return nil, err
			}
			return &QualityStatusSeat{ID: id, Generation: seat.Generation, Principal: principal.String(), Weight: seat.Weight, RawWeight: seat.Raw}, nil
		}
	}
	return nil, nil
}

func (c *Client) qualityWords(ctx context.Context, signature string, maxBytes int) ([]byte, error) {
	selector := vrword.Keccak([]byte(signature))
	raw, err := c.CallRaw(ctx, c.Registry, selector[:4])
	if err != nil {
		return nil, fmt.Errorf("%s: %w", signature, err)
	}
	if len(raw) == 0 || len(raw) > maxBytes || len(raw)%32 != 0 {
		return nil, fmt.Errorf("%s: invalid response length %d", signature, len(raw))
	}
	return raw, nil
}

func (o *QualityOverview) readAssignment(raw []byte) error {
	if len(raw) < 6*32 {
		return fmt.Errorf("qualityAssignment: truncated header")
	}
	r := qualityWordReader{raw: raw}
	n := r.uint(5, 64)
	if r.uint(4, 64) != 5*32 || n > 16 || len(raw) != (6+int(n)*11)*32 || r.hash(3) != o.AssignmentDigest || r.err != nil {
		return fmt.Errorf("qualityAssignment: inconsistent assignment")
	}
	o.AssignmentID, o.RootEpoch, o.ShardEpoch = r.hash(0), r.uint(1, 64), r.uint(2, 64)
	o.Seats = make([]QualityStatusSeat, 0, n)
	var previous uint64
	for i := 0; i < int(n); i++ {
		pos := 6 + 11*i
		seat := QualityStatusSeat{ID: r.uint(pos, 64), Generation: r.uint(pos+1, 64), Weight: r.uint(pos+2, 64), RawWeight: r.uint(pos+3, 64), Principal: r.decimal(pos + 10)}
		if seat.ID <= previous || seat.Weight == 0 || seat.RawWeight < seat.Weight {
			return fmt.Errorf("qualityAssignment: invalid seat %d", i)
		}
		previous = seat.ID
		o.Seats = append(o.Seats, seat)
	}
	return r.err
}

// lastAssessment is a five-result ABI tuple containing several dynamic
// values. Read the bounded assessment and evidence headers, including the
// evaluated assignment scope and coverage. Validate the dynamic extents
// before reading their fields; the queue and per-seat rows are not copied.
func readQualityAssessment(raw []byte) (*QualityAssessmentStatus, error) {
	if len(raw) < 5*32 {
		return nil, fmt.Errorf("lastAssessment: truncated header")
	}
	r := qualityWordReader{raw: raw}
	exists := r.boolean(0)
	if r.err != nil {
		return nil, r.err
	}
	if !exists {
		return nil, nil
	}
	start, next := r.uint(1, 64), r.uint(2, 64)
	seatsStart, queueStart := r.uint(3, 64), r.uint(4, 64)
	if r.err != nil || start != 5*32 || next < start+21*32 || next > uint64(len(raw)) || next%32 != 0 ||
		seatsStart < next || seatsStart-next < 15*32 || seatsStart%32 != 0 || queueStart < seatsStart || queueStart-seatsStart < 32 || queueStart%32 != 0 || queueStart > uint64(len(raw)) {
		return nil, fmt.Errorf("lastAssessment: invalid assessment offset")
	}
	a := qualityWordReader{raw: raw[start:next]}
	departures := a.uint(20, 64)
	if a.uint(19, 64) != 20*32 || departures > 16 || uint64(len(a.raw)) != (21+departures)*32 {
		return nil, fmt.Errorf("lastAssessment: invalid departures length")
	}
	modes := []string{"Hold", "Routine", "EmergencyRepair"}
	mode := a.uint(9, 8)
	if mode >= uint64(len(modes)) {
		return nil, fmt.Errorf("lastAssessment: unknown mode")
	}
	e := qualityWordReader{raw: raw[next:seatsStart]}
	n := e.uint(9, 8)
	if n < 4 || n > 16 || departures != n || e.uint(13, 64) != 14*32 || e.uint(14, 64) != n || uint64(len(e.raw)) != (15+10*n)*32 || e.uint(12, 16)>>n != 0 {
		return nil, fmt.Errorf("lastAssessment: invalid quality evidence rows")
	}
	seats := qualityWordReader{raw: raw[seatsStart:queueStart]}
	if seats.uint(0, 64) != n || uint64(len(seats.raw)) != (1+11*n)*32 || seats.err != nil {
		return nil, fmt.Errorf("lastAssessment: invalid evaluated seats extent")
	}
	result := &QualityAssessmentStatus{Attempt: a.uint(0, 64), ResultID: a.hash(1), AssignmentID: a.hash(2), EvaluatedAt: a.clock(3), Mode: modes[mode], Outcome: a.uint(10, 8), Reason: a.uint(11, 8), EvidenceDigest: a.hash(7),
		Origin: e.hash(0), AuthorizedRound: e.uint(3, 64), RootEpoch: e.uint(5, 64), ShardEpoch: e.uint(6, 64), ObservationRound: e.uint(7, 64), AssignmentDigest: e.hash(8), EvaluatedSeats: n, Samples: e.uint(10, 16), CollectorWeight: e.uint(11, 64), CountedMembers: e.uint(12, 16)}
	if a.err != nil || e.err != nil || result.RootEpoch == 0 {
		return nil, fmt.Errorf("lastAssessment: malformed evaluation or evidence header")
	}
	domain, offset := vrword.Keccak([]byte("unicity.vr.evidence.v1")), vrword.U64(64)
	if vrword.Keccak(domain[:], offset[:], e.raw) != vrword.Word(result.EvidenceDigest) {
		return nil, fmt.Errorf("lastAssessment: evidence digest mismatch")
	}
	return result, nil
}

type qualityWordReader struct {
	raw []byte
	err error
}

func (r *qualityWordReader) uint(i, bits int) uint64 {
	value, err := vrword.WordUint(vrword.At(r.raw, i), bits)
	if err != nil {
		r.err = err
	}
	return value
}
func (r *qualityWordReader) boolean(i int) bool {
	value, err := vrword.WordBool(vrword.At(r.raw, i))
	if err != nil {
		r.err = err
	}
	return value
}
func (r *qualityWordReader) hash(i int) common.Hash { return common.Hash(vrword.At(r.raw, i)) }
func (r *qualityWordReader) decimal(i int) string {
	w := vrword.At(r.raw, i)
	return new(big.Int).SetBytes(w[:]).String()
}
func (r *qualityWordReader) clock(i int) QualityClock {
	return QualityClock{Progress: r.uint(i, 64), UCTime: r.uint(i+1, 64)}
}
func (r *qualityWordReader) interval(i int) QualityInterval {
	return QualityInterval{Rounds: r.uint(i, 64), UCSeconds: r.uint(i+1, 64)}
}
