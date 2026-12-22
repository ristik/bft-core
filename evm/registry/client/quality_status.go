package vrclient

import (
	"context"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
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
	Attempt        uint64       `json:"attempt"`
	ResultID       common.Hash  `json:"resultId"`
	EvaluatedAt    QualityClock `json:"evaluatedAt"`
	Mode           string       `json:"mode"`
	Outcome        uint64       `json:"outcome"`
	Reason         uint64       `json:"reason"`
	EvidenceDigest common.Hash  `json:"evidenceDigest"`
}
type QualityOverview struct {
	Profile          uint64                   `json:"profile"`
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
	policy, err := c.qualityWords(ctx, "qualityPolicy()", 37*32)
	if err != nil {
		return nil, err
	}
	if len(policy) != 37*32 {
		return nil, fmt.Errorf("qualityPolicy: invalid length")
	}
	domain := vrword.Keccak([]byte("unicity.vr.policy.v1"))
	if vrword.Keccak(domain[:], policy) != vrword.At(status, 20) {
		return nil, fmt.Errorf("quality policy digest mismatch")
	}
	p := qualityWordReader{raw: policy}
	r := qualityWordReader{raw: status}
	out := &QualityOverview{Profile: p.uint(3, 8), PolicyID: r.uint(19, 32), PolicyDigest: r.hash(20), Health: r.uint(0, 8), Operational: r.boolean(1), CaughtUp: r.boolean(2), Acknowledged: r.boolean(3), AssignmentDigest: r.hash(4), Now: r.clock(7), LastAck: r.clock(9), LastAttempt: r.clock(11), DueProgress: r.decimal(13), DueTime: r.decimal(14), Regular: r.interval(15), EmergencyMinimum: r.interval(17)}
	if out.Profile != uint64(profile) || out.PolicyID != p.uint(0, 32) || out.Regular != p.interval(10) || out.EmergencyMinimum != p.interval(12) || r.err != nil || p.err != nil {
		return nil, fmt.Errorf("quality status differs from the selected policy")
	}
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
	return out, nil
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
// values. Only the assessment header is needed for status. Require its
// canonical offset and validate the bounded departures extent before reading
// the prefix; the large evidence and queue are not copied or interpreted.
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
	if r.err != nil || start != 5*32 || next < start+21*32 || next > uint64(len(raw)) || next%32 != 0 {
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
	result := &QualityAssessmentStatus{Attempt: a.uint(0, 64), ResultID: a.hash(1), EvaluatedAt: a.clock(3), Mode: modes[mode], Outcome: a.uint(10, 8), Reason: a.uint(11, 8), EvidenceDigest: a.hash(7)}
	if a.err != nil {
		return nil, a.err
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
