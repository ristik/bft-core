package vrschema

import (
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
)

// ScheduleActivation payload decoded.
type Schedule struct {
	RuleID          vrword.Word `json:"-"`
	ReleaseDigest   vrword.Word `json:"-"`
	RootEpoch       uint64      `json:"rootEpoch"`
	NotBeforeUcTime uint64      `json:"notBeforeUcTime"`
	Label           string      `json:"label"`
}

// DecodeSchedule decodes a kind 9 payload.
func DecodeSchedule(payload []byte) (Schedule, error) {
	v, err := rootregistry.DecodeChangePayload(rootregistry.KindScheduleActivation, payload)
	if err != nil {
		return Schedule{}, err
	}
	return Schedule{RuleID: v[0].(vrword.Word), ReleaseDigest: v[1].(vrword.Word), RootEpoch: v[2].(uint64), NotBeforeUcTime: v[3].(uint64), Label: v[4].(string)}, nil
}

// ScheduleVerdict is the fold verdict of a kind 9 change against the effective schedule (latched entries included) for a candidate
// whose successor epoch is successorEpoch:
//   - the rule is latched: Latched;
//   - cutoff: successorEpoch <= E - 2, else PastCutoff (for a postponement, against the current effective E as well);
//   - postponement: E' > E supersedes; E' < E is Earlier; E' = E is Conflict.
func ScheduleVerdict(s Schedule, successorEpoch uint64, effective map[vrword.Word]rules.Activation) uint8 {
	if s.RootEpoch < 2 || successorEpoch > s.RootEpoch-2 {
		return rootregistry.VerdictPastCutoff
	}
	if cur, ok := effective[s.RuleID]; ok {
		if cur.State == rules.ActLatched {
			return rootregistry.VerdictLatched
		}
		if cur.RootEpoch < 2 || successorEpoch > cur.RootEpoch-2 {
			return rootregistry.VerdictPastCutoff
		}
		if s.RootEpoch < cur.RootEpoch {
			return rootregistry.VerdictEarlier
		}
		if s.RootEpoch == cur.RootEpoch {
			return rootregistry.VerdictConflict // E' = E: neither a postponement nor earlier (freeze decision FD-12)
		}
	}
	return rootregistry.VerdictAccepted
}

// AppendSchedule appends an accepted schedule at its Boundary, superseding the rule's earlier effective entry.
func AppendSchedule(entries []rules.Activation, s Schedule, changeID uint64) ([]rules.Activation, error) {
	return rules.AppendSchedule(entries, rules.Activation{RuleID: s.RuleID, ReleaseDigest: s.ReleaseDigest, RootEpoch: s.RootEpoch,
		NotBeforeUcTime: s.NotBeforeUcTime, ChangeID: changeID})
}
