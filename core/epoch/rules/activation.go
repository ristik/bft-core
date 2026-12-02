// Package rules defines the activation entries committed by the root epoch schedule.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/encoding/word"
)

// RulePrefix is the wire domain for rule names.
const RulePrefix = "unicity.rule/"

// RuleID is the Keccak-256 of a name in the activation rule domain.
func RuleID(name string) word.Word {
	return word.Keccak([]byte(RulePrefix + name))
}

const (
	ActivationWords       = 3
	ActActive       uint8 = 1
	ActSuperseded   uint8 = 2
	ActLatched      uint8 = 3

	MaxActivations = 64
	// MaxGenesisActivations bounds the root-only schedule entries a genesis commits (change id 0, a leading run; bft-core#1398): VR
	// holds none of them, so they are outside its MaxActivations governance entries, and a full root schedule has both.
	MaxGenesisActivations = 1
)

var ActivationWord2 = word.PackedWord{{Name: "rootEpoch", Offset: 0, Size: 8, Kind: "uint"}, {Name: "notBeforeUcTime", Offset: 8, Size: 8, Kind: "uint"}, {Name: "state", Offset: 16, Size: 1, Kind: "uint"}, {Name: "changeId", Offset: 17, Size: 8, Kind: "uint"}}

// Activation is activations[i] decoded.
type Activation struct {
	RuleID          word.Word `json:"ruleId"`
	ReleaseDigest   word.Word `json:"releaseDigest"`
	RootEpoch       uint64    `json:"rootEpoch"`
	NotBeforeUcTime uint64    `json:"notBeforeUcTime"`
	State           uint8     `json:"state"`
	ChangeID        uint64    `json:"changeId"`
}

// Words encodes activations[i].
func (a Activation) Words() ([ActivationWords]word.Word, error) {
	w2, err := ActivationWord2.Pack(map[string]any{"rootEpoch": a.RootEpoch, "notBeforeUcTime": a.NotBeforeUcTime, "state": uint64(a.State), "changeId": a.ChangeID})
	return [ActivationWords]word.Word{a.RuleID, a.ReleaseDigest, w2}, err
}

// DecodeActivation reads activations[i] for i < activationCount.
func DecodeActivation(w [ActivationWords]word.Word) (Activation, error) {
	f, err := ActivationWord2.Unpack(w[2])
	if err != nil {
		return Activation{}, err
	}
	a := Activation{RuleID: w[0], ReleaseDigest: w[1], RootEpoch: f["rootEpoch"].(uint64), NotBeforeUcTime: f["notBeforeUcTime"].(uint64),
		State: uint8(f["state"].(uint64)), ChangeID: f["changeId"].(uint64)}
	if a.State < ActActive || a.State > ActLatched || a.RuleID == (word.Word{}) || a.ChangeID == 0 {
		return a, fmt.Errorf("%w: activation entry", word.ErrRange)
	}
	return a, nil
}

// MarshalJSON renders an entry with hex words.
func (a Activation) MarshalJSON() ([]byte, error) {
	return json.Marshal(map[string]any{"ruleId": fmt.Sprintf("0x%x", a.RuleID[:]), "releaseDigest": fmt.Sprintf("0x%x", a.ReleaseDigest[:]), "rootEpoch": a.RootEpoch,
		"notBeforeUcTime": a.NotBeforeUcTime, "state": a.State, "changeId": a.ChangeID})
}

// Effective returns the effective entry of each rule: the latest non-Superseded entry. The list is append-only, so later entries win.
func Effective(entries []Activation) map[word.Word]Activation {
	out := map[word.Word]Activation{}
	for _, a := range entries {
		if a.State != ActSuperseded {
			out[a.RuleID] = a
		}
	}
	return out
}

// ErrActivationTime is the Prepare time gate refusal.
var ErrActivationTime = errors.New("ActivationNotBefore")

// PrepareTimeGate: for every effective schedule with E <= e_J + 1 (the successor epoch and its possible recovery epoch), the Prepare's
// UC time is at least the schedule's notBeforeUcTime. It is a Prepare gate, never a verdict.
func PrepareTimeGate(successorEpoch, ucTime uint64, effective map[word.Word]Activation) error {
	for _, a := range effective {
		if a.RootEpoch <= successorEpoch+1 && ucTime < a.NotBeforeUcTime {
			return ErrActivationTime
		}
	}
	return nil
}

// Latch marks permanently, at the Boundary installing root epoch e, every effective entry with E <= e.
func Latch(entries []Activation, installedRootEpoch uint64) []Activation {
	out := append([]Activation(nil), entries...)
	eff := Effective(out)
	for i, a := range out {
		if a.State == ActActive && a.RootEpoch <= installedRootEpoch && eff[a.RuleID] == a {
			out[i].State = ActLatched
		}
	}
	return out
}

// GenesisActivations is the length of the leading run of genesis entries (change id 0) of a root schedule; every later entry is a
// governance one, recorded by a VR Boundary.
func GenesisActivations(entries []Activation) int {
	n := 0
	for n < len(entries) && entries[n].ChangeID == 0 {
		n++
	}
	return n
}

// CheckRootSchedule is the bound of a root's committed schedule (and so of an authenticated checkpoint's): at most MaxGenesisActivations
// genesis entries in front, then at most MaxActivations governance entries, VR's own bound. A full schedule has
// MaxActivations + MaxGenesisActivations entries. A schedule read from VR itself holds no genesis entry and keeps VR's MaxActivations.
func CheckRootSchedule(entries []Activation) error {
	g := GenesisActivations(entries)
	if g > MaxGenesisActivations || len(entries)-g > MaxActivations {
		return fmt.Errorf("%w: a root schedule of %d entries (%d of genesis)", word.ErrOversize, len(entries), g)
	}
	return nil
}

// RuleRequired reports whether a block of root epoch e is under rule r: its effective entry has E <= e.
func RuleRequired(effective map[word.Word]Activation, rule word.Word, epoch uint64) bool {
	a, ok := effective[rule]
	return ok && a.RootEpoch <= epoch
}

// ErrBridgeProfile marks a bridge activation or configuration that differs from its pin.
var ErrBridgeProfile = errors.New("bridge-receipt profile")

// CheckBridgeActivation compares the first registry entry with the validated genesis activation.
func CheckBridgeActivation(schedule []Activation, pinned Activation) error {
	schedule = schedule[GenesisActivations(schedule):]
	if len(schedule) == 0 || schedule[0] != pinned {
		return fmt.Errorf("%w: the committed schedule does not start with the pinned genesis activation", ErrBridgeProfile)
	}
	return nil
}

// AppendSchedule appends an accepted governance entry and supersedes its earlier active entry.
func AppendSchedule(entries []Activation, entry Activation) ([]Activation, error) {
	if len(entries) >= MaxActivations {
		return entries, word.ErrOversize
	}
	out := append([]Activation(nil), entries...)
	for i, a := range out {
		if a.RuleID == entry.RuleID && a.State == ActActive {
			out[i].State = ActSuperseded
		}
	}
	entry.State = ActActive
	return append(out, entry), nil
}
