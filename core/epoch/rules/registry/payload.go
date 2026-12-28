package registry

import (
	"fmt"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// Change kinds.
const (
	KindSetModule          uint8 = 1
	KindModuleAction       uint8 = 2
	KindSetGovernor        uint8 = 3
	KindCommitteeLimits    uint8 = 4
	KindFeeParams          uint8 = 5
	KindReplaceAggregator  uint8 = 6
	KindAddPartition       uint8 = 7
	KindUpdatePartition    uint8 = 8
	KindScheduleActivation uint8 = 9
	KindForceRemove        uint8 = 10
	KindSetParameters      uint8 = 11 // a registry result of its own binds it, never an election result
	KindSetStakeValues     uint8 = 12 // minimum bond and voting limit, bound by an ordinary election result
)

// RootSide reports the kinds counted against the 8 root-side bound changes.
func RootSide(kind uint8) bool {
	return kind == KindReplaceAggregator || kind == KindAddPartition || kind == KindUpdatePartition || kind == KindForceRemove
}

const (
	VerdictAccepted   uint8 = 0
	VerdictConflict   uint8 = 1
	VerdictDuplicate  uint8 = 2
	VerdictMalformed  uint8 = 3 // payload does not decode canonically
	VerdictInvalid    uint8 = 4 // fails a semantic check of design section 6
	VerdictBadPoP     uint8 = 5 // a VR-context possession proof fails
	VerdictPastCutoff uint8 = 6
	VerdictEarlier    uint8 = 7
	VerdictLatched    uint8 = 8 // the rule is already latched
	VerdictCeiling    uint8 = 9 // the partition ceiling would be exceeded
	MaxBoundRootSide        = 8
	MaxBoundTotal           = 16
	MaxBoundPayload         = 64 * 1024
	MaxChangePayload        = 16 * 1024
)

// ChangePayloadTypes are the frozen abi.encode field types of every change kind.
var ChangePayloadTypes = map[uint8][]string{
	KindSetModule:          {"address", "bytes32", "bytes"},
	KindModuleAction:       {"address", "bytes"},
	KindSetGovernor:        {"address", "bytes32"},
	KindCommitteeLimits:    {"uint32", "uint32", "uint32"},
	KindFeeParams:          {"uint64", "uint64", "address"},
	KindReplaceAggregator:  {"uint32", "bytes", "bytes32", "bytes", "bytes"},
	KindAddPartition:       {"bytes", "bytes"},
	KindUpdatePartition:    {"uint32", "bytes", "bytes32", "bytes"},
	KindScheduleActivation: {"bytes32", "bytes32", "uint64", "uint64", "string"},
	KindForceRemove:        {"uint64"},
	KindSetParameters:      {"uint32", "uint64", "uint64", "uint64", "uint64"},
	KindSetStakeValues:     {"uint128", "uint128"},
}

// EncodeChange is abi.encode of a kind's fields.
func EncodeChange(kind uint8, vals ...any) ([]byte, error) {
	ts, ok := ChangePayloadTypes[kind]
	if !ok {
		return nil, fmt.Errorf("%w: change kind %d", vrword.ErrUnknownKind, kind)
	}
	b, err := vrword.EncodeABI(ts, vals)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxChangePayload {
		return nil, vrword.ErrOversize
	}
	return b, nil
}

// DecodeChangePayload is the strict decoder of one kind's payload (size bound first, then the exact ABI shape).
func DecodeChangePayload(kind uint8, payload []byte) ([]any, error) {
	ts, ok := ChangePayloadTypes[kind]
	if !ok {
		return nil, fmt.Errorf("%w: change kind %d", vrword.ErrUnknownKind, kind)
	}
	if len(payload) > MaxChangePayload {
		return nil, vrword.ErrOversize
	}
	return vrword.DecodeABI(ts, payload)
}

// MinimumHeld is the rule for a new minimum bond: of a committee of n members with below of them under it, at most a quarter are under
// it, and the others are at least the smallest permitted committee.
func MinimumHeld(n, below, nMin int) bool {
	return n > 0 && below >= 0 && 4*below <= n && n-below >= nMin
}
