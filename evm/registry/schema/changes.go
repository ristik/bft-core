package vrschema

import (
	"fmt"
	"math/big"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// ChangePayloadFields are the field names, in order.
var ChangePayloadFields = map[uint8][]string{
	rootregistry.KindSetModule:          {"module", "codeHash", "initData"},
	rootregistry.KindModuleAction:       {"module", "action"},
	rootregistry.KindSetGovernor:        {"governor", "codeHash"},
	rootregistry.KindCommitteeLimits:    {"nMin", "nTarget", "nMax"},
	rootregistry.KindFeeParams:          {"baseFeeFloor", "changeDenominator", "feeCollector"},
	rootregistry.KindReplaceAggregator:  {"partition", "shard", "expectedOldPdrHash", "successorPdr", "pops"},
	rootregistry.KindAddPartition:       {"pdr", "pops"},
	rootregistry.KindUpdatePartition:    {"partition", "shard", "expectedOldPdrHash", "successorPdr"},
	rootregistry.KindScheduleActivation: {"ruleId", "releaseDigest", "rootEpoch", "notBeforeUcTime", "label"},
	rootregistry.KindForceRemove:        {"id"},
	rootregistry.KindSetParameters:      {"version", "rootRound", "earlyEnd", "blockInterval", "t2"},
	rootregistry.KindSetStakeValues:     {"minimumBond", "votingLimit"},
}

// PoA ModuleAction actions, abi.encode(uint64 action, uint64 id).
const (
	ModuleActionAdmit       = 1
	ModuleActionRemove      = 2
	ModuleActionConfirmExit = 3
)

// QueueEnv is the VR state a queue-time check reads.
type QueueEnv struct {
	KnownRootEpoch uint64
	UCTime         uint64
	Pending        int      // changes not Active, Cancelled or Rejected
	PendingParams  int      // SetParameters among them
	ParamsVersion  uint32   // version of the timing record in force, 0 when the genesis has none
	PendingStakes  bool     // a SetStakeValues change is Queued, Scheduled or Bound
	BondUnit       *big.Int // stake behind one vote, nil or 0 when the stake values cannot change
	PendingForce   int      // ForceRemove changes Queued, Scheduled or Bound
	RemovalPending bool     // one of them has this payload, so it names the same member
	Committee      []uint64 // ids of the committee in force
	MaxGas         uint64   // the generation's fixed fee-profile fields
	SystemGas      uint64
}

// QueueCheck is the structural, state-light queue-time validation of design section 3.5.3: the payload bound and exact ABI shape for
// every kind, then the per-kind checks of the design. Code presence, the code hash and module metadata are VR's chain checks; a
// nonzero address and code hash for SetModule and SetGovernor are what "code present, the hash matches" needs of the payload. The only
// additions are FD-24 (a nonzero ruleId) and FD-25 (a readable AddPartition partition id). It returns nil or the refusal.
func QueueCheck(kind uint8, payload []byte, env QueueEnv) error {
	if kind == 0 || kind > rootregistry.KindSetStakeValues {
		return fmt.Errorf("%w: change kind %d", vrword.ErrUnknownKind, kind)
	}
	// The places of SetParameters stay free for it, so a full queue does not keep out a correction.
	taken, places := env.Pending-env.PendingParams, MaxPendingChanges-MaxPendingParameters
	if kind == rootregistry.KindSetParameters {
		taken, places = env.PendingParams, MaxPendingParameters
	}
	if taken >= places {
		return fmt.Errorf("TooManyPending")
	}
	v, err := rootregistry.DecodeChangePayload(kind, payload)
	if err != nil {
		return err
	}
	zeroAddr := [20]byte{}
	switch kind {
	case rootregistry.KindSetModule, rootregistry.KindSetGovernor:
		if v[0].([20]byte) == zeroAddr || v[1].(vrword.Word) == (vrword.Word{}) {
			return fmt.Errorf("%w: zero address or code hash", vrword.ErrRange)
		}
	case rootregistry.KindCommitteeLimits:
		l := CommitteeLimits{uint32(v[0].(uint64)), uint32(v[1].(uint64)), uint32(v[2].(uint64))}
		if !l.Valid() {
			return fmt.Errorf("%w: committee limits", vrword.ErrRange)
		}
	case rootregistry.KindFeeParams:
		f := FeeParams{BaseFeeFloor: v[0].(uint64), ChangeDenominator: v[1].(uint64), FeeCollector: v[2].([20]byte)}
		if err := ValidateProfile(env.MaxGas, env.SystemGas, f); err != nil {
			return err
		}
	case rootregistry.KindAddPartition:
		if _, err := rootregistry.ChangeScope(kind, payload); err != nil {
			return err // VR must read the partition id to defer a second addition of it (freeze decision FD-25)
		}
	case rootregistry.KindScheduleActivation:
		if v[0].(vrword.Word) == (vrword.Word{}) {
			return fmt.Errorf("%w: zero ruleId", vrword.ErrRange) // zero is the absent entry (freeze decision FD-24)
		}
		if v[2].(uint64) < env.KnownRootEpoch+3 || env.KnownRootEpoch > ^uint64(0)-3 {
			return fmt.Errorf("ScheduleTooEarly")
		}
		if env.UCTime > ^uint64(0)-DelaySeconds || v[3].(uint64) < env.UCTime+DelaySeconds {
			return fmt.Errorf("ScheduleTooSoon")
		}
	case rootregistry.KindForceRemove:
		id := v[0].(uint64)
		in := false
		for _, c := range env.Committee {
			in = in || c == id
		}
		if !in {
			return fmt.Errorf("NotInCommittee")
		}
		// An election binds every scheduled removal of a member it leaves out, and CheckRegistryChanges refuses a second one in a list.
		if env.RemovalPending {
			return fmt.Errorf("RemovalPending")
		}
		if env.PendingForce >= MaxPendingForce {
			return fmt.Errorf("TooManyForceRemoves")
		}
	case rootregistry.KindSetParameters:
		pace, err := certification.PaceOfMillis(v[1].(uint64), v[2].(uint64), v[3].(uint64), v[4].(uint64))
		if err == nil {
			err = pace.Check()
		}
		if v[0].(uint64) != ParametersVersion || err != nil {
			return fmt.Errorf("Timing")
		}
		if env.ParamsVersion == 0 {
			return fmt.Errorf("NoParameters")
		}
	case rootregistry.KindSetStakeValues:
		if env.BondUnit == nil || env.BondUnit.Sign() == 0 {
			return fmt.Errorf("NoStakeValues")
		}
		if !StakeValuesValid(v[0].(*big.Int), v[1].(*big.Int), env.BondUnit) {
			return fmt.Errorf("StakeValues")
		}
		// One at a time, so that nobody can put an earlier one in force after a later one.
		if env.PendingStakes {
			return fmt.Errorf("TooManyPending")
		}
	}
	return nil
}

// StakeValuesValid are the relations of the two stake values: whole votes, at least ten votes behind the minimum bond, a limit not below
// it, and a vote total of at most 65,536 with the largest committee, so that votes never need scaling.
func StakeValuesValid(minimum, limit, unit *big.Int) bool {
	whole := func(x *big.Int) bool { return new(big.Int).Mod(x, unit).Sign() == 0 }
	times := func(n int64) *big.Int { return new(big.Int).Mul(unit, big.NewInt(n)) }
	return whole(minimum) && whole(limit) && minimum.Cmp(times(10)) >= 0 && limit.Cmp(minimum) >= 0 &&
		limit.Cmp(times(65_536/16)) <= 0
}
