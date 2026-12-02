package storage

import (
	"errors"
	"math"
	"math/bits"

	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	ErrHandoffExpiryRequired = errors.New("expired endorsed handoff requires its expiry Abort")
	ErrHandoffExpiryRound    = errors.New("handoff expiry leaves no representable consecutive child")
	ErrHandoffProtected      = errors.New("Prepare is blocked by the protected ordinary blocks")
	ErrHandoffExpiryTrial    = errors.New("mandatory expiry Abort failed proposal construction or trial")
)

const protectedHandoffBlocks = 2

func commitDeadlineAtPrepare(parent *handoffstate.ControlState) (uint64, error) {
	schedule, err := controlSchedule(parent)
	if err != nil {
		return 0, err
	}
	if rules.RuleRequired(rules.Effective(schedule), vrschema.RuleID(vrrules.FreezeCommitExpiryRule), parent.Epoch) {
		return vrrules.FreezeCommitExpiryRounds, nil
	}
	return 0, nil
}

func commitExpiryRound(freeze, budget uint64) (uint64, error) {
	last, carry := bits.Add64(freeze, budget, 0)
	if carry != 0 || last >= math.MaxUint64-1 {
		return 0, ErrHandoffExpiryRound
	}
	return last + 1, nil
}

// EndorsedHandoffExpired reports whether an extension of this parent must terminate its Freeze.
// An in-time H and its old-epoch suffix use the committed phase and never expire.
func EndorsedHandoffExpired(parent *handoffstate.ControlState, round uint64) bool {
	return parent != nil && parent.Phase == "endorsed" && parent.CommitExpiryRound != 0 && round >= parent.CommitExpiryRound
}

// HandoffExpiryAbort builds the unique expiry record and companion for this branch.
// The companion commits the Freeze's exact record ID, including its FrozenID.
func HandoffExpiryAbort(parent *handoffstate.ControlState, round uint64) (record, companion []byte, err error) {
	if !EndorsedHandoffExpired(parent, round) {
		return nil, nil, ErrHandoffExpiryRequired
	}
	freeze, err := decodeOrderedRecord(parent.RecordBytes)
	if err != nil || freeze.Kind != "freeze" {
		return nil, nil, ErrHandoffRecord
	}
	companion, err = types.Cbor.Marshal([]any{"UNICITY_HANDOFF_EXPIRY_ABORT", uint64(1), freeze.ID()})
	if err != nil {
		return nil, nil, err
	}
	freeze.Kind, freeze.OrderedRound = "abort", round
	freeze.SuccessorTRHash = make([]byte, 32)
	return freeze.Bytes(), companion, nil
}

func validateHandoffDeadline(c *handoffstate.ControlState) error {
	if c.ProtectedBlocks > protectedHandoffBlocks || c.ProtectedBlocks != 0 && c.Phase != "aborted" {
		return ErrControlCheckpoint
	}
	if c.CommitDeadlineRounds == 0 {
		if c.CommitExpiryRound != 0 {
			return ErrControlCheckpoint
		}
		return nil
	}
	if c.CommitDeadlineRounds != vrrules.FreezeCommitExpiryRounds {
		return ErrControlCheckpoint
	}
	switch c.Phase {
	case "prepared":
		if c.CommitExpiryRound == 0 {
			return nil
		}
	case "endorsed":
		expiry, err := commitExpiryRound(c.OrderedRound, c.CommitDeadlineRounds)
		if err == nil && c.CommitExpiryRound == expiry {
			return nil
		}
	case "committed", "aborted":
		if len(c.RecordBytes) != 0 && c.CommitExpiryRound > c.CommitDeadlineRounds+1 && c.CommitExpiryRound < math.MaxUint64 &&
			(c.Phase == "aborted" || c.OrderedRound < c.CommitExpiryRound) {
			return nil
		}
	}
	return ErrControlCheckpoint
}

// HandoffTerminalOutcome identifies the ordered decision in authenticated control state.
func HandoffTerminalOutcome(c *handoffstate.ControlState) string {
	switch c.Phase {
	case "committed":
		return "commit"
	case "aborted":
		if c.CommitExpiryRound != 0 && c.OrderedRound >= c.CommitExpiryRound {
			return "expiry_abort"
		}
		if len(c.RecordBytes) != 0 {
			return "signed_abort"
		}
		return "reject_result"
	default:
		return ""
	}
}
