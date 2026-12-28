package storage

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	ErrHandoffRecord = errors.New("invalid root handoff record")
	// ErrNoHandoffCheckpoint is the ErrHandoffRecord of a root that has committed no handoff, or holds no checkpoint of it: nothing it stored is wrong.
	ErrNoHandoffCheckpoint = fmt.Errorf("%w: no committed checkpoint", ErrHandoffRecord)
	ErrAbortAfterH         = errors.New("root handoff Abort follows committed H")
	ErrHandoffSuffix       = errors.New("nonempty old-epoch handoff suffix")
	// ErrHandoffSuffixTime is a block after the final handoff record that does not keep its parent's time (protocol revision 4).
	ErrHandoffSuffixTime = errors.New("old-epoch handoff suffix changes the block time")
	// ErrEpochStartTime is a first block of a root epoch that is not later than the end of the epoch before it (protocol revision 4).
	ErrEpochStartTime = errors.New("the first block of the root epoch is not later than the previous epoch")
	ErrHandoffFrozen  = errors.New("EVM certification frozen by root handoff")
	// ErrFreezeBeforePrepare refuses a Freeze when no Prepare of this attempt is ordered: the root binds the frozen EVM parent at
	// the Prepare record, so the endorsements a Freeze carries can only follow it.
	ErrFreezeBeforePrepare = errors.New("root handoff Freeze without an ordered Prepare")
	// ErrFreezeParentUnbound refuses a Freeze whose frozen parent is not the parent the Prepare bound.
	ErrFreezeParentUnbound = errors.New("root handoff Freeze names a frozen parent other than the one bound at Prepare")
	// ErrActivationRound refuses a Prepare or a Commit of a chain of protocol revision 4 whose activation round is not the one its ordered
	// round determines (PrepareActivationRound, CommitActivationRound): neither record carries a signature besides its leader's, so nothing
	// in it may be that leader's choice. Older chains keep their floors (ErrPrepareActivationFloor).
	ErrActivationRound = errors.New("root handoff record names another activation round than its ordered round determines")
	// ErrPrepareActivationFloor refuses a Prepare of a chain before protocol revision 4 whose activation round leaves less than
	// PrepareActivationFloorRounds after it.
	ErrPrepareActivationFloor = errors.New("root handoff Prepare activation is closer than the endorsement window allows")
	// ErrPrepareNoEVMParent refuses a Prepare when the designated EVM shard has no certified input record to bind.
	ErrPrepareNoEVMParent = errors.New("root handoff Prepare without a certified EVM parent to bind")
	// ErrAssignmentAckPending refuses another handoff while the installed EVM
	// assignment has no certified acknowledgement, unless it supersedes that
	// assignment on the same frozen parent.
	// ErrNothingToSupersede is the acknowledged case of ErrSupersessionInvalid: the installed assignment already
	// has its certified acknowledgement, so there is no pending assignment to replace.
	ErrNothingToSupersede   = errors.New("EVM assignment already acknowledged: nothing to supersede")
	ErrSupersessionInvalid  = errors.New("EVM assignment supersession does not extend the committed unacknowledged chain")
	ErrAssignmentAckPending = errors.New("EVM assignment acknowledgement pending: only a supersession may follow")
	// ErrSupersessionChainTooLong refuses a supersession that would make the unacknowledged chain longer than
	// handoff.MaxSupersessionSpan: the whole chain is folded into one acknowledgement (and decoded by the engine) under that same
	// bound, so a longer chain admitted here could never be acknowledged.
	ErrSupersessionChainTooLong = errors.New("EVM assignment supersession would make the unacknowledged chain longer than the supersession span")
)

// ChainTooLongAdvice is what the operator is told when the unacknowledged chain is at its limit: only an acknowledged assignment resets
// it, and an unacknowledged one can only be superseded.
const ChainTooLongAdvice = "get the installed assignment acknowledged first (the EVM must certify its acknowledgement block) before proposing another change"

// CheckSupersessionChainLength is the one rule for how long the unacknowledged chain may get: committed is the number of committed,
// unacknowledged steps the new supersession would extend, and the chain after it (committed+1 steps) must not exceed
// handoff.MaxSupersessionSpan. Root block validation and the operator's planner both use it.
func CheckSupersessionChainLength(committed int) error {
	if committed < 0 || uint64(committed)+1 > handoff.MaxSupersessionSpan {
		return fmt.Errorf("%w: %d committed unacknowledged steps, the chain may not exceed %d; "+ChainTooLongAdvice, ErrSupersessionChainTooLong, committed, handoff.MaxSupersessionSpan)
	}
	return nil
}

type handoffAuthority interface {
	Predecessor() []byte
	VerifyFreeze(handoffstate.OrderedHandoffRecord, []byte) ([]byte, error)
	// VerifyPrepare checks the companion a Prepare carries in protocol revision 4, as far as it needs no block state.
	VerifyPrepare(handoffstate.OrderedHandoffRecord, []byte) error
	VerifyAbort(handoffstate.OrderedHandoffRecord, []byte) error
	// CurrentRoot is the old root committee, which a coupled candidate is checked against (no EVM-only change).
	CurrentRoot() []trust.RootMember
}

func recordNumber(v any) (uint64, bool) { n, ok := v.(uint64); return n, ok }
func recordBytes(v any) ([]byte, bool)  { b, ok := v.([]byte); return b, ok }

func decodeOrderedRecord(data []byte) (handoffstate.OrderedHandoffRecord, error) {
	var r handoffstate.OrderedHandoffRecord
	if len(data) == 0 || len(data) > 16*1024 {
		return r, ErrHandoffRecord
	}
	var fields []any
	if err := types.Cbor.Unmarshal(data, &fields); err != nil || len(fields) != 9 || fields[0] != "UNICITY_ORDERED_HANDOFF_RECORD" {
		return r, ErrHandoffRecord
	}
	version, ok := recordNumber(fields[1])
	if !ok || version != 1 {
		return r, ErrHandoffRecord
	}
	r.Network, ok = recordNumber(fields[2])
	if !ok {
		return r, ErrHandoffRecord
	}
	r.Epoch, ok = recordNumber(fields[3])
	if !ok {
		return r, ErrHandoffRecord
	}
	r.PredecessorBodyID, ok = recordBytes(fields[4])
	if !ok || len(r.PredecessorBodyID) != 32 {
		return r, ErrHandoffRecord
	}
	r.Attempt, ok = recordNumber(fields[5])
	if !ok {
		return r, ErrHandoffRecord
	}
	r.Kind, ok = fields[6].(string)
	if !ok {
		return r, ErrHandoffRecord
	}
	r.OrderedRound, ok = recordNumber(fields[7])
	if !ok || r.OrderedRound == 0 {
		return r, ErrHandoffRecord
	}
	payload, ok := fields[8].([]any)
	if !ok || len(payload) != 4 {
		return r, ErrHandoffRecord
	}
	r.FrozenID, ok = recordBytes(payload[0])
	if !ok || len(r.FrozenID) != 32 {
		return r, ErrHandoffRecord
	}
	r.NextBodyID, ok = recordBytes(payload[1])
	if !ok || len(r.NextBodyID) != 32 {
		return r, ErrHandoffRecord
	}
	r.ActivationRound, ok = recordNumber(payload[2])
	if !ok {
		return r, ErrHandoffRecord
	}
	r.SuccessorTRHash, ok = recordBytes(payload[3])
	if !ok || len(r.SuccessorTRHash) != 32 {
		return r, ErrHandoffRecord
	}
	if !bytes.Equal(data, r.Bytes()) {
		return r, ErrHandoffRecord
	}
	return r, nil
}

// DecodeOrderedHandoffRecord parses and checks the canonical ordered record.
func DecodeOrderedHandoffRecord(data []byte) (handoffstate.OrderedHandoffRecord, error) {
	return decodeOrderedRecord(data)
}

// PrepareFreezeLapseRounds and PrepareCooldownRounds are the legacy windows and
// the revision 4 minima. A revision 4 Prepare can set a longer window (and an
// equal cooldown) from the installed EVM cadence. The activation margin is the
// same after that window and after Commit, so either record can commit in time.
const (
	PrepareFreezeLapseRounds      = backoff.PrepareLapse
	PrepareCooldownRounds         = PrepareFreezeLapseRounds
	HandoffActivationMarginRounds = 8
	PrepareActivationFloorRounds  = PrepareFreezeLapseRounds + HandoffActivationMarginRounds
)

// requireActivationRound refuses a record whose activation round is not exactly the one that PrepareActivationRound or
// CommitActivationRound gives. It is a rule of protocol revision 4 only: a chain of an older tuple keeps the floors its binaries have always
// applied (prepareBelowActivationFloor, and a Commit's activation not before its Prepare's), so a later activation one of them ordered stays
// valid on replay and in a network that runs both binaries (#1511 final review B1).
func requireActivationRound(r handoffstate.OrderedHandoffRecord, want uint64, ok bool) error {
	if ok && r.ActivationRound == want {
		return nil
	}
	return errors.Join(ErrHandoffRecord, ErrActivationRound)
}

// prepareBelowActivationFloor is the activation floor of a Prepare on a chain before protocol revision 4: the wrapping comparison for a
// legacy attempt; checked arithmetic once the Freeze/Commit expiry rule is selected for this Prepare (bft-core#1398, astra r4).
func prepareBelowActivationFloor(r handoffstate.OrderedHandoffRecord, ruleSelected bool) bool {
	if !ruleSelected {
		return r.ActivationRound < r.OrderedRound+PrepareActivationFloorRounds
	}
	return r.ActivationRound-r.OrderedRound < PrepareActivationFloorRounds
}

// PrepareLapsed reports whether a prepared control state's freeze has lapsed in the block judged at m: no Freeze followed within the
// window, which ends once both its rounds, fixed at Prepare, and its certified seconds have passed. The rounds are the lower bound that no
// single leader's clock can shorten; the seconds keep three EVM blocks of time where rounds are short.
//
// A legacy attempt with no Freeze/Commit expiry budget keeps its original wrapping
// predicate (bft-core#1398). The fixed revision 4 activation check rules out a
// wrapping lapse for the default window. A scaled window uses checked subtraction.
func PrepareLapsed(c *handoffstate.ControlState, m backoff.Moment) bool {
	if c == nil || c.Phase != "prepared" || !prepareRoundsPassed(c, m.Round) {
		return false
	}
	return rootregistry.ControlOf(c).SecondsPassed(m, 1)
}

func prepareRoundsPassed(c *handoffstate.ControlState, round uint64) bool {
	if c.CommitDeadlineRounds == 0 && c.PrepareFreezeRounds == 0 {
		return round > c.OrderedRound+PrepareFreezeLapseRounds
	}
	return round > c.OrderedRound && round-c.OrderedRound > max(PrepareFreezeLapseRounds, c.PrepareFreezeRounds)
}

// PrepareMayFollowLapse reports whether a fresh Prepare (next attempt) may be ordered over a lapsed Prepare in this block.
func PrepareMayFollowLapse(c *handoffstate.ControlState, m backoff.Moment) bool {
	return PrepareDeadAfterCooldown(c, m)
}

// PrepareDeadAfterCooldown reports a prepared control state whose freeze lapsed and whose cooldown has passed in this block: the
// condition under which a fresh Prepare, or a RejectResult, may follow it. The distance is taken by subtraction, so it cannot wrap. It
// does not make a prepared state quiet for anything else.
func PrepareDeadAfterCooldown(c *handoffstate.ControlState, m backoff.Moment) bool {
	return c != nil && c.Phase == "prepared" && rootregistry.ControlOf(c).PrepareDeadAfterCooldown(m)
}

// applyHandoffRecordWithWindow is the control transition of one ordered record. The unacknowledged root-only step (ControlState.UnackedParent) is not
// the record's to change: it is set when a root-only handoff commits and cleared when the EVM certifies, both by the block executor, and
// every transition carries it.
func applyHandoffRecordWithWindow(previous *handoffstate.ControlState, data []byte, network, epoch uint64, now backoff.Moment, authority handoffAuthority, companion []byte, prepareWindow func() (uint64, error)) (*handoffstate.ControlState, error) {
	next, err := applyHandoffRecordStep(previous, data, network, epoch, now, authority, companion, prepareWindow)
	if err == nil && next != nil && previous != nil && next != previous {
		next.UnackedParent = bytes.Clone(previous.UnackedParent)
	}
	return next, err
}

func applyHandoffRecordStep(previous *handoffstate.ControlState, data []byte, network, epoch uint64, now backoff.Moment, authority handoffAuthority, companion []byte, prepareWindow func() (uint64, error)) (*handoffstate.ControlState, error) {
	if previous == nil {
		return nil, ErrNetworkProfile
	}
	round := now.Round
	r, err := decodeOrderedRecord(data)
	if err != nil {
		return nil, err
	}
	if r.Network != network || r.Epoch != epoch || r.OrderedRound != round || previous.Network != network || previous.Epoch != epoch {
		return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the record's network, epoch or ordered round is not this block's")
	}
	if previous.Phase == "committed" && r.Kind == "abort" {
		return nil, errors.Join(ErrHandoffRecord, ErrAbortAfterH)
	}
	if authority == nil {
		return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "no handoff authority")
	}
	if !bytes.Equal(r.PredecessorBodyID, authority.Predecessor()) {
		return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the record's predecessor body is not the root's current body")
	}
	if previous.Phase == "committed" {
		return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the epoch change is already committed")
	}
	expired := EndorsedHandoffExpired(previous, round)
	if expired {
		want, proof, err := HandoffExpiryAbort(previous, round)
		if err != nil || !bytes.Equal(data, want) || !bytes.Equal(companion, proof) {
			return nil, errors.Join(ErrHandoffRecord, ErrHandoffExpiryRequired, err)
		}
	}
	// A Prepare whose freeze lapsed is dead (the EVM certifies again); a fresh Prepare may follow it, with the next attempt number,
	// once the cooldown has passed. A Freeze for the lapsed attempt is refused below.
	lapsed := PrepareLapsed(previous, now)
	if lapsed && r.Kind == "prepare" && !PrepareMayFollowLapse(previous, now) {
		return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "a Prepare may not follow a lapsed one before the cooldown has passed")
	}
	if (previous.Phase == "idle" || previous.Phase == "aborted") && r.Kind == "freeze" {
		return nil, errors.Join(ErrHandoffRecord, ErrFreezeBeforePrepare)
	}
	// on a registry chain a Commit with its companion opens the attempt and ends it in one block
	registry := r.Kind == "commit" && len(companion) != 0
	if previous.Phase == "idle" || previous.Phase == "aborted" || (lapsed && (r.Kind == "prepare" || registry)) {
		if r.Kind != "prepare" && !registry {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "only a Prepare may open an attempt (got "+r.Kind+")")
		}
		if previous.ProtectedBlocks != 0 {
			return nil, errors.Join(ErrHandoffRecord, ErrHandoffProtected)
		}
		derived := derivedRules(authority)
		if !derived && !registry && len(companion) != 0 {
			return nil, fmt.Errorf("%w: %w: %s", ErrHandoffRecord, ErrPrepareCompanion, "a Prepare carries no companion")
		}
		if (previous.Phase == "idle" && r.Attempt != 0) ||
			(previous.Phase != "idle" && (previous.Attempt == ^uint64(0) || r.Attempt != previous.Attempt+1)) {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, fmt.Sprintf("the record's attempt %d does not follow the previous attempt %d from phase %s", r.Attempt, previous.Attempt, previous.Phase))
		}
		if bytes.Equal(r.NextBodyID, make([]byte, 32)) {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the record names no next body")
		}
		if registry {
			next, err := applyRegistryHandoff(previous, r, data, round, authority, companion)
			if err != nil {
				return nil, errors.Join(ErrRegistryHandoff, err)
			}
			return next, nil
		}
		var scaledWindow uint64
		if derived {
			window, err := prepareWindow()
			if err != nil {
				return nil, errors.Join(ErrHandoffRecord, err)
			}
			if window > PrepareFreezeLapseRounds {
				scaledWindow = window
			}
			want, ok := PrepareActivationRoundForWindow(round, window)
			if err := requireActivationRound(r, want, ok); err != nil {
				return nil, err
			}
			if err := authority.VerifyPrepare(r, companion); err != nil {
				return nil, errors.Join(ErrHandoffRecord, ErrPrepareSuccessor, err)
			}
		} else if r.ActivationRound < r.OrderedRound {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the Prepare's activation round is below its ordered round")
		}
		// the rule selection comes first: it decides which floor arithmetic applies (and is carried in the control state for replay)
		budget, err := commitDeadlineAtPrepare(previous)
		if err != nil {
			return nil, errors.Join(ErrHandoffRecord, err)
		}
		if !derived && prepareBelowActivationFloor(r, budget != 0) {
			return nil, errors.Join(ErrHandoffRecord, ErrPrepareActivationFloor)
		}
		return &handoffstate.ControlState{Network: network, Epoch: epoch, PredecessorBodyID: bytes.Clone(r.PredecessorBodyID), Attempt: r.Attempt, Phase: "prepared", OrderedRound: round, RecordBytes: bytes.Clone(data), PreviousDigest: previous.Digest(), CommitDeadlineRounds: budget, PrepareFreezeRounds: scaledWindow}, nil
	}
	if !bytes.Equal(r.PredecessorBodyID, previous.PredecessorBodyID) || r.Attempt != previous.Attempt {
		return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the record is not of the open attempt")
	}
	old, err := decodeOrderedRecord(previous.RecordBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: previous record: %v", ErrHandoffRecord, err)
	}
	phase := ""
	frozenParent := bytes.Clone(previous.FrozenParent)
	var budget, expiry, protected uint64
	switch r.Kind {
	case "freeze":
		if previous.Phase != "prepared" || lapsed || !bytes.Equal(r.NextBodyID, old.NextBodyID) || bytes.Equal(r.FrozenID, make([]byte, 32)) || r.ActivationRound != old.ActivationRound {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, fmt.Sprintf("the Freeze does not match its Prepare (phase %s, lapsed %t)", previous.Phase, lapsed))
		}
		budget = previous.CommitDeadlineRounds
		if budget != 0 {
			if expiry, err = commitExpiryRound(round, budget); err != nil {
				return nil, errors.Join(ErrHandoffRecord, err)
			}
		}
		frozenParent, err = authority.VerifyFreeze(r, companion)
		if err != nil {
			return nil, errors.Join(ErrHandoffRecord, err)
		}
		if len(frozenParent) != 32 {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, "the Freeze names no frozen parent")
		}
		// The frozen parent is the one the root bound when it ordered the Prepare, not one the operator or the endorsers chose.
		if !bytes.Equal(frozenParent, previous.FrozenParent) {
			return nil, errors.Join(ErrHandoffRecord, ErrFreezeParentUnbound)
		}
		phase = "endorsed"
	case "commit":
		if len(companion) != 0 || previous.Phase != "endorsed" || len(frozenParent) != 32 || !r.Valid() || !bytes.Equal(r.FrozenID, old.FrozenID) || !bytes.Equal(r.NextBodyID, old.NextBodyID) || bytes.Equal(r.SuccessorTRHash, make([]byte, 32)) {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, fmt.Sprintf("the Commit does not match its Freeze (phase %s)", previous.Phase))
		}
		if derivedRules(authority) {
			want, ok := CommitActivationRound(old.ActivationRound, round)
			if err := requireActivationRound(r, want, ok); err != nil {
				return nil, err
			}
		} else if r.ActivationRound < old.ActivationRound {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, fmt.Sprintf("the Commit does not match its Freeze (phase %s)", previous.Phase))
		}
		phase = "committed"
		budget, expiry = previous.CommitDeadlineRounds, previous.CommitExpiryRound
	case "abort":
		if previous.Phase != "prepared" && previous.Phase != "endorsed" ||
			!bytes.Equal(r.NextBodyID, old.NextBodyID) || r.ActivationRound != old.ActivationRound {
			return nil, fmt.Errorf("%w: %s", ErrHandoffRecord, fmt.Sprintf("the Abort does not match its Prepare (phase %s)", previous.Phase))
		}
		if !expired {
			if err := authority.VerifyAbort(r, companion); err != nil {
				return nil, errors.Join(ErrHandoffRecord, err)
			}
		}
		if previous.Phase == "endorsed" && previous.CommitDeadlineRounds != 0 {
			budget, expiry = previous.CommitDeadlineRounds, previous.CommitExpiryRound
			protected = protectedHandoffBlocks
		}
		phase = "aborted"
	default:
		return nil, fmt.Errorf("%w: a %s record cannot follow phase %s", ErrHandoffRecord, r.Kind, previous.Phase)
	}
	return &handoffstate.ControlState{Network: network, Epoch: epoch, PredecessorBodyID: bytes.Clone(r.PredecessorBodyID), Attempt: r.Attempt, Phase: phase,
		OrderedRound: round, RecordBytes: bytes.Clone(data), PreviousDigest: previous.Digest(), FrozenParent: frozenParent,
		CommitDeadlineRounds: budget, CommitExpiryRound: expiry, ProtectedBlocks: protected}, nil
}

// PrepareActivationRound is the activation round of a Prepare ordered at `round`. The successor body is not known when the Prepare is
// executed, so it has no say here: its earliest activation is checked against this round at the Freeze. An honest plan's is always earlier,
// because it is 16 rounds after a round that was committed before the Prepare. ok is false when the round is so large that it would overflow.
func PrepareActivationRound(round uint64) (activation uint64, ok bool) {
	return PrepareActivationRoundForWindow(round, PrepareFreezeLapseRounds)
}

// PrepareActivationRoundForWindow is the revision 4 Prepare activation round for the installed window.
func PrepareActivationRoundForWindow(round, window uint64) (activation uint64, ok bool) {
	if window < PrepareFreezeLapseRounds || window > MaxPrepareFreezeRounds {
		return 0, false
	}
	floor := window + HandoffActivationMarginRounds
	if round > ^uint64(0)-floor {
		return 0, false
	}
	return round + floor, true
}

// CommitActivationRound is the activation round of a Commit ordered at `round` for a handoff whose Prepare named `previous`: the
// Prepare's, unless that is nearer than HandoffActivationMarginRounds after the Commit, in which case the margin. ok is false when the
// round is so large that the margin would overflow.
func CommitActivationRound(previous, round uint64) (activation uint64, ok bool) {
	if round > ^uint64(0)-HandoffActivationMarginRounds {
		return 0, false
	}
	return max(previous, round+HandoffActivationMarginRounds), true
}
