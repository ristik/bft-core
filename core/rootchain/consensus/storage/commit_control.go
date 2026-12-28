package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
)

// commitCarry is what the block executor carries from the endorsed state into the committed one beyond the record transition: on revision 4
// the endorsed Freeze companion hash, which the history requires of a committed control (q3format requireFreezeCompanionHash). Nothing else of
// the endorsed state survives the Commit. In particular the endorsed CandidateDigest does not: it is the endorsed state's alone (#1381), and the
// committed record's FrozenID and the successor body's change-record hash bind the candidate from there on.
func commitCarry(endorsed, committed *handoffstate.ControlState, derived bool) error {
	if !derived {
		return nil
	}
	if len(endorsed.FreezeCompanionHash) != sha256.Size {
		return ErrHandoffRecord
	}
	committed.FreezeCompanionHash = bytes.Clone(endorsed.FreezeCompanionHash)
	return nil
}

// CommittedHandoffControl is the control state the block executor derives when it executes the Commit record commit over the endorsed state:
// the record transition (applyHandoffRecordWithWindow) and the committed-phase carry (commitCarry). derived says that the chain runs the rules of
// protocol revision 4 (V3FreezeRules.Derived). The executor writes some fields of every block's control on top (Pos, VR, and the UnackedParent of a root-only H); the caller supplies
// those. Test fixtures build committed checkpoints with this, so that they never hold a field the executor does not write.
func CommittedHandoffControl(endorsed *handoffstate.ControlState, commit []byte, derived bool) (*handoffstate.ControlState, error) {
	if endorsed == nil || endorsed.Phase != "endorsed" {
		return nil, fmt.Errorf("%w: a Commit follows an endorsed state", ErrHandoffRecord)
	}
	r, err := decodeOrderedRecord(commit)
	if err != nil {
		return nil, err
	}
	if r.Kind != "commit" {
		return nil, fmt.Errorf("%w: not a Commit", ErrHandoffRecord)
	}
	authority := commitAuthority{predecessor: endorsed.PredecessorBodyID, rules: commitRules{derived: derived}}
	committed, err := applyHandoffRecordWithWindow(endorsed, commit, endorsed.Network, endorsed.Epoch, backoff.Moment{Round: r.OrderedRound}, authority, nil, nil)
	if err != nil {
		return nil, err
	}
	if err := commitCarry(endorsed, committed, derivedRules(authority)); err != nil {
		return nil, err
	}
	return committed, nil
}

// commitRules answers only what the transition of a Commit asks of the rules: whether they are revision 4's. The Commit's transition calls no
// other method (they belong to Prepare and Freeze), and one would panic on the nil embedded interface.
type commitRules struct {
	V3FreezeRules
	derived bool
}

func (r commitRules) Derived() bool { return r.derived }

// commitAuthority is the handoff authority of a Commit alone: the transition of a Commit asks only for the predecessor and the rules.
type commitAuthority struct {
	predecessor []byte
	rules       V3FreezeRules
}

var errCommitOnly = errors.New("the authority of a Commit verifies no other record")

func (a commitAuthority) Predecessor() []byte { return a.predecessor }
func (a commitAuthority) VerifyFreeze(handoffstate.OrderedHandoffRecord, []byte) ([]byte, error) {
	return nil, errCommitOnly
}
func (a commitAuthority) VerifyPrepare(handoffstate.OrderedHandoffRecord, []byte) error {
	return errCommitOnly
}
func (a commitAuthority) VerifyAbort(handoffstate.OrderedHandoffRecord, []byte) error {
	return errCommitOnly
}
func (a commitAuthority) CurrentRoot() []trust.RootMember { return nil }
func (a commitAuthority) v3Rules() V3FreezeRules          { return a.rules }
