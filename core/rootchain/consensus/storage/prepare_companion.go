package storage

import (
	"bytes"
	"errors"
	"fmt"

	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A Prepare pauses the EVM shard. In protocol revision 4 it therefore carries the whole successor it is ordered for, and every voter checks the
// successor before the pause: a leader can't pause the shard for a successor that the Freeze or the installation would refuse.
//
// The bytes are part of the block, as a Freeze's are. So there is nothing to fetch, and the block is judged the same way by every voter and on
// every replay. The Prepare binds the EVM state that its parent block certified, and the shard stays at that state until the Freeze. So the Freeze
// checks the same successor over the same EVM state again, together with what exists only then (the old committee's endorsements).

const (
	prepareDomain  = "UNICITY_HANDOFF_PREPARE"
	prepareVersion = 1
)

var (
	// ErrPrepareCompanion refuses a Prepare without the companion that its protocol revision requires, or with one that it doesn't have.
	ErrPrepareCompanion = errors.New("storage: the Prepare's companion is missing, malformed or not allowed")
	// ErrPrepareSuccessor refuses a Prepare whose successor can't take over from the block's parent state.
	ErrPrepareSuccessor = errors.New("storage: the Prepare names a successor that can't be installed")
)

// PrepareAuthorization is the companion of an operator's Prepare: the plan as its members declared themselves ready for it. Preimage is empty for a
// change of the root committee alone, and Receipts for an exact recovery. A registry chain's Prepare carries its Freeze v5 companion instead.
type PrepareAuthorization struct {
	_         struct{} `cbor:",toarray"`
	Domain    string
	Version   uint64
	Body      []byte // canonical V3 body encoding
	Candidate []byte // the digest the body commits to
	Preimage  []byte
	Receipts  []byte
}

// PrepareCompanion encodes the companion of an operator's Prepare.
func PrepareCompanion(body, candidate, preimage, receipts []byte) ([]byte, error) {
	raw, err := types.Cbor.Marshal(PrepareAuthorization{Domain: prepareDomain, Version: prepareVersion, Body: body, Candidate: candidate,
		Preimage: preimage, Receipts: receipts})
	if err != nil {
		return nil, err
	}
	if _, err := parsePrepareCompanion(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// parsePrepareCompanion accepts exactly one encoding.
func parsePrepareCompanion(raw []byte) (PrepareAuthorization, error) {
	var out PrepareAuthorization
	if !validFreezeCompanionSize(len(raw)) {
		return out, fmt.Errorf("%w: %d bytes", ErrPrepareCompanion, len(raw))
	}
	if err := types.Cbor.Unmarshal(raw, &out); err != nil {
		return out, errors.Join(ErrPrepareCompanion, err)
	}
	if out.Domain != prepareDomain || out.Version != prepareVersion || len(out.Body) == 0 || len(out.Candidate) != 32 ||
		len(out.Preimage) == 0 && len(out.Receipts) == 0 {
		return out, ErrPrepareCompanion
	}
	if canonical, err := types.Cbor.Marshal(out); err != nil || !bytes.Equal(canonical, raw) {
		return out, fmt.Errorf("%w: not the canonical encoding", ErrPrepareCompanion)
	}
	return out, nil
}

// freezeCompanion is the plan as the state rules of a Freeze read it.
func (p PrepareAuthorization) freezeCompanion() FreezeCompanion {
	return FreezeCompanion{Version: freezeV3Version, Body: p.Body, Candidate: p.Candidate, Preimage: p.Preimage, Receipts: p.Receipts}
}

// VerifyPrepare checks everything about an operator's successor that needs no block state: the rules of its V3 Freeze without the frozen parent and
// the endorsements, which a Prepare can't have yet.
func (a *v1HandoffAuthority) VerifyPrepare(r handoffstate.OrderedHandoffRecord, companion []byte) error {
	p, err := parsePrepareCompanion(companion)
	if err != nil {
		return err
	}
	if _, err := a.verifySuccessorV3(r, p.freezeCompanion()); err != nil {
		return errors.Join(ErrPrepareSuccessor, err)
	}
	return nil
}

// VerifyPrepare of a registry chain takes the same two companions as its VerifyFreeze: the Freeze v5 over the EVM state the Prepare binds, and an
// operator's exact recovery.
func (a *vrFreezeAuthority) VerifyPrepare(r handoffstate.OrderedHandoffRecord, companion []byte) error {
	if !validFreezeCompanionSize(len(companion)) {
		return fmt.Errorf("%w: %d bytes", ErrPrepareCompanion, len(companion))
	}
	if fv, err := handoffview.DecodeFreezeV5(companion); err == nil {
		return a.deriveV5(r, fv)
	}
	p, err := parsePrepareCompanion(companion)
	if err != nil {
		return err
	}
	if c, err := assignment.DecodeCandidate(p.Preimage); err != nil || c.Kind != assignment.KindRecovery {
		return fmt.Errorf("%w: an operator's Prepare on a VR chain is an exact recovery only", ErrVRFreeze)
	}
	return a.handoffAuthority.VerifyPrepare(r, companion)
}
