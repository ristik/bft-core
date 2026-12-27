package storage

import (
	"bytes"
	"errors"
	"math"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// Typed causes of a refused V3 freeze. Each is joined with ErrHandoffRecord, so a caller that only needs the family still matches it.
var (
	ErrFreezeV3Disabled    = errors.New("storage: V3 freeze rules are not enabled for this committee")
	ErrFreezeV3Body        = errors.New("storage: V3 freeze body is invalid or not the successor of this epoch")
	ErrFreezeV3Predecessor = errors.New("storage: V3 freeze body does not name this epoch as its predecessor")
	ErrFreezeV3Context     = errors.New("storage: V3 freeze candidate, parent or frozen identity does not match the record")
	ErrFreezeV3Binding     = errors.New("storage: V3 freeze candidate does not bind the successor committee")
	ErrFreezeV3Receipts    = errors.New("storage: V3 freeze readiness receipts are missing or invalid")
	ErrFreezeV3Quorum      = errors.New("storage: V3 freeze lacks the old committee's weighted quorum")
)

func freezeV3Refused(cause error, detail error) error {
	if detail != nil {
		return errors.Join(ErrHandoffRecord, cause, detail)
	}
	return errors.Join(ErrHandoffRecord, cause)
}

// freezeV3Version is the Freeze companion of a V3 (weighted, coupled) successor body. It carries what the V2 companion carries and
// the successor readiness receipts, so each voter checks them before the old committee's endorsement is accepted
// and the retained handoff evidence holds them for the activation.
const freezeV3Version = 3

// FreezeV3Authorization is the version-3 freeze companion. Preimage is the canonical evmassign.Candidate of a coupled change and is
// empty for a root-only V3 change, whose candidate is then the operator digest of the members.
type FreezeV3Authorization struct {
	_          struct{} `cbor:",toarray"`
	Version    uint64
	Body       []byte // canonical V3 body encoding
	Parent     []byte
	Candidate  []byte
	Preimage   []byte
	Receipts   []byte // canonical successor readiness receipts
	Signatures map[string]hex.Bytes
}

func (a FreezeV3Authorization) Bytes() ([]byte, error) { return types.Cbor.Marshal(a) }

// V3Body is what Freeze admission needs of a verified V3 body. The format lives in q3format, whose own tests build on this package, so
// the body is decoded and validated by the V3FreezeRules the consensus package injects and this package sees only these facts.
type V3Body struct {
	ID                 [32]byte
	Network, Epoch     uint64
	EarliestActivation uint64
	Members            []trust.RootMember
	StateSummary       []byte
	ChangeRecordHash   []byte
	PredecessorHash    []byte
	// Operator is the operator candidate digest of the body's members (evmroot.D4OperatorCandidateDigest): the candidate a root-only V3
	// body must commit (#1381 review).
	Operator [32]byte
}

// V3FreezeRules is the V3 rule set the old committee applies at Freeze.
type V3FreezeRules interface {
	// Derived reports whether the chain runs the rules of protocol revision 4 (q3format.ConfigRevisionDerived), from its genesis on.
	Derived() bool
	// VerifyBody decodes one canonical V3 body and validates it in full (tuple, weights, threshold, members).
	VerifyBody(raw []byte) (V3Body, error)
	// Prior is the predecessor hash a successor body of the epoch after (network, epoch) carries when that epoch's body has the given
	// version and identity.
	Prior(network, epoch, version uint64, identity []byte) ([]byte, error)
	// VerifyCandidate checks the successor the encoded body and the committed candidate describe together, in protocol revision 4
	// (q3format.SuccessorRoster). preimage is the canonical candidate, empty for a change of the root committee alone. Other revisions have no
	// such check.
	VerifyCandidate(body, preimage []byte, attempt uint64, candidate []byte) error
	// VerifyReceipts checks the canonical readiness set under the deployment's rule. The preimage binds the coupled roster.
	VerifyReceipts(body, preimage, receipts []byte, attempt uint64, candidate []byte) error
}

// ConfigureHandoffV3Authority makes the epoch of a verified V3 activation the old committee of a further handoff: its signature view
// is the history's exact-weight projection and its predecessor identity is the activation's body identity.
func (x *BlockStore) ConfigureHandoffV3Authority(tb *types.RootTrustBaseV1, bodyID []byte, rules V3FreezeRules) error {
	if x.profile != ProfileHandoff || tb == nil || tb.Epoch < 2 || len(bodyID) != 32 || rules == nil {
		return ErrHandoffRecord
	}
	raw, err := types.Cbor.Marshal(tb)
	if err != nil {
		return err
	}
	var owned types.RootTrustBaseV1
	if err := types.Cbor.Unmarshal(raw, &owned); err != nil {
		return err
	}
	x.controlMu.Lock()
	x.handoffAuth = &v1HandoffAuthority{trust: &owned, predecessor: bytes.Clone(bodyID), priorVersion: freezeV3Version, v3: rules}
	x.controlMu.Unlock()
	return nil
}

// EnableV3Freeze lets the configured genesis authority also verify V3 freezes: the first activation of a Q3 history, whose predecessor
// is the version-1 genesis body.
func (x *BlockStore) EnableV3Freeze(rules V3FreezeRules) error {
	a, ok := x.handoffAuth.(*v1HandoffAuthority)
	if !ok || rules == nil || a.priorVersion != 1 {
		return ErrHandoffRecord
	}
	a.v3 = rules
	return nil
}

// verifyFreezeV3 is VerifyFreeze for a version-3 companion: the successor, the frozen identity over the bound parent, and the old committee's
// endorsement of it.
func (a *v1HandoffAuthority) verifyFreezeV3(r handoffstate.OrderedHandoffRecord, proof FreezeCompanion) ([]byte, error) {
	body, err := a.verifySuccessorV3(r, proof)
	if err != nil {
		return nil, err
	}
	if len(proof.Parent) != 32 || bytes.Equal(proof.Parent, make([]byte, 32)) ||
		!bytes.Equal(r.FrozenID, handoffstate.D4FrozenID(r.NextBodyID, body.StateSummary, proof.Parent, proof.Candidate, r.Attempt, r.PredecessorBodyID)) {
		return nil, freezeV3Refused(ErrFreezeV3Context, nil)
	}
	message, err := EndorsementBytes(r)
	if err != nil {
		return nil, freezeV3Refused(ErrFreezeV3Quorum, err)
	}
	if err := a.verifyQuorum(message, proof.Signatures); err != nil {
		return nil, freezeV3Refused(ErrFreezeV3Quorum, err)
	}
	return bytes.Clone(proof.Parent), nil
}

// verifySuccessorV3 checks the successor a record names, at its Prepare (revision 4) and at its Freeze: the chain record <- body <- change-record
// hash <- candidate <- preimage under the weighted rules, and the readiness receipts its members have to give.
func (a *v1HandoffAuthority) verifySuccessorV3(r handoffstate.OrderedHandoffRecord, proof FreezeCompanion) (V3Body, error) {
	refuse := func(cause, detail error) (V3Body, error) { return V3Body{}, freezeV3Refused(cause, detail) }
	if a.v3 == nil {
		return refuse(ErrFreezeV3Disabled, nil)
	}
	if r.Epoch == math.MaxUint64 {
		return refuse(ErrFreezeV3Body, nil)
	}
	body, err := a.v3.VerifyBody(proof.Body)
	if err != nil {
		return refuse(ErrFreezeV3Body, err)
	}
	if body.Network != r.Network || body.Epoch != r.Epoch+1 || body.EarliestActivation == 0 || body.EarliestActivation > r.ActivationRound {
		return refuse(ErrFreezeV3Body, nil)
	}
	link, err := a.v3.Prior(r.Network, r.Epoch, a.priorVersion, a.predecessor)
	if err != nil || !bytes.Equal(body.PredecessorHash, link) {
		return refuse(ErrFreezeV3Predecessor, err)
	}
	if len(proof.Candidate) != 32 || !bytes.Equal(body.ID[:], r.NextBodyID) ||
		!bytes.Equal(body.ChangeRecordHash, handoffstate.D4CandidateContextHash(r.Network, r.PredecessorBodyID, r.Attempt, proof.Candidate, body.EarliestActivation)) {
		return refuse(ErrFreezeV3Context, nil)
	}
	if a.v3.Derived() && len(proof.Preimage) == 0 && !bytes.Equal(proof.Candidate, body.Operator[:]) {
		return refuse(ErrFreezeV3Binding, ErrRootOnlyCommitment)
	}
	if err := a.v3.VerifyCandidate(proof.Body, proof.Preimage, r.Attempt, proof.Candidate); err != nil {
		return refuse(ErrFreezeV3Binding, err)
	}
	exactRecovery := false
	if len(proof.Preimage) != 0 {
		ctx := assignment.BindingContext{Digest: proof.Candidate, ControlPartition: handoffstate.D4ControlPartition,
			PoPContext: assignment.PoPContext{Network: r.Network, Attempt: r.Attempt}, Rules: weightvalidation.EVMRules(weightvalidation.ModeWeighted),
			Derived: a.v3.Derived()}
		copy(ctx.Predecessor[:], r.PredecessorBodyID)
		ctx.SuccessorRoot = append(ctx.SuccessorRoot, body.Members...)
		cand, _, err := assignment.VerifyBinding(proof.Preimage, ctx)
		if err != nil {
			return refuse(ErrFreezeV3Binding, err)
		}
		// The exemption of an exact recovery K: the verified binding has already established the kind (no fresh proofs, the replaced
		// assignment, exactly the authorized K) and that the body names exactly its root members. Readiness is an accountable declaration,
		// not a safety input, and collecting a new all-member certificate would give the unavailable minority a veto, so a recovery carries
		// none; the lifecycle rules (incumbent, lineage, one-shot allowance) are checked at the same admission. A primary, or a companion
		// without a preimage, needs the full receipt set.
		exactRecovery = cand.Kind == assignment.KindRecovery
	}
	if exactRecovery {
		if len(proof.Receipts) != 0 {
			return refuse(ErrFreezeV3Receipts, errors.New("an exact recovery carries no readiness receipts"))
		}
	} else if err := a.v3.VerifyReceipts(proof.Body, proof.Preimage, proof.Receipts, r.Attempt, proof.Candidate); err != nil {
		return refuse(ErrFreezeV3Receipts, err)
	}
	return body, nil
}

// VerifyFreezeCompanion runs the configured handoff authority's Freeze verification over an ordered record and its companion, exactly as
// block admission does, and returns the frozen parent it vouches for. It changes nothing: it is how a leader or a test confirms a
// companion it built is one the old committee's rules accept.
func (x *BlockStore) VerifyFreezeCompanion(record handoffstate.OrderedHandoffRecord, companion []byte) ([]byte, error) {
	if x.handoffAuth == nil {
		return nil, ErrHandoffRecord
	}
	return x.handoffAuth.VerifyFreeze(record, companion)
}

func (a *v1HandoffAuthority) v3Rules() V3FreezeRules { return a.v3 }

// derivedRules reports whether the committee's chain runs the rules of protocol revision 4.
func derivedRules(a handoffAuthority) bool {
	v3 := v3RulesOf(a)
	return v3 != nil && v3.Derived()
}

// DerivedRules reports whether this store's chain runs the rules of protocol revision 4 (V3FreezeRules.Derived).
func (x *BlockStore) DerivedRules() bool {
	x.controlMu.RLock() // the epoch switch publishes the next authority while the registry's workers read
	defer x.controlMu.RUnlock()
	return derivedRules(x.handoffAuth)
}

// V3FreezeEnabled reports whether this store verifies V3 freeze handoff records (the genesis committee's authority with Q3 rules).
func (x *BlockStore) V3FreezeEnabled() bool {
	a, ok := x.handoffAuth.(*v1HandoffAuthority)
	return ok && a.v3 != nil
}
