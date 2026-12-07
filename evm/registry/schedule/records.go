package vrschedule

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The leader's handoff records of a planned certificate (stage 5 and 6): the Prepare at the quiet control state, the Freeze v5 at the
// prepared one, H at the endorsed one. The executor judges each exactly as it judges any other leader's.

// PreparePlan is a complete verified certificate of the current intent with the rule-support evidence its Freeze carries.
type PreparePlan struct {
	Intent      [32]byte
	Epoch       uint64
	Attempt     uint64
	Predecessor []byte
	Result      vrword.Word
	Body        q3format.BodyV3
	Certificate handoffview.ViewCertificate
	RuleSupport handoffview.RuleSupportEvidence
	readiness   *vradmit.VerifiedReadiness
	prepared    *prepareMaterial
	// ExpiresAtProgress is status metadata from the certified output.
	ExpiresAtProgress uint64
}

type prepareMaterial struct {
	parent, root [32]byte
	fresh        []rulesupport.SupportCommitment
	witness      []byte
}

// PreparedWitnessAt returns retained Prepare evidence only for the same certified EVM parent and state.
func (p PreparePlan) PreparedWitnessAt(parent, root [32]byte) []byte {
	if p.prepared == nil || p.prepared.parent != parent || p.prepared.root != root {
		return nil
	}
	return p.prepared.witness
}

// ErrRecord reports a record the plan cannot make at this control state.
var ErrRecord = errors.New("vrschedule: no handoff record for this control state")

// PrepareRecord is the Prepare of the plan at round: its body's identity and the activation round every root requires at that round, on a
// chain of protocol revision 4, using the supplied window. On a chain of an older tuple (the body carries the chain's tuple) it is the floor or the body's earliest
// activation, whichever is later, as that chain's proposers have always made it (#1511 final review B1).
func PrepareRecord(p PreparePlan, control *handoffstate.ControlState, round, window uint64) ([]byte, error) {
	if !p.Body.Config.Derived() {
		window = storage.PrepareFreezeLapseRounds
	}
	activation, ok := storage.PrepareActivationRoundForWindow(round, window)
	if ok && !p.Body.Config.Derived() {
		activation = max(activation, p.Body.EarliestActivation)
	}
	if control == nil || !ok || p.Body.EarliestActivation > activation {
		return nil, ErrRecord
	}
	id := p.Body.Identity()
	r := handoffstate.OrderedHandoffRecord{Network: control.Network, Epoch: control.Epoch, Attempt: p.Attempt, OrderedRound: round,
		ActivationRound: activation, PredecessorBodyID: bytes.Clone(p.Predecessor),
		NextBodyID: id[:], Kind: "prepare", FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	return r.Bytes(), nil
}

// companion is the Freeze v5 of the plan with the witness over VR at the EVM state it takes effect over.
func (p PreparePlan) companion(witness []byte) ([]byte, error) {
	return handoffview.FreezeV5{Candidate: p.Certificate.Assembly.Candidate, Certificate: p.Certificate, RuleSupport: p.RuleSupport, Witness: witness}.Encode()
}

// FreezeRecord is the Freeze of the prepared plan at round with its Freeze v5 companion (the certificate, the rule-support evidence and the
// witness over VR at the frozen parent).
func FreezeRecord(p PreparePlan, control *handoffstate.ControlState, round uint64, witness []byte) ([][]byte, error) {
	if control == nil || control.Phase != "prepared" || len(control.FrozenParent) != 32 {
		return nil, ErrRecord
	}
	previous, err := storage.DecodeOrderedHandoffRecord(control.RecordBytes)
	id := p.Body.Identity()
	if err != nil || previous.Attempt != p.Attempt || !bytes.Equal(previous.NextBodyID, id[:]) {
		return nil, ErrRecord
	}
	cd := sha256.Sum256(p.Certificate.Assembly.Candidate)
	r := previous
	r.Kind, r.OrderedRound, r.SuccessorTRHash = "freeze", round, make([]byte, 32)
	r.FrozenID = handoffstate.D4FrozenID(id[:], p.Body.StateSummary, control.FrozenParent, cd[:], p.Attempt, control.PredecessorBodyID)
	companion, err := p.companion(witness)
	if err != nil {
		return nil, err
	}
	return [][]byte{r.Bytes(), companion}, nil
}

// CommitRecord is H of the endorsed plan at round: the activation round no nearer than the margin, and the successor technical record the
// candidate's assignment derives over the frozen shard.
func CommitRecord(p PreparePlan, control *handoffstate.ControlState, round uint64, frozen *storage.ShardInfo, hash crypto.Hash) ([]byte, error) {
	if control == nil || control.Phase != "endorsed" || frozen == nil {
		return nil, ErrRecord
	}
	previous, err := storage.DecodeOrderedHandoffRecord(control.RecordBytes)
	id := p.Body.Identity()
	if err != nil || previous.Attempt != p.Attempt || !bytes.Equal(previous.NextBodyID, id[:]) {
		return nil, ErrRecord
	}
	activation, ok := storage.CommitActivationRound(previous.ActivationRound, round)
	if !ok {
		return nil, ErrRecord
	}
	tr, err := storage.AssignmentSuccessorTRHash(frozen, p.Certificate.Assembly.Candidate, activation, hash)
	if err != nil {
		return nil, err
	}
	r := previous
	r.Kind, r.OrderedRound, r.ActivationRound, r.SuccessorTRHash = "commit", round, activation, tr
	return r.Bytes(), nil
}

// VerifyPlan verifies a complete view certificate of the derived intent in full, exactly as Freeze validity will judge it (design section
// 5.3.5): the assembly is the intent's candidate with valid PoPs, signed by its view's assembler among the incumbents, the view is
// committed, and every successor's readiness is valid over the derived body and trust base. It returns the plan the leader orders.
func VerifyPlan(d Derived, incumbents map[string][]byte, committedView uint64, c handoffview.ViewCertificate) (PreparePlan, error) {
	return verifyPlan(d, incumbents, committedView, c, nil)
}

func verifyPlan(d Derived, incumbents map[string][]byte, committedView uint64, c handoffview.ViewCertificate,
	project func(q3format.BodyV3, q3format.ReceiptContext, []byte) (*q3format.ReadinessRoster, error)) (PreparePlan, error) {
	cand, err := vrhandoff.VerifyAssembly(d.Intent, c.Assembly)
	if err != nil {
		return PreparePlan{}, err
	}
	body, err := vrhandoff.DeriveBody(d.Intent, d.RootEpoch, sha256.Sum256(c.Assembly.Candidate), d.Body)
	if err != nil {
		return PreparePlan{}, err
	}
	_, tb, err := vrhandoff.TrustBase(d.Intent, d.RootEpoch)
	if err != nil {
		return PreparePlan{}, err
	}
	in := vradmit.CertificateInput{Certificate: c, IntentDigest: d.Digest, CommittedView: committedView, Incumbents: incumbents,
		CandidateBytes: c.Assembly.Candidate, Successors: cand.Identities, Body: body, Attempt: d.Intent.Attempt, TrustBaseBytes: tb}
	verified, err := verifyReadiness(in, project)
	if err != nil {
		return PreparePlan{}, err
	}
	return PreparePlan{Intent: d.Digest, Epoch: d.RootEpoch, Attempt: d.Intent.Attempt, Predecessor: bytes.Clone(d.Intent.PredecessorBodyID),
		Result: vrword.Word(cand.SourceRef), Body: body, Certificate: c, readiness: verified, ExpiresAtProgress: d.ExpiresAtProgress}, nil
}

func verifyReadiness(in vradmit.CertificateInput, project func(q3format.BodyV3, q3format.ReceiptContext, []byte) (*q3format.ReadinessRoster, error)) (*vradmit.VerifiedReadiness, error) {
	if project == nil {
		return nil, vradmit.VerifyCertificate(in)
	}
	ctx := q3format.ContextFor(in.Body, in.Attempt, sha256.Sum256(in.CandidateBytes))
	roster, err := project(in.Body, ctx, in.CandidateBytes)
	if err != nil {
		return nil, err
	}
	if roster == nil {
		return nil, q3format.ErrReadinessRoster
	}
	in.Roster = roster
	verified, err := vradmit.VerifyCertificateReadiness(in)
	return &verified, err
}

// ReasonOtherBody is the LeaderStep reason when the committed Prepare is of another attempt or body than the plan's.
const ReasonOtherBody = "another attempt or body is prepared"

// LeaderStep is what a leader orders for a plan over a parent block: the records (none when Reason says why not) and their kind.
type LeaderStep struct {
	Kind    string // "prepare", "freeze", "commit", or "" when nothing is ordered
	Records [][]byte
	Reason  string
}

// LeaderRecords is the leader's handoff record of a VR chain for a plan over the parent block (design 5.3.1 stages 5 and 6): the Prepare
// of the plan's attempt at a quiet control state whose stored backoff attempt is that one, then its Freeze v5 once the Prepare bound the
// frozen parent (the witness is read there), then H. A plan of another epoch, predecessor, attempt or body orders nothing (its intent
// died); a Prepare whose lapse has not cooled down orders nothing. The attempt and body are checked before the witness is read. A due
// rejection's priority over a Prepare is the caller's.
func LeaderRecords(p PreparePlan, parent *storage.ExecutedBlock, round uint64, evm types.PartitionShardID, witness func(p, root [32]byte) ([]byte, error),
	prepareWindow func(*storage.ExecutedBlock) (uint64, error), hash crypto.Hash) (LeaderStep, error) {
	if parent == nil || parent.ShardState.Control == nil {
		return LeaderStep{Reason: "no control state"}, nil
	}
	control := parent.ShardState.Control
	if p.Epoch != control.Epoch {
		return LeaderStep{Reason: "the plan is of another epoch (its intent died)"}, nil
	}
	lapsed := storage.PrepareLapsed(control, round)
	if lapsed && !storage.PrepareMayFollowLapse(control, round) {
		return LeaderStep{Reason: "a lapsed Prepare's cooldown"}, nil
	}
	id := p.Body.Identity()
	switch {
	case control.Phase == "idle" || control.Phase == "aborted" || lapsed:
		attempt, ok, err := rootregistry.PlannedAttempt(control, round)
		if err != nil {
			return LeaderStep{}, err
		}
		if !ok || attempt != p.Attempt {
			return LeaderStep{Reason: "the plan is of another attempt"}, nil
		}
		// the attempt must be the stored backoff identity: a Prepare in the block whose end opens its attempt is refused
		if s, err := rootregistry.DecodeRootState(control.VR); err != nil || s.Backoff.Epoch != control.Epoch || s.Backoff.Attempt != attempt {
			return LeaderStep{Reason: "the attempt is not opened yet"}, nil
		}
		var window uint64
		if p.Body.Config.Derived() {
			window, err = prepareWindow(parent)
			if err != nil {
				return LeaderStep{}, err
			}
		}
		raw, err := PrepareRecord(p, control, round, window)
		if err != nil {
			return LeaderStep{}, err
		}
		if !p.Body.Config.Derived() {
			return LeaderStep{Kind: "prepare", Records: [][]byte{raw}}, nil
		}
		// revision 4: the Prepare carries what its Freeze will carry, over the EVM state the parent block certified and the Prepare binds
		si := parent.ShardState.States[evm]
		if si == nil || si.IR == nil || len(si.IR.BlockHash) != 32 || len(si.IR.Hash) != 32 {
			return LeaderStep{Reason: "the EVM shard has no certified state"}, nil
		}
		w, err := witness([32]byte(si.IR.BlockHash), [32]byte(si.IR.Hash))
		if err != nil {
			return LeaderStep{}, fmt.Errorf("the Prepare witness at the certified EVM state: %w", err)
		}
		companion, err := p.companion(w)
		if err != nil {
			return LeaderStep{}, err
		}
		return LeaderStep{Kind: "prepare", Records: [][]byte{raw, companion}}, nil
	case control.Phase == "prepared", control.Phase == "endorsed":
		previous, err := storage.DecodeOrderedHandoffRecord(control.RecordBytes)
		if err != nil {
			return LeaderStep{}, err
		}
		if previous.Attempt != p.Attempt || !bytes.Equal(previous.NextBodyID, id[:]) {
			return LeaderStep{Reason: ReasonOtherBody}, nil
		}
		si := parent.ShardState.States[evm]
		if si == nil || si.IR == nil || len(control.FrozenParent) != 32 || !bytes.Equal(si.IR.BlockHash, control.FrozenParent) || len(si.IR.Hash) != 32 {
			return LeaderStep{Reason: "the EVM shard does not certify the frozen parent"}, nil
		}
		if control.Phase == "endorsed" {
			raw, err := CommitRecord(p, control, round, si, hash)
			if err != nil {
				return LeaderStep{}, err
			}
			return LeaderStep{Kind: "commit", Records: [][]byte{raw}}, nil
		}
		pHash, root := [32]byte(control.FrozenParent), [32]byte(si.IR.Hash)
		w := p.PreparedWitnessAt(pHash, root)
		if w == nil {
			w, err = witness(pHash, root)
			if err != nil {
				return LeaderStep{}, fmt.Errorf("the Freeze witness at the frozen parent: %w", err)
			}
		}
		records, err := FreezeRecord(p, control, round, w)
		if err != nil {
			return LeaderStep{}, err
		}
		return LeaderStep{Kind: "freeze", Records: records}, nil
	}
	return LeaderStep{Reason: "a handoff is in flight (" + control.Phase + ")"}, nil
}
