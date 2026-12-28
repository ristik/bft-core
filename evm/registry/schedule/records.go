package vrschedule

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The leader's handoff record of a planned certificate (stage 5): one Commit record with its companion. The executor judges it exactly as it
// judges any other leader's.

// PreparePlan is a complete verified certificate of the current intent with the rule-support evidence its companion carries.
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
	// ExpiresAtProgress is status metadata from the certified output.
	ExpiresAtProgress uint64
}

// ErrRecord reports a record the plan cannot make at this control state.
var ErrRecord = errors.New("vrschedule: no handoff record for this control state")

// companion is the Freeze v5 of the plan with the witness over VR at the EVM state it takes effect over.
func (p PreparePlan) companion(witness []byte) ([]byte, error) {
	return handoffview.FreezeV5{Candidate: p.Certificate.Assembly.Candidate, Certificate: p.Certificate, RuleSupport: p.RuleSupport, Witness: witness}.Encode()
}

// HandoffRecord is the record that orders the plan's whole handoff at round, over the EVM shard as the parent block certified it: the activation
// round every root requires at that round, the frozen commitment, and the technical record the candidate gives the successor's shard.
func HandoffRecord(p PreparePlan, control *handoffstate.ControlState, round uint64, evm *storage.ShardInfo, hash crypto.Hash) ([]byte, error) {
	activation, ok := storage.CommitActivationRound(p.Body.EarliestActivation, round)
	if control == nil || evm == nil || evm.IR == nil || !ok {
		return nil, ErrRecord
	}
	id, candidate := p.Body.Identity(), p.Certificate.Assembly.Candidate
	cd := sha256.Sum256(candidate)
	tr, err := storage.AssignmentSuccessorTRHash(evm, candidate, activation, hash)
	if err != nil {
		return nil, err
	}
	r := handoffstate.OrderedHandoffRecord{Network: control.Network, Epoch: control.Epoch, Attempt: p.Attempt, OrderedRound: round,
		ActivationRound: activation, PredecessorBodyID: bytes.Clone(p.Predecessor), NextBodyID: id[:], Kind: "commit",
		FrozenID:        handoffstate.D4FrozenID(id[:], p.Body.StateSummary, evm.IR.BlockHash, cd[:], p.Attempt, p.Predecessor),
		SuccessorTRHash: tr}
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

// LeaderStep is what a leader orders for a plan over a parent block: the record with its companion, or none when Reason says why not.
type LeaderStep struct {
	Records [][]byte
	Reason  string
}

// LeaderRecords is the leader's handoff record of a VR chain for a plan over the parent block (design 5.3.1 stage 5): one record orders the
// whole handoff at a quiet control state whose stored backoff attempt is the plan's, once the EVM shard's last certification is committed, at the
// latest by parentQC, the certificate the new block carries for its parent (its companion proves the result at that EVM state). A plan of another
// epoch or attempt orders nothing (its intent died); a Prepare of the operator whose lapse has not cooled down orders nothing. A due rejection's
// priority is the caller's.
func LeaderRecords(p PreparePlan, parent *storage.ExecutedBlock, parentQC *rctypes.QuorumCert, round uint64, evm types.PartitionShardID,
	witness func(p, root [32]byte) ([]byte, error), hash crypto.Hash) (LeaderStep, error) {
	if parent == nil || parent.ShardState.Control == nil {
		return LeaderStep{Reason: "no control state"}, nil
	}
	control := parent.ShardState.Control
	if p.Epoch != control.Epoch {
		return LeaderStep{Reason: "the plan is of another epoch (its intent died)"}, nil
	}
	// the state alone decides here: an operator's Prepare stays in the way until the plan's attempt has opened
	now := backoff.StateMoment(round)
	lapsed := storage.PrepareLapsed(control, now)
	if lapsed && !storage.PrepareMayFollowLapse(control, now) {
		return LeaderStep{Reason: "a lapsed Prepare's cooldown"}, nil
	}
	if control.Phase != "idle" && control.Phase != "aborted" && !lapsed {
		return LeaderStep{Reason: "a handoff is in flight (" + control.Phase + ")"}, nil
	}
	attempt, ok, err := rootregistry.PlannedAttempt(control, now)
	if err != nil {
		return LeaderStep{}, err
	}
	if !ok || attempt != p.Attempt {
		return LeaderStep{Reason: "the plan is of another attempt"}, nil
	}
	// the attempt must be the stored backoff identity: a handoff in the block whose end opens its attempt is refused
	if s, err := rootregistry.DecodeRootState(control.VR); err != nil || s.Backoff.Epoch != control.Epoch || s.Backoff.Attempt != attempt {
		return LeaderStep{Reason: "the attempt is not opened yet"}, nil
	}
	si := parent.ShardState.States[evm]
	if si == nil || si.IR == nil || len(si.IR.BlockHash) != 32 || len(si.IR.Hash) != 32 {
		return LeaderStep{Reason: "the EVM shard has no certified state"}, nil
	}
	if !si.Reference.Next(parentQC).Committed() {
		return LeaderStep{Reason: "the EVM shard's last certification is not committed yet"}, nil
	}
	w, err := witness([32]byte(si.IR.BlockHash), [32]byte(si.IR.Hash))
	if err != nil {
		return LeaderStep{}, fmt.Errorf("the proof of the result at the certified EVM state: %w", err)
	}
	companion, err := p.companion(w)
	if err != nil {
		return LeaderStep{}, err
	}
	raw, err := HandoffRecord(p, control, round, si, hash)
	if err != nil {
		return LeaderStep{}, err
	}
	return LeaderStep{Records: [][]byte{raw, companion}}, nil
}
