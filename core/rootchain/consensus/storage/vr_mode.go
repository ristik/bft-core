package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"

	"github.com/unicitynetwork/bft-go-base/types"
)

// Validator-registry (VR) mode of the block executor (VT-05a part 2, ristik/bft-core#1145; design sections 4, 5 and 8). A chain is in VR
// mode exactly when its control state carries the VR root state (handoffstate.ControlState.VR, from genesis): the mode switch is the pointer
// the generation pins, never a flag of the running root. A chain without it (P85) executes exactly as before.
//
// In VR mode:
//   - the root controls are UNICITY_VR_CONTROL ops 1 to 5 (P85 controls are refused, and VR controls on a P85 chain);
//   - a primary Freeze carries the Freeze v5 companion and is admitted by vradmit.VerifyRegistryOutput over the VR witness at the frozen
//     parent, with the shard acknowledgement gate; a recovery Freeze is the exact-recovery V3 companion, as before; Freeze v4, legacy
//     and root-only companions are refused;
//   - the acknowledgement projects Ack/RecoveryAck and the Boundary, a RejectResult v2 OutputRejected and SessionClosed, a HolderRetirement
//     v2 the holder-scoped record;
//   - the closure duty is always on;
//   - the backoff state machine (section 5.5) runs on every committed block: PR at a Prepare, FZ at a primary Freeze, HV at a HandoffView,
//     and the Open step at the end of the block.

var (
	// ErrVRMode reports a block that mixes the modes: a P85 control or companion on a VR chain, a VR control on a P85 chain, or a VR chain
	// without the services that judge it.
	ErrVRMode = errors.New("validator-registry mode")
	// ErrVRControlRefused reports a VR-mode control that fails verification.
	ErrVRControlRefused = errors.New("VR root control refused")
	// ErrVRFreeze reports a Freeze a VR chain refuses: a companion other than Freeze v5 or an exact-recovery V3 one, or a Freeze v5 whose
	// derived intent, body or frozen commitment does not match the record.
	ErrVRFreeze = errors.New("VR Freeze refused")
	// ErrVRUnavailable reports a judgment whose committed-history input (the derivable intent, the committed schedule) is not available
	// at this root: unavailable, never false, so the block cannot be voted until it is.
	ErrVRUnavailable = errors.New("VR input unavailable")
)

// VRFreezeFacts are the root facts for one candidate and certified parent.
type VRFreezeFacts struct {
	Deployment       rootregistry.Deployment
	Acknowledged     vrword.Word
	CustodyIncumbent func() (vrword.Word, error)
	Resolved         bool
	Verify           assignment.VerifyContext
	Lifecycle        assignment.LifecycleContext
	Fold             rootregistry.FoldInput
	Acked            map[rootregistry.ShardKey]bool
	EVMAcked         bool
	PrepareUCTime    uint64
	Support          rulesupport.SupportTable
	Intent           VRIntent
	CommittedView    uint64
	Incumbents       map[string][]byte
	Readiness        *q3format.ReadinessRoster
}

// VerifiedVRFreeze contains the stage and retention data the root applies after
// verifying the candidate's supersession and running the local Freeze transition.
type VerifiedVRFreeze struct {
	Supersedes        *assignment.Supersession
	Result            vrword.Word
	RejectedBitmap    uint16
	Support, KSupport rulesupport.SupportTable
	Schedule          []rules.Activation
	StageError        error
	Receipts, V5      []byte
	RetentionError    error
}

// VRStateAuthority verifies registry witnesses against the EVM state root certified by the parent.
type VRStateAuthority interface {
	// VerifyOutput verifies the Freeze v5 witness at the frozen parent and admits the candidate over the certified root facts.
	VerifyOutput(freeze handoffview.FreezeV5, stateRoot [32]byte, evmAcked bool, parent func(vrword.Word) (VRFreezeFacts, error)) (VerifiedVRFreeze, error)
	// VerifyReject checks the witness and the claimed reason over the same parent and acknowledged committee.
	VerifyReject(witness []byte, stateRoot [32]byte, context VRRejectContext, committee func() ([]assignment.Identity, []assignment.Identity, error)) (expiresAtProgress uint64, err error)
	// VerifyRetirement is the three-account HolderRetirement witness; blockProgress and inFlight are the carrying block's root facts.
	VerifyRetirement(witness []byte, stateRoot [32]byte, h recordcodec.HolderRetirement, blockProgress uint64, inFlight bool) (maxLiabilityAnchor uint64, err error)
}

// VRRejectContext holds the committed facts needed to judge a rejection.
type VRRejectContext struct {
	Record       recordcodec.OutputRejected
	Deployment   rootregistry.Deployment
	Acknowledged vrword.Word
}

// VRIntentQuery is the committed root state an intent is derived over (design section 5.3.1 stages 0 and 1): the control state the
// block starts from, the committed backoff, the block's epoch and round, and the EVM state certified in the parent. Candidate is the
// assembled candidate v6 a Freeze carries (nil for a HandoffView).
type VRIntentQuery struct {
	Control        *handoffstate.ControlState
	Backoff        backoff.HandoffBackoff
	Epoch, Round   uint64
	LatestEVMRoot  [32]byte
	LatestEVMBlock []byte
	LatestEVMOK    bool
	// NoEVM is set when LatestEVMOK is false because the block's committed state and configuration designate no live EVM shard at all.
	// It is false when the selection is ambiguous or the designated shard's input record is missing or malformed: that evidence is
	// incomplete, not absent.
	NoEVM     bool
	Candidate []byte
	// Witness is the Freeze v5's witness over VR at P (LatestEVMRoot is then P's state root: the EVM is frozen since the Prepare); nil
	// for a HandoffView and the committed opening.
	Witness []byte
	// Root derives the root half of the intent's context from the block's state (the installed EVM configuration, its lifecycle, the
	// fold's input and the successor body's predecessor link); nil where the caller has none.
	Root func() (VRRootFacts, error)
}

// ResultResolved reports that the query's committed state has already resolved the election result, so VR's open output of it derives no
// intent (#1659): the root state names it as the acknowledged result, or the record log has closed or acknowledged it (an Ack, a
// RecoveryAck, an Abort closure or a rejection; the log's resolved set is never pruned). VR imports the root's records some EVM blocks
// later, so until then its certified state can still show a resolved result as the open Published output, whose candidate checks pass; a
// view bound to it would hold the attempt for an intent that can never be frozen (admission refuses a resolved output). Both facts are
// read from the query's control state, which the executor gives the record log as the block has projected it so far. A missing or
// malformed state is unavailable, never "unresolved".
func (q VRIntentQuery) ResultResolved(result [32]byte) (bool, error) {
	if q.Control == nil || len(q.Control.VR) == 0 || len(q.Control.Pos) == 0 {
		return false, fmt.Errorf("%w: no committed root state or record log to judge the result against", ErrVRUnavailable)
	}
	// both states decode before either answers: a malformed log is unavailable even when the acknowledgement alone would match
	vr, err := rootregistry.DecodeRootState(q.Control.VR)
	if err != nil {
		return false, errors.Join(ErrVRUnavailable, err)
	}
	log, err := rootrecords.DecodeState(q.Control.Pos)
	if err != nil {
		return false, errors.Join(ErrVRUnavailable, err)
	}
	if result != ([32]byte{}) && result == [32]byte(vr.Acknowledged) {
		return true, nil
	}
	return log.IsResolved(result), nil
}

// VRRootFacts is the root half of an intent's context at one block: the designated EVM shard's installed configuration and lifecycle
// (K, the acknowledged committee, with its assignment hash), the fold input of the successor root epoch, and the predecessor link a
// successor body of the current epoch carries (nil where no authority links one: the committed opening derives no body).
type VRRootFacts struct {
	Installed *types.PartitionDescriptionRecord
	Lifecycle assignment.LifecycleContext
	Fold      rootregistry.FoldInput
	Link      []byte
	// Predecessor is the authority's current body identity, the predecessor every record of this epoch names (at the genesis epoch the
	// V1 anchor's hash, which the control state does not carry); nil where no authority is given.
	Predecessor []byte
}

// vrRootFacts is VRIntentQuery.Root over a block's state: the designated EVM shard of the configurations, its committed lifecycle, the fold
// input of epoch+1 over the installed configurations and the committed schedule, and the authority's successor link.
func vrRootFacts(state ShardStates, confs map[types.PartitionShardID]*types.PartitionDescriptionRecord, orchestration Orchestration, svc *VRServices,
	network, epoch uint64, authority handoffAuthority) func() (VRRootFacts, error) {
	return func() (VRRootFacts, error) {
		var f VRRootFacts
		key, found, err := frozenEVMShard(state, confs)
		if err != nil || !found {
			return f, errors.Join(ErrVRUnavailable, errors.New("no designated EVM shard"), err)
		}
		si := state.States[key]
		if si == nil || si.IR == nil || confs[key] == nil {
			return f, fmt.Errorf("%w: the EVM shard has no certified state", ErrVRUnavailable)
		}
		f.Installed = confs[key]
		if f.Lifecycle, err = LifecycleFor(orchestration, si.PartitionID, si.ShardID, si.IR.Epoch, f.Installed); err != nil {
			return f, errors.Join(ErrVRUnavailable, err)
		}
		schedule, err := controlSchedule(state.Control)
		if err != nil {
			return f, errors.Join(ErrVRUnavailable, err)
		}
		f.Fold = rootregistry.FoldContext{Network: network, SuccessorRootEpoch: epoch + 1, Installed: confs, EVMPartition: key.PartitionID,
			ControlPartition: handoffstate.D4ControlPartition, Schedule: schedule}.Input()
		if authority != nil {
			f.Predecessor = bytes.Clone(authority.Predecessor())
		}
		if linker, ok := authority.(vrBodyLinker); ok && authority != nil {
			if f.Link, err = linker.vrSuccessorLink(network, epoch); err != nil {
				return f, errors.Join(ErrVRUnavailable, err)
			}
		}
		return f, nil
	}
}

// VRIntent is the derivable intent of the stored attempt: its digest, the committed UC time of its anchor block (openTime(0)), and, for a
// Freeze, the successor body derived from it and the signing bytes of the successor trust base the readiness signs.
type VRIntent struct {
	Digest [32]byte
	// Result is the result of the intent's verified source (R), independent of the PoP request, which standing consent omits.
	Result [32]byte
	// AnchorRound is the intent's anchor round, max(source.certRootRound, attemptOpenRound): view 0 opens at that block, and a root holds
	// the opening once that block is committed. AnchorUCTime is its committed UC time.
	AnchorRound  uint64
	AnchorUCTime uint64
	Body         q3format.BodyV3
	TrustBase    []byte
	// Request is the PoP request this intent makes (#1319): its network, predecessor, result, attempt, roster (the candidate's identities,
	// ascending staking id), intent digest and the root epoch it is derived in. The executor of control op 6 sets the deadline.
	Request possession.PoPRequest
}

// VRIntents derives the intent from committed history and the VR proof (VT-05b's vrhandoff.DeriveIntent; a pure function of committed
// state, like ClosureAuthority). ok is false when no intent is derivable: no source, or the source is no longer Published and open at the
// latest certified EVM block. An error is unavailable, never false.
type VRIntents interface {
	Intent(q VRIntentQuery) (VRIntent, bool, error)
	// IntentCached is Intent from what this node already holds: it never waits for the execution client. What is missing is unavailable.
	IntentCached(q VRIntentQuery) (VRIntent, bool, error)
}

// VRIntentAbsence reports whether the committed query determines that no intent is derivable without the observer's source history: the
// backoff has not opened in the query's epoch, the head certifies no EVM state, VR verifiably has no open output there, or that output
// admits no candidate under the committed root facts. Anything unavailable, and any case that turns on a source, is false.
type VRIntentAbsence interface {
	IntentAbsent(q VRIntentQuery) bool
}

// VRPublications verifies a historical publication against the result's output commitment in the certified EVM state.
type VRPublications interface {
	VerifiedPublication(result, stateRoot, blockHash [32]byte) (VRSource, bool)
}

// VRAwaiting is the observer's durable pending-publication set: the results whose witness it has published but not yet seen acknowledged.
// A root that starts at a boundary inherits none of it, and a published result that still owes its witness is not reconstructed whatever
// the committed VR state says.
type VRAwaiting interface {
	AwaitingResults() [][32]byte
}

// VRServices are the collaborators of the VR-mode executor. Deployment names the VR generation (root network, VR's network and chain id
// words, its address and code hash). State verifies the witnesses; Intents reads committed history (the committed schedule is the root state's own, RootState.Schedule). A nil Intents refuses every HandoffView and Freeze v5 (fail closed).
type VRServices struct {
	Deployment rootregistry.Deployment
	State      VRStateAuthority
	Intents    VRIntents
}

// domain is the deployment the VR-domain digests use: VR's network and chain id words, with VR's address as the deployment address
// (design section 5.6, op 1).
func (s *VRServices) domain() assignment.Deployment {
	return assignment.Deployment{NetworkWord: s.Deployment.NetworkWord, ChainID: s.Deployment.ChainID, Custody: s.Deployment.Registry}
}

// controlSchedule is the committed activation schedule of a control state (empty off a VR chain): root-latched entries included.
func controlSchedule(c *handoffstate.ControlState) ([]rules.Activation, error) {
	if c == nil || len(c.VR) == 0 {
		return nil, nil
	}
	s, err := rootregistry.DecodeRootState(c.VR)
	if err != nil {
		return nil, err
	}
	return s.Schedule, nil
}

// vrStep is the VR root state of the block being executed, loaded from the parent's control state and written back at the end of the block.
type vrStep struct {
	on  bool
	raw []byte
	// start is the root state's encoding the block started from, before its handoff record (whose control transition does not carry it)
	// and before any of its own changes: the acknowledgement the intent rule of control ops 5 and 6 reads.
	start   []byte
	state   rootregistry.RootState
	changed bool
	// frozen is the primary Freeze v5 this block admitted: what the store retains once the block is added.
	frozen *vrRetention
	// intent is the intent the Freeze authority derived for this block's Freeze, reused by its admission.
	intent *VRIntent
	fv5    *handoffview.FreezeV5
}

// vrRetention is what the store retains for an admitted Freeze v5: the successor body (derived, never carried), the merged readiness
// receipts, the v5 view of the candidate (which the install, lifecycle and acknowledgement paths read) and the canonical v6 bytes.
type vrRetention struct {
	Body, Receipts, V5, V6 []byte
}

// loadVR reads the VR root state of a control state; off on a P85 chain.
func loadVR(c *handoffstate.ControlState) (vrStep, error) {
	if c == nil || len(c.VR) == 0 {
		return vrStep{}, nil
	}
	s, err := rootregistry.DecodeRootState(c.VR)
	if err != nil {
		return vrStep{}, errors.Join(ErrVRMode, err)
	}
	return vrStep{on: true, raw: c.VR, start: c.VR, state: s}, nil
}

func (v *vrStep) set(s rootregistry.RootState) { v.state, v.changed = s, true }

// store writes the state into c, this block's private copy of the control state.
func (v *vrStep) store(c *handoffstate.ControlState) error {
	if !v.on || c == nil {
		return nil
	}
	if v.changed {
		raw, err := v.state.Encode()
		if err != nil {
			return errors.Join(ErrVRMode, err)
		}
		v.raw, v.changed = raw, false
	}
	c.VR = v.raw
	return nil
}

// currentQuorumOf is the authority's trust-base commit threshold, or 0 where the authority names none.
func currentQuorumOf(authority handoffAuthority) uint64 {
	if q, ok := authority.(interface{ CurrentQuorumThreshold() uint64 }); ok && authority != nil {
		return q.CurrentQuorumThreshold()
	}
	return 0
}

// currentRootOf is the authority's current root committee, or nil without an authority.
func currentRootOf(authority handoffAuthority) func() []trust.RootMember {
	if authority == nil {
		return nil
	}
	return authority.CurrentRoot
}

// vrCommitteeSize is the assembler count of the epoch committee (the incumbents), or the stored one when the authority names none.
func vrCommitteeSize(authority handoffAuthority, stored uint32) uint32 {
	if authority != nil {
		if n := len(authority.CurrentRoot()); n > 0 && n <= backoff.MaxCommittee {
			return uint32(n)
		}
	}
	return stored
}

// endBlock is the Open step, once at the end of every executed block, after all records and controls.
func (v *vrStep) endBlock(epoch, round, ucTime uint64, after *handoffstate.ControlState, authority handoffAuthority) error {
	if !v.on {
		return nil
	}
	next, err := v.state.EndBlockAt(epoch, round, ucTime, rootregistry.ControlOf(after), vrCommitteeSize(authority, v.state.Backoff.N))
	if err != nil {
		return errors.Join(ErrVRMode, err)
	}
	// the Open step changes only the backoff and the attempt's times: an unchanged block leaves the committed encoding as it was
	if !backoffEqual(next.Backoff, v.state.Backoff) || next.OpenUCTime != v.state.OpenUCTime || next.PrepareUCTime != v.state.PrepareUCTime ||
		next.AttemptOpenRound != v.state.AttemptOpenRound || next.AttemptOpenUCTime != v.state.AttemptOpenUCTime {
		v.set(next)
	}
	return nil
}

func backoffEqual(a, b backoff.HandoffBackoff) bool {
	x, err1 := a.Encode()
	y, err2 := b.Encode()
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}

// prepare is PR: a committed Prepare of the stored attempt (design section 5.5.2). A Prepare of any other attempt is refused, which is
// the control-validation half of the plannedAttempt alignment: the next attempt exists only from the block after the Open step created it.
func (v *vrStep) prepare(epoch, attempt, ucTime uint64) error {
	if !v.on {
		return nil
	}
	next, err := v.state.ApplyPrepare(epoch, attempt, ucTime)
	if err != nil {
		return errors.Join(ErrHandoffRecord, ErrVRMode, err)
	}
	v.set(next)
	return nil
}

// vrFreezeAuthority is the handoff authority of a VR chain: a Freeze v5 companion is judged here (the derived intent and body, the frozen
// commitment), an exact-recovery V3 companion by the base authority as before, and every other companion is refused. A Freeze v5 carries
// no old-set endorsement: the incumbents' agreement is the block's own certificate over a Freeze every voter re-derives (section 5.3.5).
type vrFreezeAuthority struct {
	handoffAuthority
	vr     *vrStep
	svc    *VRServices
	query  VRIntentQuery
	parent []byte // the frozen parent the Prepare bound
}

// vrBodyLinker is the predecessor hash a successor body of the epoch carries (v1HandoffAuthority with V3 rules implements it).
type vrBodyLinker interface {
	vrSuccessorLink(network, epoch uint64) ([]byte, error)
	// vrInstallable is the rule set of an operator's V3 Freeze for the derived body and its candidate: only a successor that every root can install
	// is committed.
	vrInstallable(body, candidate []byte, attempt uint64, digest []byte) error
}

func (a *v1HandoffAuthority) vrSuccessorLink(network, epoch uint64) ([]byte, error) {
	if a.v3 == nil {
		return nil, ErrFreezeV3Disabled
	}
	return a.v3.Prior(network, epoch, a.priorVersion, a.predecessor)
}

func (a *v1HandoffAuthority) vrInstallable(body, candidate []byte, attempt uint64, digest []byte) error {
	if a.v3 == nil {
		return ErrFreezeV3Disabled
	}
	if _, err := a.v3.VerifyBody(body); err != nil { // on an older chain: the older decoder's domain, which refuses revision 4 (q3format.FreezeBodyRule)
		return err
	}
	if !a.v3.Derived() { // a chain of an older tuple keeps the Freeze its binaries have always ordered (#1511 final review B1)
		return nil
	}
	return a.v3.VerifyCandidate(body, candidate, attempt, digest)
}

func (a *vrFreezeAuthority) VerifyFreeze(r handoffstate.OrderedHandoffRecord, companion []byte) ([]byte, error) {
	if fv, err := handoffview.DecodeFreezeV5(companion); err == nil {
		return a.verifyV5(r, fv)
	}
	fc, err := ParseFreezeCompanion(companion)
	if err != nil || fc.Version != freezeV3Version || len(fc.Preimage) == 0 {
		return nil, fmt.Errorf("%w: a VR chain admits Freeze v5 and the exact-recovery V3 companion only", ErrVRFreeze)
	}
	if c, err := assignment.DecodeCandidate(fc.Preimage); err != nil || c.Kind != assignment.KindRecovery {
		return nil, fmt.Errorf("%w: a V3 companion on a VR chain is an exact recovery only", ErrVRFreeze)
	}
	return a.handoffAuthority.VerifyFreeze(r, companion)
}

func (a *vrFreezeAuthority) verifyV5(r handoffstate.OrderedHandoffRecord, fv handoffview.FreezeV5) ([]byte, error) {
	if len(a.parent) != 32 {
		return nil, fmt.Errorf("%w: no frozen parent bound", ErrVRFreeze)
	}
	if err := a.deriveV5(r, fv); err != nil {
		return nil, err
	}
	cd := sha256.Sum256(fv.Candidate)
	if !bytes.Equal(r.FrozenID, handoffstate.D4FrozenID(r.NextBodyID, a.vr.intent.Body.StateSummary, a.parent, cd[:], r.Attempt, r.PredecessorBodyID)) {
		a.vr.intent, a.vr.fv5 = nil, nil
		return nil, fmt.Errorf("%w: the frozen commitment", ErrVRFreeze)
	}
	return bytes.Clone(a.parent), nil
}

// deriveV5 derives the intent of a Freeze v5 companion and matches its successor to the record, at the Prepare (revision 4) and at the Freeze.
func (a *vrFreezeAuthority) deriveV5(r handoffstate.OrderedHandoffRecord, fv handoffview.FreezeV5) error {
	if a.svc == nil || a.svc.Intents == nil {
		return fmt.Errorf("%w: no intent derivation", ErrVRMode)
	}
	if r.Epoch == ^uint64(0) {
		return fmt.Errorf("%w: the last epoch", ErrVRFreeze)
	}
	q := a.query
	q.Candidate, q.Witness = fv.Candidate, fv.Witness
	in, ok, err := a.svc.Intents.Intent(q)
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	if !ok {
		return fmt.Errorf("%w: no intent is derivable for the attempt", ErrVRFreeze)
	}
	body := in.Body
	if err := body.Validate(); err != nil {
		return errors.Join(ErrVRFreeze, err)
	}
	cd := sha256.Sum256(fv.Candidate)
	id := body.Identity()
	switch {
	case body.Network != r.Network || body.Epoch != r.Epoch+1 || body.EarliestActivation > r.ActivationRound:
		return fmt.Errorf("%w: the derived body is not the successor of this epoch at this activation", ErrVRFreeze)
	case !bytes.Equal(id[:], r.NextBodyID):
		return fmt.Errorf("%w: the record names another successor body than the derived one", ErrVRFreeze)
	case !bytes.Equal(body.ChangeRecordHash, handoffstate.D4CandidateContextHash(r.Network, r.PredecessorBodyID, r.Attempt, cd[:], body.EarliestActivation)):
		return fmt.Errorf("%w: the body does not commit to the certified candidate", ErrVRFreeze)
	}
	linker, ok := a.handoffAuthority.(vrBodyLinker)
	if !ok {
		return fmt.Errorf("%w: the authority cannot link a successor body", ErrVRFreeze)
	}
	if err := linker.vrInstallable(body.Encode(), fv.Candidate, r.Attempt, cd[:]); err != nil {
		return errors.Join(ErrVRFreeze, err)
	}
	link, err := linker.vrSuccessorLink(r.Network, r.Epoch)
	if err != nil || !bytes.Equal(body.PredecessorHash, link) {
		return errors.Join(ErrVRFreeze, errors.New("the derived body does not link to the current epoch"), err)
	}
	a.vr.intent, a.vr.fv5 = &in, &fv
	return nil
}

// admitPrepare judges the successor of a Prepare against the block's state, before the Prepare pauses the EVM: the state rules of its Freeze, over
// the parent it has just bound. It changes nothing.
func (x *ExecutedBlock) admitPrepare(v *vrStep, pos *posStep, services *PosServices, block *rctypes.BlockData, companion []byte, evm types.PartitionShardID,
	states map[types.PartitionShardID]*ShardInfo, confs map[types.PartitionShardID]*types.PartitionDescriptionRecord, orchestration Orchestration,
	authority handoffAuthority) error {
	if v.fv5 != nil {
		record, err := decodeOrderedRecord(block.Payload.HandoffRecords[0])
		if err != nil {
			return err
		}
		_, _, err = x.judgeV5(v, pos, services.Registry, record, block, states[evm], confs[evm], states, confs, orchestration, authority, evm)
		return err
	}
	p, err := parsePrepareCompanion(companion)
	if err != nil {
		return err
	}
	if err := verifySuccessorState(p.freezeCompanion(), states[evm], confs[evm], orchestration, authority.CurrentRoot(), states, confs, v3RulesOf(authority), nil); err != nil {
		return err
	}
	return pos.refuseResolved(p.Preimage)
}

// admitV5 is the executor half of a primary Freeze v5 in its own block (design section 5.2): it takes over what judgeV5 allows, the FZ transition
// and the staged Boundary, and retains the successor.
func (x *ExecutedBlock) admitV5(v *vrStep, pos *posStep, svc *VRServices, r handoffstate.OrderedHandoffRecord, block *rctypes.BlockData, frozen *ShardInfo,
	installed *types.PartitionDescriptionRecord, states map[types.PartitionShardID]*ShardInfo, confs map[types.PartitionShardID]*types.PartitionDescriptionRecord,
	orchestration Orchestration, authority handoffAuthority, epochKey types.PartitionShardID) error {
	next, verified, err := x.judgeV5(v, pos, svc, r, block, frozen, installed, states, confs, orchestration, authority, epochKey)
	if err != nil {
		return err
	}
	v.set(next)
	if verified.RetentionError != nil {
		return errors.Join(ErrHandoffRecord, verified.RetentionError)
	}
	v.frozen = &vrRetention{Body: v.intent.Body.Encode(), Receipts: verified.Receipts, V5: verified.V5, V6: bytes.Clone(v.fv5.Candidate)}
	return nil
}

// acknowledgedVRCustody opens the acknowledged shard epoch's committed
// provenance. Custody keys a primary by result and genesis or recovery by hash.
func acknowledgedVRCustody(orchestration Orchestration, frozen *ShardInfo, hash vrword.Word) (vrword.Word, error) {
	history, ok := orchestration.(interface {
		derivedHistory
		DerivedProvenance(*types.PartitionDescriptionRecord) ([]byte, error)
	})
	if !ok {
		return vrword.Word{}, ErrAssignmentHistory
	}
	conf, err := history.ShardConfigByEpoch(frozen.PartitionID, frozen.ShardID, frozen.IR.Epoch)
	if err != nil || conf == nil {
		return vrword.Word{}, errors.Join(ErrAssignmentHistory, err)
	}
	raw, err := history.DerivedProvenance(conf)
	if err != nil || raw == nil {
		return hash, err
	}
	p, err := assignment.DecodeProvenance(raw)
	if err != nil {
		return vrword.Word{}, err
	}
	c, err := assignment.DecodeCommittedCandidate(p.Preimage)
	if err != nil {
		return vrword.Word{}, err
	}
	if c.Kind == assignment.KindPrimary && c.Authorization != nil {
		return possign.PrimaryAssignmentID(c.ResultID()), nil
	}
	return hash, nil
}

// judgeV5 judges a Freeze v5 companion over the block's state: VR proven at the frozen parent, the committed root state, and the certificate the
// authority already matched to the derived intent. It returns the root state after the Freeze and changes nothing, so the Prepare (revision 4) runs
// it too.
func (x *ExecutedBlock) judgeV5(v *vrStep, pos *posStep, svc *VRServices, r handoffstate.OrderedHandoffRecord, block *rctypes.BlockData, frozen *ShardInfo,
	installed *types.PartitionDescriptionRecord, states map[types.PartitionShardID]*ShardInfo, confs map[types.PartitionShardID]*types.PartitionDescriptionRecord,
	orchestration Orchestration, authority handoffAuthority, epochKey types.PartitionShardID) (rootregistry.RootState, VerifiedVRFreeze, error) {
	fv, in := v.fv5, v.intent
	refuse := func(err error) (rootregistry.RootState, VerifiedVRFreeze, error) {
		return rootregistry.RootState{}, VerifiedVRFreeze{}, err
	}
	if fv == nil || in == nil {
		return refuse(fmt.Errorf("%w: the Freeze v5 was not derived", ErrVRFreeze))
	}
	if frozen == nil || frozen.IR == nil || len(frozen.IR.Hash) != 32 || installed == nil || svc.State == nil {
		return refuse(errors.Join(ErrHandoffRecord, ErrVRMode))
	}
	var root [32]byte
	copy(root[:], frozen.IR.Hash)
	verified, err := svc.State.VerifyOutput(*fv, root, frozen.TR.Epoch == frozen.IR.Epoch, func(result vrword.Word) (VRFreezeFacts, error) {
		lctx, err := LifecycleFor(orchestration, frozen.PartitionID, frozen.ShardID, frozen.IR.Epoch, installed)
		if err != nil {
			return VRFreezeFacts{}, errors.Join(ErrHandoffRecord, err)
		}
		schedule := v.state.Schedule
		acked := map[rootregistry.ShardKey]bool{}
		for _, si := range states {
			if si != nil && si.IR != nil {
				acked[rootregistry.ShardKey{Partition: uint32(si.PartitionID), Shard: string(si.ShardID.Bytes())}] = si.TR.Epoch == si.IR.Epoch
			}
		}
		current := authority.CurrentRoot()
		incumbents := make(map[string][]byte, len(current))
		for _, m := range current {
			incumbents[m.NodeID] = m.Key
		}
		committedView := uint64(0)
		if b := v.state.Backoff; bytes.Equal(b.Intent, in.Digest[:]) {
			committedView = b.LastView
		}
		vc := vrH3Context(r.Network, r.Attempt, r.PredecessorBodyID, in.Body, installed, current)
		var roster *q3format.ReadinessRoster
		if derivedRules(authority) {
			// verifyV5 has already checked that the body carries the pinned tuple.
			ctx := q3format.ContextFor(in.Body, r.Attempt, sha256.Sum256(fv.Candidate))
			roster, err = q3format.ProjectHandoffReadiness(in.Body.Config, in.Body, ctx, fv.Candidate)
			if err != nil {
				return VRFreezeFacts{}, errors.Join(ErrHandoffRecord, err)
			}
		}
		return VRFreezeFacts{
			Deployment: svc.Deployment, Acknowledged: v.state.Acknowledged, Resolved: pos.state.IsResolved(result),
			Verify: vc, Lifecycle: lctx,
			CustodyIncumbent: func() (vrword.Word, error) {
				return acknowledgedVRCustody(orchestration, frozen, lctx.IncumbentAssignment)
			},
			Fold: rootregistry.FoldContext{Network: r.Network, SuccessorRootEpoch: r.Epoch + 1, Installed: confs, EVMPartition: epochKey.PartitionID,
				ControlPartition: handoffstate.D4ControlPartition, Schedule: schedule}.Input(),
			Acked: acked, EVMAcked: frozen.TR.Epoch == frozen.IR.Epoch, PrepareUCTime: v.state.PrepareUCTime,
			Support: v.state.Support, Intent: *in, CommittedView: committedView, Incumbents: incumbents, Readiness: roster,
		}, nil
	})
	if err != nil {
		return refuse(err)
	}
	if verified.Supersedes != nil {
		if err := verifySupersession(verified.Supersedes, frozen, orchestration); err != nil {
			return refuse(err)
		}
	}
	// FZ, at the certificate's view (section 5.5.2), and the staged Boundary of this result
	next, err := v.state.ApplyFreeze(block.Epoch, r.Attempt, fv.Certificate.Assembly.Slot)
	if err != nil {
		return refuse(errors.Join(ErrHandoffRecord, ErrVRMode, err))
	}
	if verified.StageError != nil {
		return refuse(errors.Join(ErrHandoffRecord, ErrVRFreeze, verified.StageError))
	}
	copy(next.StagedBody[:], r.NextBodyID)
	next.StagedResult, next.StagedBitmap, next.StagedSupport = verified.Result, verified.RejectedBitmap, verified.Support
	next.StagedKSupport = verified.KSupport
	next.StagedSchedule = verified.Schedule
	return next, verified, nil
}

// vrH3Context is the H3 context of registry-mode admission item (5) for a candidate of the attempt over the successor body: its PoP
// context, the successor root members, the control partition and weight rules, and the installed EVM configuration with the current root
// committee. admitV5 and VRCandidateCheck both build it here.
func vrH3Context(network, attempt uint64, predecessor []byte, body q3format.BodyV3, installed *types.PartitionDescriptionRecord,
	current []trust.RootMember) assignment.VerifyContext {
	var successorRoot []trust.RootMember
	for _, m := range body.Members {
		successorRoot = append(successorRoot, trust.RootMember{NodeID: m.NodeID, Key: m.ConsensusKey, Weight: m.Weight})
	}
	vc := assignment.VerifyContext{BindingContext: assignment.BindingContext{ControlPartition: handoffstate.D4ControlPartition, SuccessorRoot: successorRoot,
		PoPContext: assignment.PoPContext{Network: network, Attempt: attempt}, Rules: weightvalidation.EVMRules(weightvalidation.ModeWeighted),
		Derived: body.Config.Derived()},
		Current: installed, CurrentRoot: current}
	copy(vc.Predecessor[:], predecessor)
	return vc
}

// VRCandidateCheck is registry-mode admission item (5) (vradmit.VerifyCandidateRules) of the primary candidate v6 a Prepare of the attempt
// over this block would freeze the EVM for, with the H3 and lifecycle contexts admitV5 builds at the Freeze: the EVM shard certified here
// (the Prepare binds it, and it does not change until the Freeze), its configuration in effect at round, and the current root. A leader
// runs it before it orders the Prepare (#1306): a refusal (vradmit.ErrAdmission) is the Freeze refusal every root would reach, so the
// Prepare is not ordered and the result expires through the existing RejectResult. An input this root lacks is ErrVRUnavailable. Leader-
// local proposal hygiene only: block validity is unchanged.
func (x *ExecutedBlock) VRCandidateCheck(orchestration Orchestration, authority handoffAuthority, round uint64, candidate []byte, body q3format.BodyV3,
	attempt uint64, predecessor []byte) error {
	if x == nil || x.ShardState.Control == nil || orchestration == nil || authority == nil {
		return fmt.Errorf("%w: no parent control state or authority", ErrVRUnavailable)
	}
	cand, err := rootregistry.DecodeCandidateV6(candidate)
	if err != nil && body.Config.Derived() {
		cand, err = rootregistry.DecodeCandidate(candidate, true)
	}
	if err != nil {
		return errors.Join(rootregistry.ErrH3, err)
	}
	if cand.Kind != assignment.KindPrimary || len(cand.SourceRef) != 32 {
		return fmt.Errorf("%w: not a primary registry candidate", rootregistry.ErrH3)
	}
	confs, err := orchestration.ShardConfigs(round)
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	key, found, err := frozenEVMShard(x.ShardState, confs)
	if err != nil || !found {
		return errors.Join(ErrVRUnavailable, errors.New("no designated EVM shard"), err)
	}
	evm, installed := x.ShardState.States[key], confs[key]
	if evm == nil || evm.IR == nil || installed == nil {
		return fmt.Errorf("%w: the EVM shard is not certified", ErrVRUnavailable)
	}
	lctx, err := LifecycleFor(orchestration, evm.PartitionID, evm.ShardID, evm.IR.Epoch, installed)
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	profile, err := assignment.QualityProfile(installed)
	if err != nil || !cand.MatchesProfile(body.Config.StandingConsent(), profile) {
		return fmt.Errorf("%w: candidate codec disagrees with the pinned profile", rootregistry.ErrH3)
	}
	vc := vrH3Context(x.ShardState.Control.Network, attempt, predecessor, body, installed, authority.CurrentRoot())
	return rootregistry.VerifyCandidateRules(cand, vc, lctx)
}

// abortVR projects a committed Abort on a VR chain from the branch's own state (design section 4.3 item 4, S2a): the Abort of the attempt
// whose Freeze v5 staged a primary, before its H, closes that primary's result once (SessionClosed) and clears the staging. A pre-Freeze
// Abort finds nothing staged, and a recovery Abort names another body than the staged primary (which stays staged for its
// acknowledgement), so neither closes R. Nothing retained locally is consulted.
func (p *posStep) abortVR(v *vrStep, r handoffstate.OrderedHandoffRecord, round, timestamp uint64) error {
	s := v.state
	if s.StagedBody == ([32]byte{}) || !bytes.Equal(s.StagedBody[:], r.NextBodyID) {
		return nil
	}
	for _, h := range p.state.Pending {
		if h.BodyID == s.StagedBody {
			return nil // committed (an Abort after H is refused before this point)
		}
	}
	if !p.state.IsResolved(s.StagedResult) {
		next, rec, err := p.state.SessionClosed(s.StagedResult, round, timestamp)
		if err != nil {
			return errors.Join(ErrPosSource, err)
		}
		p.set(next)
		p.records = append(p.records, rec)
	}
	s.StagedBody, s.StagedResult, s.StagedBitmap, s.StagedSupport, s.StagedKSupport, s.StagedSchedule = [32]byte{}, vrword.Word{}, 0, rulesupport.SupportTable{}, rulesupport.SupportTable{}, nil
	v.set(s)
	return nil
}

// ackVR projects the acknowledgement of the pending handoffs of a VR generation: Ack or RecoveryAck immediately followed by the result's
// Boundary (design sections 4.1 and 4.3). The Boundary's rejectedBitmap is the staged primary's, and the acknowledged result moves to it.
// The support table materializes J's commitments on a primary acknowledgement and keeps K's bindings on a recovered one (section 7.3).
func (p *posStep) ackVR(v *vrStep, candidates candidateSource, round, timestamp, evmEpoch uint64) error {
	if !p.pendingAck() {
		return nil
	}
	if candidates == nil {
		return fmt.Errorf("%w: no retained candidates to project the acknowledgement", ErrPosSource)
	}
	s := v.state
	if s.StagedBody != p.state.Pending[0].BodyID {
		return fmt.Errorf("%w: the acknowledged primary is not the staged one", ErrPosSource)
	}
	var result, assignmentID [32]byte
	var installed []assignment.Identity
	for i, h := range p.state.Pending {
		preimage, err := retainedCandidateView(candidates, h.BodyID[:])
		if err != nil || len(preimage) == 0 {
			return errors.Join(ErrPosSource, fmt.Errorf("candidate of pending handoff %d unavailable", i), err)
		}
		c, err := assignment.DecodeCommittedCandidate(preimage)
		if err != nil {
			return errors.Join(ErrPosSource, err)
		}
		if i == 0 {
			result = c.ResultID()
		} else if c.ResultID() != result {
			return fmt.Errorf("%w: the recovery names another election result than its primary", ErrPosSource)
		}
		if assignmentID, err = c.AssignmentID(); err != nil {
			return errors.Join(ErrPosSource, err)
		}
		installed = c.Identities
	}
	if result != s.StagedResult {
		return fmt.Errorf("%w: the acknowledged result is not the staged one", ErrPosSource)
	}
	recovered := len(p.state.Pending) == 2
	next, recs, err := p.state.AckBoundary(round, timestamp, result, assignmentID, evmEpoch, s.StagedBitmap)
	if err != nil {
		return errors.Join(ErrPosSource, err)
	}
	p.set(next)
	p.records = append(p.records, recs...)
	// a recovered Boundary keeps K installed, whose bindings stay the acknowledged committee; a primary one materializes J's own commitments
	s.Support = rulesupport.PruneSupport(s.Support, installed)
	if !recovered {
		if s.Support, err = s.Support.Add(s.StagedSupport.Entries...); err != nil {
			return errors.Join(ErrPosSource, err)
		}
	} else if s.Support, err = s.Support.Add(s.StagedKSupport.Entries...); err != nil {
		// K's evidence that passed gate (b) at the Freeze: promoted, no new signature (design section 7.3)
		return errors.Join(ErrPosSource, err)
	}
	s.Acknowledged = result
	s.StagedBody, s.StagedResult, s.StagedBitmap, s.StagedSupport, s.StagedKSupport, s.StagedSchedule = [32]byte{}, vrword.Word{}, 0, rulesupport.SupportTable{}, rulesupport.SupportTable{}, nil
	v.set(s)
	return nil
}

// vrCommittee reads the acknowledged committee of the designated EVM shard from committed history, and with it every binding rule support
// may name: the acknowledged committee followed by the latest pending step's identities (a pending K, or J awaiting its acknowledgement).
func vrCommittee(state ShardStates, confs map[types.PartitionShardID]*types.PartitionDescriptionRecord, orchestration Orchestration) func() ([]assignment.Identity, []assignment.Identity, error) {
	return func() ([]assignment.Identity, []assignment.Identity, error) {
		key, found, err := frozenEVMShard(state, confs)
		if err != nil || !found {
			return nil, nil, errors.Join(ErrVRMode, errors.New("no designated EVM shard"), err)
		}
		si := state.States[key]
		if si == nil || si.IR == nil {
			return nil, nil, fmt.Errorf("%w: the EVM shard has no certified state", ErrVRMode)
		}
		lctx, err := LifecycleFor(orchestration, si.PartitionID, si.ShardID, si.IR.Epoch, confs[key])
		if err != nil {
			return nil, nil, err
		}
		all := append([]assignment.Identity(nil), lctx.Incumbent...)
		if lctx.Head != nil {
			all = append(all, lctx.Head.Candidate.Identities...)
		}
		return lctx.Incumbent, all, nil
	}
}

// retainVRFreeze retains what an admitted Freeze v5 leaves for the successor's delivery and for the later blocks of this handoff: the body
// and receipts (as a V3 companion's), the v5 view under the candidate key and the v6 bytes under their own.
func (x *BlockStore) retainVRFreeze(block *rctypes.BlockData, f *vrRetention) error {
	return x.retainVRFreezeWithReceipts(block, f, true)
}

func (x *BlockStore) retainVRFreezeWithReceipts(block *rctypes.BlockData, f *vrRetention, legacyReceipts bool) error {
	record, err := decodeOrderedRecord(block.Payload.HandoffRecords[0])
	if err != nil || record.Kind != "freeze" {
		return ErrHandoffRecord
	}
	archive, ok := x.storage.(interface {
		StoreHandoffBody([]byte, []byte) error
		StoreHandoffReceipts([]byte, []byte) error
		StoreHandoffCandidate([]byte, []byte) error
		StoreHandoffVRCandidate([]byte, []byte) error
	})
	if !ok {
		return fmt.Errorf("%w: Freeze v5 retention unavailable", ErrHandoffRecord)
	}
	if legacyReceipts {
		if err := archive.StoreHandoffReceipts(record.NextBodyID, f.Receipts); err != nil {
			return fmt.Errorf("retaining admitted Freeze v5 receipts: %w", err)
		}
	}
	if err := errors.Join(archive.StoreHandoffBody(record.NextBodyID, f.Body),
		archive.StoreHandoffCandidate(record.NextBodyID, f.V5), archive.StoreHandoffVRCandidate(record.NextBodyID, f.V6)); err != nil {
		return fmt.Errorf("retaining the admitted Freeze v5: %w", err)
	}
	return nil
}

// CommittedVRState is the VR root state of the committed root block; ok is false on a chain that is not in VR mode.
func (x *BlockStore) CommittedVRState() (rootregistry.RootState, bool, error) {
	o, ok, err := x.committedVR(false)
	return o.State, ok, err
}

// VROpening is what the committed root block says about the opening of the current view: the committed VR root state, the committed
// round, and, while no view of the attempt is committed, the intent derivable over the committed state (its anchor round says whether the
// opening of view 0 is itself committed). It is read from the committed root only, never from a speculatively executed block.
type VROpening struct {
	State          rootregistry.RootState
	CommittedRound uint64
	Intent         VRIntent
	IntentOK       bool
}

// CommittedVROpening is the VROpening of the committed root block; ok is false on a chain that is not in VR mode. The consensus loop calls
// it at every commit and proposal, so it doesn't wait for the execution client: with ok and an error, the intent isn't known here yet.
func (x *BlockStore) CommittedVROpening() (VROpening, bool, error) {
	return x.committedVR(true)
}

func (x *BlockStore) committedVR(derive bool) (VROpening, bool, error) {
	q, s, round, ok, err := x.committedVRQuery()
	if err != nil || !ok {
		return VROpening{}, ok, err
	}
	o := VROpening{State: s, CommittedRound: round}
	svc := x.PosServices()
	if !derive || s.Backoff.LastView != 0 || svc == nil || svc.Registry == nil || svc.Registry.Intents == nil {
		return o, true, nil
	}
	o.Intent, o.IntentOK, err = svc.Registry.Intents.IntentCached(q)
	return o, true, err
}

// VRQueryAt is the intent query over an executed block as the parent of the next one (its control state, backoff, epoch and round, the EVM
// state it certifies, and the root facts with the store's authority link): what a leader checks a planned Prepare's intent against.
func (x *BlockStore) VRQueryAt(b *ExecutedBlock) (VRIntentQuery, bool, error) {
	if x.profile != ProfileHandoff || b == nil || b.ShardState.Control == nil || len(b.ShardState.Control.VR) == 0 {
		return VRIntentQuery{}, false, nil
	}
	s, err := rootregistry.DecodeRootState(b.ShardState.Control.VR)
	if err != nil {
		return VRIntentQuery{}, false, err
	}
	x.controlMu.RLock()
	svc, auth := x.pos, x.handoffAuth
	x.controlMu.RUnlock()
	confs, err := x.orchestration.ShardConfigs(b.GetRound())
	if err != nil {
		return VRIntentQuery{}, true, err
	}
	latestRoot, latestBlock, latestOK := certifiedEVM(b.ShardState, confs)
	q := VRIntentQuery{Control: b.ShardState.Control, Backoff: s.Backoff, Epoch: b.BlockData.Epoch, Round: b.GetRound(), LatestEVMRoot: latestRoot,
		LatestEVMBlock: latestBlock, LatestEVMOK: latestOK, NoEVM: !latestOK && designatesNoEVM(b.ShardState, confs)}
	if svc != nil && svc.Registry != nil {
		q.Root = vrRootFacts(b.ShardState, confs, x.orchestration, svc.Registry, b.ShardState.Control.Network, b.BlockData.Epoch, auth)
	}
	return q, true, nil
}

// CommittedVRQuery is the intent query over the committed root block (its control state, backoff, epoch and round, the EVM state it
// certifies, and the root facts with the successor link of the store's authority): what the operator and the protocol service derive
// the current intent over. ok is false on a chain that is not in VR mode.
func (x *BlockStore) CommittedVRQuery() (VRIntentQuery, bool, error) {
	q, _, _, ok, err := x.committedVRQuery()
	return q, ok, err
}

func (x *BlockStore) committedVRQuery() (VRIntentQuery, rootregistry.RootState, uint64, bool, error) {
	if x.profile != ProfileHandoff {
		return VRIntentQuery{}, rootregistry.RootState{}, 0, false, nil
	}
	return x.committedVRQueryAt(x.tree().Root())
}

func (x *BlockStore) committedVRQueryAt(root *ExecutedBlock) (VRIntentQuery, rootregistry.RootState, uint64, bool, error) {
	if x.profile != ProfileHandoff || root == nil || root.ShardState.Control == nil || len(root.ShardState.Control.VR) == 0 {
		return VRIntentQuery{}, rootregistry.RootState{}, 0, false, nil
	}
	s, err := rootregistry.DecodeRootState(root.ShardState.Control.VR)
	if err != nil {
		return VRIntentQuery{}, s, 0, false, err
	}
	x.controlMu.RLock()
	svc, auth := x.pos, x.handoffAuth
	x.controlMu.RUnlock()
	confs, err := x.orchestration.ShardConfigs(root.GetRound())
	if err != nil {
		return VRIntentQuery{}, s, 0, true, err
	}
	latestRoot, latestBlock, latestOK := certifiedEVM(root.ShardState, confs)
	q := VRIntentQuery{Control: root.ShardState.Control, Backoff: s.Backoff, Epoch: root.BlockData.Epoch, Round: root.GetRound(), LatestEVMRoot: latestRoot,
		LatestEVMBlock: latestBlock, LatestEVMOK: latestOK, NoEVM: !latestOK && designatesNoEVM(root.ShardState, confs)}
	if svc != nil && svc.Registry != nil {
		q.Root = vrRootFacts(root.ShardState, confs, x.orchestration, svc.Registry, root.ShardState.Control.Network, root.BlockData.Epoch, auth)
	}
	return q, s, root.GetRound(), true, nil
}

// CommittedRootProgress is the root canonical progress at the committed root block (#1319: the clock a PoP request's cutoff counts in);
// false on a chain without a record state.
func (x *BlockStore) CommittedRootProgress() (uint64, bool) {
	root := x.tree().Root()
	if root == nil || root.ShardState.Control == nil || len(root.ShardState.Control.Pos) == 0 {
		return 0, false
	}
	st, err := rootrecords.DecodeState(root.ShardState.Control.Pos)
	if err != nil {
		return 0, false
	}
	p, err := st.Progress(root.GetRound())
	return p, err == nil
}

// HandoffViewOf is the HandoffView a block carries, if any (at most one, by the payload rule).
func HandoffViewOf(b *rctypes.BlockData) (*rctypes.ViewContext, bool) {
	if b == nil || b.Payload == nil {
		return nil, false
	}
	for _, c := range b.Payload.PosControls {
		if c.Registry && c.Op == rctypes.OpHandoffView && c.View != nil {
			return c.View, true
		}
	}
	return nil, false
}

// CommittedSchedule is the activation schedule of the committed root block's control state (VT-07a), root-latched entries included. ok is
// false on a chain that is not in VR mode.
func (x *BlockStore) CommittedSchedule() (schedule []rules.Activation, epoch uint64, ok bool, err error) {
	if x.profile != ProfileHandoff {
		return nil, 0, false, nil
	}
	root := x.tree().Root()
	if root == nil || root.ShardState.Control == nil || len(root.ShardState.Control.VR) == 0 {
		return nil, 0, false, nil
	}
	s, err := rootregistry.DecodeRootState(root.ShardState.Control.VR)
	if err != nil {
		return nil, 0, true, err
	}
	return s.Schedule, root.BlockData.Epoch, true, nil
}
