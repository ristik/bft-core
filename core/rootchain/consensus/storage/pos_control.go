package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// The P85 root controls the executor orders after a block's certifications. CloseLiability
// is verified here against facts a ClosureAuthority extracts from the retained terminal bundle; the executor itself checks the control
// against those facts, against the root's own state (is this epoch's closure outstanding, was H ordered at this round) and against the
// digests it derives from the frozen identity records. Nothing in a control is taken on its submitter's word.

var (
	// ErrPosControls reports a control in a block of a chain that has no P85 services (deployment, terminal authority, witnesses).
	ErrPosControls = errors.New("P85 root controls are not enabled on this chain")
	// ErrPosControlRefused reports a control that fails verification.
	ErrPosControlRefused = errors.New("P85 root control refused")
	// ErrClosureMissing reports a block that leaves a closed epoch's CloseLiability outstanding: the closure of every awaiting epoch is
	// mandatory in the block whose ordinary round ends the handoff's freeze, and in every block after it.
	ErrClosureMissing = errors.New("P85 mandatory CloseLiability missing")
	// ErrNotLatestEVM reports a control that names an EVM state other than the one certified in the parent block.
	ErrNotLatestEVM = errors.New("P85 control: P is not the latest EVM state certified in the parent")
	// ErrHandoffInFlight reports a Retirement while a handoff could still reference the generation.
	ErrHandoffInFlight = errors.New("P85 control: a handoff is in flight")
	// ErrResolvedResult reports a primary candidate whose Election result the log already closed or acknowledged.
	ErrResolvedResult = errors.New("P85: the election result is already resolved")
	// ErrPrimaryProofMissing reports a primary candidate on a chain that judges them whose Freeze companion carries no EVM proof.
	ErrPrimaryProofMissing = errors.New("P85: the primary candidate carries no EVM proof")
	// ErrPrimaryProofUnexpected reports an EVM proof on a Freeze this chain does not judge against the EVM (a recovery, or a chain
	// without the election pinned).
	ErrPrimaryProofUnexpected = errors.New("P85: the Freeze carries an EVM proof nothing would check")
	// ErrPrimaryProofRefused reports an EVM proof that does not show the candidate's result published and current.
	ErrPrimaryProofRefused = errors.New("P85: the primary candidate's EVM proof is refused")
	// ErrWitnessUnavailable reports a control whose retained witness is not available: unavailable, never false, so the block cannot
	// be voted until it is.
	ErrWitnessUnavailable = errors.New("P85 control witness unavailable")
	// ErrRejectNotQuiet reports a RejectResult while a handoff is live: a Prepare not yet lapsed and cooled, an endorsed or committed one,
	// a committed handoff awaiting its acknowledgement, or a frozen progress tracker. Those end by their own Commit, Ack or Abort.
	ErrRejectNotQuiet = errors.New("P85 RejectResult: a handoff is live")
	// ErrRejectAttempt reports a RejectResult that does not name the root's next attempt.
	ErrRejectAttempt = errors.New("P85 RejectResult: not the root's next attempt")
	// ErrRejectNotOpen reports a proof that does not show the result as the open, reserved result over custody's open session.
	ErrRejectNotOpen = errors.New("P85 RejectResult: the result is not the open reserved result of an open session")
	// ErrRejectSuperseded reports a session whose incumbent is no longer custody's last acknowledged assignment.
	ErrRejectSuperseded = errors.New("P85 RejectResult: a competing session is installed")
	// ErrRejectNotDue reports a reservation that is neither proven lost nor ResultReservationLifetimeProgress old at P.
	ErrRejectNotDue = errors.New("P85 RejectResult: the reservation is neither lost nor expired")
)

// ResultReservationLifetimeProgress is how many canonical progress rounds an election result may stay reserved before any root validator
// may reject it (contracts#73): an explicit reservation deadline in the registry's progress clock,
// which the result's reservation progress is stamped from. A result proven lost needs no age. One consensus constant: no override.
// 16,384 rounds are 2.3 to 3.6 hours at 500 to 800 ms per round, more with network delay: an attended operator handoff's budget, counted from the
// reservation (publication and approvals neither reset nor protect it; only a root-ordered live handoff does), not a measured SLA.
const ResultReservationLifetimeProgress = 16384

// RejectDue reports whether proven facts make a reservation rejectable by age or loss. The age is taken only after the order check, so
// it cannot wrap.
func RejectDue(f RejectFacts) bool {
	return f.Progress >= f.ReservedAt && (f.Lost || f.Progress-f.ReservedAt >= ResultReservationLifetimeProgress)
}

// ClosureFacts are what an authenticated terminal bundle establishes about a closed epoch.
type ClosureFacts struct {
	ClosedEpoch      uint64
	BundleID         [32]byte // handoffdelivery.SemanticIdentity of the verified bundle
	HRecordID        [32]byte // the committed H record
	HRound           uint64   // H.OrderedRound
	TerminalRoot     [32]byte // the verified old proof's root-consensus state root
	AssignmentID     [32]byte // the assignment hash of the EVM assignment H terminates
	Closed           []assignment.Identity
	ExposureDigest   [32]byte
	KeyHistoryDigest [32]byte
	DigestError      error
}

// ClosureAuthority verifies the retained canonical bundle bytes of a closed epoch against the historical authority of that epoch
// (terminal proof, state availability) and returns the facts. It is a pure function of the witness and committed history.
//
// The exposure and key-history digests are computed from the assignment H terminates
// using the supplied deployment. The executor checks the authenticated bundle's identity
// before evaluating a digest error.
type ClosureAuthority interface {
	VerifyClosure(witness []byte, closedEpoch uint64, domain assignment.Deployment) (ClosureFacts, error)
}

// ClosureProposer builds the CloseLiability control, with its retained witness, for a closed epoch: the proposer's side of the
// mandatory inclusion. It fails (unavailable) when the terminal bundle is not at hand, and then no ordinary block can be proposed.
type ClosureProposer interface {
	// Closure returns the control and the canonical witness bytes whose SHA-256 it commits to.
	Closure(epoch, orderingEpoch, orderingRound uint64) (rctypes.PosControl, []byte, error)
}

// EVMParent is the exact EVM tuple a Retirement in the child of a block is judged against: the state root certified in that parent
// and the hash of the block it certified (the zero word when that round was quiet, as certifiedState requires).
type EVMParent struct {
	StateRoot, BlockHash [32]byte
}

// RetirementKey identifies one Retirement request: an identity generation.
type RetirementKey struct{ ID, Generation uint64 }

// PreparedRetirement is a Retirement control, with its retained witness, built for one EVMParent: the control carries no ordering position
// yet (the proposer stamps its block's).
type PreparedRetirement struct {
	ID, Generation uint64
	Control        rctypes.PosControl
	Witness        []byte
}

// RetirementProposer builds the Retirement controls of the identities whose owner requested one, against the EVM state certified in the
// parent the proposal extends. Retirement is optional (unlike the mandatory closure): both methods are non-blocking, the proofs are
// collected off the consensus loop and the leader only uses what is ready for exactly its parent.
type RetirementProposer interface {
	// Prepare starts collecting the proofs of the pending requests against parent, if any are pending and not collected yet.
	Prepare(parent EVMParent)
	// Ready returns at most max prepared Retirements for exactly this parent, rotating fairly among the requests; none when none is ready.
	Ready(parent EVMParent, max int) []PreparedRetirement
	// Pending lists the requests still waiting, so the caller can tell which of them a committed block has ordered.
	Pending() []RetirementKey
	// Ordered tells the proposer a Retirement of the generation is committed: nothing more to propose for it.
	Ordered(id, generation uint64)
}

// RejectionContext is what a RejectResult in a child of a given parent must name: the EVM state the parent certifies, and the root's
// authority and next attempt over the control state the child starts from.
type RejectionContext struct {
	Parent      EVMParent
	Predecessor [32]byte
	Attempt     uint64
}

// PreparedRejection is a RejectResult control, with its retained witness, built for one RejectionContext: the control carries no ordering
// position yet (the proposer stamps its block's).
type PreparedRejection struct {
	ResultID [32]byte
	Control  rctypes.PosControl
	Witness  []byte
}

// RejectProposer builds the RejectResult of the open election result once it is due (contracts#73): any root validator offers it, so an
// abandoned result never waits for an operator. Both methods are non-blocking: the proofs are collected off the consensus loop and the
// leader only uses what is ready for exactly its context. Nothing it builds is trusted: every voter judges the control by the full rule.
type RejectProposer interface {
	// Prepare starts discovering the open result at the context's EVM state and collecting its witness, if not done for it yet.
	Prepare(ctx RejectionContext)
	// Ready returns the prepared rejection for exactly this context, if the witness is collected and its facts make it due.
	Ready(ctx RejectionContext) (PreparedRejection, bool)
	// Resolved tells the proposer the committed root has resolved the result: nothing more to offer for it.
	Resolved(resultID [32]byte)
	// Pending lists the results with a prepared rejection, so the caller can tell which of them a committed block has resolved.
	Pending() [][32]byte
}

// WitnessSource returns the retained witness bytes by their SHA-256.
type WitnessSource interface {
	Witness(hash [32]byte) ([]byte, error)
}

// RetirementFacts are what certified custody and registry state at P establish about one identity generation, proven from one state
// root. The authority reports them; the executor decides.
type RetirementFacts struct {
	ID, Generation     uint64
	RefDigest          [32]byte // custody's exposureChain, verbatim
	MaxLiabilityAnchor uint64
	Requested          bool // retirementRequested at P
	NotImported        bool // the generation has not been retired in the registry
	NoLiveExposures    bool // liveExposures is zero
	NoLotReferences    bool // every bounded generation lot has refCount zero
	RecordsCaughtUp    bool // custody.recordCursor equals registry.recordCount, which equals its authenticated target count
}

// RejectFacts are what certified Election, custody and registry state at P establish about an unresolved result, proven from one state
// root. They carry no attempt: the election's attempt counter and the root's are unlike counters (contracts#73), and only the root's
// numbers a RejectResult.
type RejectFacts struct {
	ResultID [32]byte
	// Reserved: ElectionPolicy.openResult is the result and its state is Reserved.
	Reserved bool
	// Unresolved: custody's session of the result is open and its assignment is still only reserved.
	Unresolved bool
	// Bound: the result's assignment and predecessor are the session's assignment and incumbent.
	Bound bool
	// NoInstalledSession: the session extends the last acknowledged assignment: no other session was installed over it.
	NoInstalledSession bool
	// ReservedAt is the result's reservation progress, Progress the registry's canonical progress at P: one clock.
	ReservedAt, Progress uint64
	// Lost is the publication's irreversible, contract-written coverage loss.
	Lost bool
}

// EVMStateAuthority verifies EVM storage-proof witnesses against a certified state root.
//
// The state root is the one the root itself holds as the EVM shard's certified state hash (the input record's Hash is the EVM state
// root), so a witness is only ever judged against a root the root already authenticated.
type EVMStateAuthority interface {
	VerifyRetirement(witness []byte, stateRoot [32]byte, id, generation uint64) (RetirementFacts, error)
	VerifyReject(witness []byte, stateRoot [32]byte, resultID [32]byte) (RejectFacts, error)
}

// PrimaryProofRequest binds the candidate and its possession proofs to existing
// deployment pins. Frozen-parent admission supplies a witness and certified root.
// Approval intake supplies published facts and checks only the possession proof set.
type PrimaryProofRequest struct {
	Deployment    PosDeployment
	Candidate     assignment.Candidate
	Proof         assignment.PrimaryProof
	CertifiedRoot [32]byte
	Published     *assignment.PrimaryFacts
}

// PrimaryAuthority verifies a P85 primary candidate’s EVM evidence.
type PrimaryAuthority interface {
	VerifyPrimary(PrimaryProofRequest) error
}

// PosDeployment is the custody deployment this root's controls name: the root network id, and custody's network word, chain id and address,
// and the Election module (zero on a deployment whose roots do not judge primary candidates against the EVM).
type PosDeployment struct {
	RootNetwork uint64
	assignment.Deployment
	Election [20]byte
}

// PosServices are the collaborators of the control executor. A chain without them refuses every control.
type PosServices struct {
	Deployment PosDeployment
	Authority  ClosureAuthority
	Witnesses  WitnessSource
	EVM        EVMStateAuthority
	Proposer   ClosureProposer
	// Retirements, when set, makes the proposer build the Retirement controls itself (the normal exit needs only the owner's on-chain request).
	Retirements RetirementProposer
	// Rejections, when set, makes this root discover and offer the RejectResult of an abandoned election result itself.
	Rejections RejectProposer
	// Primary, when set together with Deployment.Election, makes the EVM proof of a primary candidate a condition of its Freeze: the
	// companion must be version 4 and carry a proof that evmassign.VerifyPrimary accepts against the frozen parent's state root.
	Primary PrimaryAuthority
	// Registry, when set, holds the validator-registry mode collaborators; a VR-mode chain (one whose control state carries the VR root
	// state) refuses every control, Freeze v5 and acknowledgement without them.
	Registry *VRServices

	// boundary marks the copy checkSuccessorBoundary executes the successor's first block with: that block, built only from H's state,
	// cannot carry the closures it must carry, because the terminal bundle they are built from exists only after H. Every other rule holds.
	boundary bool
}

// RequiresPrimaryProof reports whether Freeze admission demands the EVM proof of a primary candidate on this chain.
func (s *PosServices) RequiresPrimaryProof() bool {
	return s != nil && s.Primary != nil && s.Deployment.Election != ([20]byte{})
}

// mandatory reports whether this chain enforces the closure duty: it has the authority to verify a closure with.
func (s *PosServices) mandatory() bool { return s != nil && s.Authority != nil }

// posEnv is the root state a control is validated against, frozen before the block's own certifications are processed.
type posEnv struct {
	// Control is the handoff control state after this block's handoff record.
	Control *handoffstate.ControlState
	// now is what a Prepare in Control is judged by in this block.
	now backoff.Moment
	// LatestEVMRoot is the EVM state root certified in the parent block (the shard input record's Hash) and LatestEVMBlock its block hash,
	// nil when the latest round was quiet (a quiet input record carries no block hash): the only P a Retirement or RejectResult may name.
	LatestEVMRoot  [32]byte
	LatestEVMBlock []byte
	LatestEVMOK    bool
	// InFlight reports a prepared or endorsed handoff, or a committed one not yet acknowledged.
	InFlight bool
	// vr is the VR-mode half of the environment; nil on a P85 chain.
	vr *vrEnv
}

// vrOn reports a VR-mode block.
func (e posEnv) vrOn() bool { return e.vr != nil && e.vr.step != nil && e.vr.step.on }

// maxBlockRecords is the most records one root block may project, Ack and Abort projections included.
const maxBlockRecords = rootrecords.MaxImport

// controls executes the block's PosControls in payload order. It returns the control state a RejectResult replaced, or nil.
func (p *posStep) controls(block *rctypes.BlockData, svc *PosServices, env posEnv) (*handoffstate.ControlState, error) {
	if len(block.Payload.PosControls) == 0 {
		return nil, errors.Join(p.recordCap(), p.closuresDone(svc, env))
	}
	if !p.on || svc == nil || svc.Authority == nil || svc.Witnesses == nil {
		return nil, ErrPosControls
	}
	var replaced *handoffstate.ControlState
	for i, c := range block.Payload.PosControls {
		if c.Registry || env.vrOn() {
			if !c.Registry {
				return nil, fmt.Errorf("%w: control %d is a P85 control on a VR chain", ErrVRMode, i)
			}
			control, err := p.vrControl(i, c, block, svc, env)
			if err != nil {
				return nil, fmt.Errorf("control %d: %w", i, err)
			}
			if control != nil {
				replaced, env.Control = control, control
			}
			continue
		}
		if c.Network != svc.Deployment.RootNetwork || c.ChainID != svc.Deployment.ChainID || c.Custody != svc.Deployment.Custody ||
			c.OrderingEpoch != block.Epoch || c.OrderingRound != block.Round {
			return nil, fmt.Errorf("%w: control %d names another deployment, epoch or round than this block", ErrPosControlRefused, i)
		}
		var err error
		switch c.Op {
		case rctypes.OpCloseLiability:
			err = p.closeLiability(c, block, svc)
		case rctypes.OpRetirement:
			err = p.retire(c, block, svc, env)
		case rctypes.OpRejectResult:
			var control *handoffstate.ControlState
			if control, err = p.reject(c, block, svc, env); err == nil {
				replaced, env.Control = control, control
			}
		default:
			err = fmt.Errorf("%w: unknown op %d", ErrPosControlRefused, c.Op)
		}
		if err != nil {
			return nil, fmt.Errorf("control %d: %w", i, err)
		}
	}
	return replaced, errors.Join(p.recordCap(), p.closuresDone(svc, env))
}

// closuresDone refuses a block that leaves a closure outstanding on a chain that enforces the duty: every chain with a closure authority,
// and every VR-mode chain (the duty is always on in VR mode, PoA included: design section 5.6). The closures come first in the payload,
// so by the end of the controls every awaiting epoch is closed or the block is invalid.
func (p *posStep) closuresDone(svc *PosServices, env posEnv) error {
	if p.on && (svc.mandatory() || env.vrOn()) && len(p.state.Awaiting) > 0 && (svc == nil || !svc.boundary) {
		return fmt.Errorf("%w: epoch %d", ErrClosureMissing, p.state.Awaiting[0].Epoch)
	}
	return nil
}

func (p *posStep) recordCap() error {
	if len(p.records) > maxBlockRecords {
		return fmt.Errorf("%w: %d records in one block", ErrPosControlRefused, len(p.records))
	}
	return nil
}

// witnessOf fetches the retained witness the control commits to; unavailable is not false.
func witnessOf(c rctypes.PosControl, svc *PosServices) ([]byte, error) {
	witness, err := svc.Witnesses.Witness(c.WitnessHash)
	if err != nil || len(witness) == 0 {
		return nil, errors.Join(ErrWitnessUnavailable, err)
	}
	if sum := sha256.Sum256(witness); sum != c.WitnessHash {
		return nil, fmt.Errorf("%w: the retained witness is not the one the control commits to", ErrPosControlRefused)
	}
	return witness, nil
}

// certifiedState checks that the named EVM state is the latest the parent certified. The state root is what the proofs are checked
// against; the block hash is only named when the parent's round certified a block, and is the zero word otherwise (an unauthenticated
// field is fixed, not free).
func certifiedState(blockHash, stateRoot [32]byte, svc *PosServices, env posEnv) error {
	if !env.LatestEVMOK || stateRoot != env.LatestEVMRoot {
		return errors.Join(ErrPosControlRefused, ErrNotLatestEVM)
	}
	var want [32]byte
	copy(want[:], env.LatestEVMBlock)
	if blockHash != want {
		return errors.Join(ErrPosControlRefused, ErrNotLatestEVM, errors.New("the block hash is not the certified block's"))
	}
	return nil
}

func (p *posStep) retire(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) error {
	var ref [32]byte
	id, ok1 := word64(c.Data[0:32])
	generation, ok2 := word64(c.Data[32:64])
	copy(ref[:], c.Data[64:96])
	if !ok1 || !ok2 {
		return fmt.Errorf("%w: retirement id or generation is not a uint64", ErrPosControlRefused)
	}
	if env.InFlight {
		return errors.Join(ErrPosControlRefused, ErrHandoffInFlight)
	}
	if svc.EVM == nil {
		return ErrPosControls
	}
	if err := certifiedState(c.Retire.EVMBlockHash, c.Retire.EVMStateRoot, svc, env); err != nil {
		return err
	}
	witness, err := witnessOf(c, svc)
	if err != nil {
		return err
	}
	f, err := svc.EVM.VerifyRetirement(witness, c.Retire.EVMStateRoot, id, generation)
	if err != nil {
		return errors.Join(ErrPosControlRefused, err)
	}
	switch {
	case f.ID != id || f.Generation != generation:
		return fmt.Errorf("%w: the proof is of another identity generation", ErrPosControlRefused)
	case f.RefDigest != ref:
		return fmt.Errorf("%w: refDigest is not custody's exposure chain at P", ErrPosControlRefused)
	case !f.Requested:
		return fmt.Errorf("%w: no retirement was requested at P", ErrPosControlRefused)
	case !f.NotImported:
		return fmt.Errorf("%w: the generation is already retired in the registry", ErrPosControlRefused)
	case !f.NoLiveExposures || !f.NoLotReferences:
		return fmt.Errorf("%w: the generation still has exposures or lot references at P", ErrPosControlRefused)
	case !f.RecordsCaughtUp:
		return fmt.Errorf("%w: custody has not applied the registry's records at P", ErrPosControlRefused)
	}
	next, rec, err := p.state.Retire(id, generation, ref, f.MaxLiabilityAnchor, block.Round, block.Timestamp)
	if err != nil {
		return errors.Join(ErrPosControlRefused, err)
	}
	p.set(next)
	if rec != nil {
		p.records = append(p.records, *rec)
	}
	return nil
}

// rejectNext is the root attempt a RejectResult names over the control state in this block: 0 at idle, the next attempt after an Abort or
// after a Prepare that lapsed and cooled down. A live handoff (a Prepare within its lapse and cooldown, an endorsed or committed one) has
// no rejection: it ends by its own Commit or Abort.
func rejectNext(ctl *handoffstate.ControlState, m backoff.Moment) (uint64, error) {
	switch {
	case ctl.Phase == "idle":
		return 0, nil
	case ctl.Phase != "aborted" && !PrepareDeadAfterCooldown(ctl, m):
		return 0, errors.Join(ErrPosControlRefused, ErrRejectNotQuiet, fmt.Errorf("the handoff is %s", ctl.Phase))
	case ctl.Attempt == ^uint64(0):
		return 0, fmt.Errorf("%w: attempt cursor exhausted", ErrPosControlRefused)
	}
	return ctl.Attempt + 1, nil
}

// reject terminates an abandoned Election result (contracts#73): one whose handoff is not live, which is the open reserved result of
// custody's open session at P, and which P proves lost or ResultReservationLifetimeProgress old. SessionClosed, the result resolved for
// good, and the control state aborted at the root's next attempt.
func (p *posStep) reject(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) (*handoffstate.ControlState, error) {
	ctl := env.Control
	if ctl == nil {
		return nil, ErrPosControls
	}
	var resultID [32]byte
	copy(resultID[:], c.Data[0:32])
	next, err := rejectNext(ctl, env.now)
	if err != nil {
		return nil, err
	}
	switch {
	case len(p.state.Pending) > 0:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectNotQuiet,
			errors.New("a committed handoff awaits its acknowledgement; the open result is its recovery"))
	case p.state.Frozen:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectNotQuiet, errors.New("the progress tracker is frozen at an H"))
	case p.state.IsResolved(resultID):
		return nil, errors.Join(ErrPosControlRefused, ErrResolvedResult)
	case !bytes.Equal(c.Reject.PredecessorBodyID[:], ctl.PredecessorBodyID):
		return nil, fmt.Errorf("%w: another predecessor than the root's authority", ErrPosControlRefused)
	case c.Reject.Attempt != next:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectAttempt, fmt.Errorf("attempt %d is not the next attempt %d", c.Reject.Attempt, next))
	}
	if svc.EVM == nil {
		return nil, ErrPosControls
	}
	if err := certifiedState(c.Reject.EVMBlockHash, c.Reject.EVMStateRoot, svc, env); err != nil {
		return nil, err
	}
	witness, err := witnessOf(c, svc)
	if err != nil {
		return nil, err
	}
	f, err := svc.EVM.VerifyReject(witness, c.Reject.EVMStateRoot, resultID)
	if err != nil {
		return nil, errors.Join(ErrPosControlRefused, err)
	}
	switch {
	case f.ResultID != resultID:
		return nil, fmt.Errorf("%w: the proof is of another result", ErrPosControlRefused)
	case !f.Reserved:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectNotOpen, errors.New("the result is not the election's open reserved result"))
	case !f.Unresolved:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectNotOpen, errors.New("custody's session of the result is not open over a reserved assignment"))
	case !f.Bound:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectNotOpen, errors.New("the result's assignment or predecessor is not the session's"))
	case !f.NoInstalledSession:
		return nil, errors.Join(ErrPosControlRefused, ErrRejectSuperseded)
	case !RejectDue(f):
		return nil, errors.Join(ErrPosControlRefused, ErrRejectNotDue,
			fmt.Errorf("reserved at progress %d, progress %d at P, lost %t", f.ReservedAt, f.Progress, f.Lost))
	}
	state, rec, err := p.state.SessionClosed(resultID, block.Round, block.Timestamp)
	if err != nil {
		return nil, errors.Join(ErrPosControlRefused, err)
	}
	p.set(state)
	p.records = append(p.records, rec)
	return &handoffstate.ControlState{Network: ctl.Network, Epoch: ctl.Epoch, PredecessorBodyID: bytes.Clone(ctl.PredecessorBodyID), Attempt: next,
		Phase: "aborted", OrderedRound: block.Round, PreviousDigest: ctl.Digest(),
		UnackedParent: bytes.Clone(ctl.UnackedParent)}, nil // a RejectResult is no acknowledgement of a root-only step (#604)
}

// abort projects the close of an Election result by a committed D4 Abort from a retained candidate: the candidate's primary result, if any
// (primaryResultOf), closed once (closeAborted). The executor does not call it: whether an Abort closes a result is decided by the
// authenticated control state (ControlState.PrimaryResult, recorded when the Freeze was admitted), never by what this root retained.
func (p *posStep) abort(candidates candidateSource, r handoffstate.OrderedHandoffRecord, round, timestamp uint64) error {
	if !p.on || candidates == nil {
		return nil
	}
	preimage, err := candidates.HandoffCandidate(r.NextBodyID)
	if err != nil {
		return errors.Join(ErrPosSource, err)
	}
	result, err := primaryResultOf(preimage)
	if err != nil {
		return err
	}
	return p.closeAborted(result, round, timestamp)
}

// primaryResultOf is the result a Freeze retains a session for: the result of its candidate preimage when that is a primary, none for a
// recovery or a root-only Freeze (no preimage).
func primaryResultOf(preimage []byte) ([]byte, error) {
	if len(preimage) == 0 {
		return nil, nil
	}
	c, err := assignment.DecodeCandidate(preimage)
	if err != nil {
		return nil, errors.Join(ErrPosSource, err)
	}
	if c.Kind != assignment.KindPrimary {
		return nil, nil
	}
	r := c.ResultID()
	return r[:], nil
}

// closeAborted projects SessionClosed(result) of a committed Abort whose Freeze retained the primary result (none: nothing to close). A
// result the log already resolved projects nothing (custody would refuse a repeat and block the log).
func (p *posStep) closeAborted(result []byte, round, timestamp uint64) error {
	if !p.on || len(result) == 0 {
		return nil
	}
	if len(result) != 32 {
		return fmt.Errorf("%w: a primary result of %d bytes", ErrPosSource, len(result))
	}
	id := [32]byte(result)
	if p.state.IsResolved(id) {
		return nil
	}
	next, rec, err := p.state.SessionClosed(id, round, timestamp)
	if err != nil {
		return errors.Join(ErrPosSource, err)
	}
	p.set(next)
	p.records = append(p.records, rec)
	return nil
}

// ClosureData is the ABI payload of a Closure record: (bytes32 assignmentID, uint64 hRound, bytes32 hRecordID, bytes32 terminalRoot,
// bytes32 exposureDigest, bytes32 keyHistoryDigest), 192 bytes.
type ClosureData struct {
	AssignmentID                     [32]byte
	HRound                           uint64
	HRecordID, TerminalRoot          [32]byte
	ExposureDigest, KeyHistoryDigest [32]byte
}

// Encode is the exact ABI encoding.
func (d ClosureData) Encode() []byte {
	out := make([]byte, 0, 192)
	out = append(out, d.AssignmentID[:]...)
	hr := make([]byte, 32)
	for i := 0; i < 8; i++ {
		hr[31-i] = byte(d.HRound >> (8 * i))
	}
	out = append(out, hr...)
	out = append(out, d.HRecordID[:]...)
	out = append(out, d.TerminalRoot[:]...)
	out = append(out, d.ExposureDigest[:]...)
	return append(out, d.KeyHistoryDigest[:]...)
}

// DecodeClosureData parses exactly 192 bytes with the round word's high bits zero.
func DecodeClosureData(b []byte) (d ClosureData, err error) {
	if len(b) != 192 {
		return d, fmt.Errorf("closure data is %d bytes, not 192", len(b))
	}
	round, ok := word64(b[32:64])
	if !ok {
		return d, errors.New("closure data H round is not a uint64")
	}
	copy(d.AssignmentID[:], b[0:32])
	d.HRound = round
	copy(d.HRecordID[:], b[64:96])
	copy(d.TerminalRoot[:], b[96:128])
	copy(d.ExposureDigest[:], b[128:160])
	copy(d.KeyHistoryDigest[:], b[160:192])
	return d, nil
}

func word64(w []byte) (uint64, bool) {
	if !bytes.Equal(w[:24], make([]byte, 24)) {
		return 0, false
	}
	var v uint64
	for _, b := range w[24:] {
		v = v<<8 | uint64(b)
	}
	return v, true
}

func (p *posStep) closeLiability(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices) error {
	return p.closeLiabilityIn(c, block, svc, svc.Deployment.Deployment)
}

// closeLiabilityIn is CloseLiability with the exposure digest of the given deployment domain: custody's on a P85 chain, VR's address on a
// VR one (design section 5.6, op 1).
func (p *posStep) closeLiabilityIn(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, domain assignment.Deployment) error {
	epoch := c.Close.ClosedEpoch
	hRound, awaiting := p.state.HRoundAwaiting(epoch)
	if !awaiting {
		return fmt.Errorf("%w: no closure is outstanding for epoch %d", ErrPosControlRefused, epoch)
	}
	d, err := DecodeClosureData(c.Data)
	if err != nil {
		return errors.Join(ErrPosControlRefused, err)
	}
	assignmentID, hRecordID, terminalRoot, exposureDigest, keyDigest, dataRound := d.AssignmentID, d.HRecordID, d.TerminalRoot, d.ExposureDigest, d.KeyHistoryDigest, d.HRound

	witness, err := witnessOf(c, svc)
	if err != nil {
		return err
	}
	facts, err := svc.Authority.VerifyClosure(witness, epoch, domain)
	if err != nil {
		return errors.Join(ErrPosControlRefused, err)
	}
	switch {
	case facts.ClosedEpoch != epoch:
		return fmt.Errorf("%w: the bundle closes epoch %d, not %d", ErrPosControlRefused, facts.ClosedEpoch, epoch)
	case facts.BundleID != c.Close.BundleSemanticID:
		return fmt.Errorf("%w: another bundle than the one the control names", ErrPosControlRefused)
	case facts.HRecordID != hRecordID:
		return fmt.Errorf("%w: another H record", ErrPosControlRefused)
	case facts.HRound != dataRound || dataRound != hRound:
		return fmt.Errorf("%w: H round %d (control), %d (bundle), %d (root)", ErrPosControlRefused, dataRound, facts.HRound, hRound)
	case facts.TerminalRoot != terminalRoot:
		return fmt.Errorf("%w: another terminal root", ErrPosControlRefused)
	case facts.AssignmentID != assignmentID:
		return fmt.Errorf("%w: another assignment", ErrPosControlRefused)
	}
	if facts.DigestError != nil {
		return errors.Join(ErrPosControlRefused, facts.DigestError)
	}
	if exposureDigest != facts.ExposureDigest || keyDigest != facts.KeyHistoryDigest {
		return fmt.Errorf("%w: the closure digests are not those of the closed assignment's identity records", ErrPosControlRefused)
	}
	next, rec, err := p.state.Close(epoch, c.Data, block.Round, block.Timestamp)
	if err != nil {
		return errors.Join(ErrPosControlRefused, err)
	}
	p.set(next)
	p.records = append(p.records, rec)
	return nil
}

// handoffInFlight reports whether a handoff could still reference an identity generation: a prepared or endorsed one, a committed one
// whose freeze has not ended or whose acknowledgement is pending.
func handoffInFlight(p posStep, c *handoffstate.ControlState) bool {
	if p.on && (p.state.Frozen || len(p.state.Pending) > 0) {
		return true
	}
	return c != nil && (c.Phase == "prepared" || c.Phase == "endorsed" || c.Phase == "committed")
}

// refuseResolved refuses a primary Freeze whose Election result the log has already resolved: its Abort would project a second
// SessionClosed and its commit a second Ack, and custody refuses both.
func (p *posStep) refuseResolved(preimage []byte) error {
	if !p.on || len(preimage) == 0 {
		return nil
	}
	c, err := assignment.DecodeCandidate(preimage)
	if err != nil || c.Kind != assignment.KindPrimary {
		return nil
	}
	if p.state.IsResolved(c.ResultID()) {
		return errors.Join(ErrHandoffRecord, ErrResolvedResult)
	}
	return nil
}
