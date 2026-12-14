package storage

import (
	"bytes"
	"errors"
	"fmt"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

// The VR-mode root controls (design section 5.6, schema section 8): ops 1 to 5 under UNICITY_VR_CONTROL, executed in payload order after
// the block's certifications, against the VR root state the block started from.

// vrEnv is the VR half of a control's environment: the step, the services, the acknowledged committee (and any pending K) the controls
// are judged against, and the intent query HandoffView derives over.
type vrEnv struct {
	step *vrStep
	svc  *VRServices
	// committee is the acknowledged committee followed by the pending steps' identities (the bindings rule support may name); acked the
	// acknowledged committee alone.
	committee func() (acked, all []assignment.Identity, err error)
	query     VRIntentQuery
	// root is the predecessor root committee (the epoch's authority), whose weight a handoff-PoP miss certificate must reach; nil where the
	// block has no authority, which refuses every certificate.
	root func() []trust.RootMember
	// quorum is the predecessor trust base's own commit threshold (0 where the authority names none): a miss certificate needs the larger of
	// it and Threshold(total), the ordinary commit quorum in any configuration (#1319 review P3-1)
	quorum uint64
}

// vrControl executes one VR-mode control. It returns the control state a RejectResult replaced, or nil.
func (p *posStep) vrControl(i int, c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) (*handoffstate.ControlState, error) {
	if !env.vrOn() || svc.Registry == nil {
		return nil, fmt.Errorf("%w: a VR control on a chain that is not in VR mode", ErrVRMode)
	}
	d := svc.Registry.Deployment
	if c.Network != d.RootNetwork || c.ChainID != d.ChainID || c.Custody != d.Registry || c.OrderingEpoch != block.Epoch || c.OrderingRound != block.Round {
		return nil, fmt.Errorf("%w: control %d names another deployment, epoch or round than this block", ErrVRControlRefused, i)
	}
	switch c.Op {
	case rctypes.OpCloseLiability:
		return nil, p.closeLiabilityIn(c, block, svc, svc.Registry.domain())
	case rctypes.OpRetirement:
		return nil, p.holderRetire(c, block, svc, env)
	case rctypes.OpRejectResult:
		return p.rejectV2(c, block, svc, env)
	case rctypes.OpRuleSupport:
		return nil, p.ruleSupport(c, block, svc, env)
	case rctypes.OpHandoffView:
		return nil, p.handoffView(c, block, svc, env)
	case rctypes.OpPoPRequest:
		if d.StandingConsent {
			return nil, fmt.Errorf("%w: PoP requests are retired under standing consent", ErrVRControlRefused)
		}
		return nil, p.popRequest(c, block, svc, env)
	}
	return nil, fmt.Errorf("%w: unknown op %d", ErrVRControlRefused, c.Op)
}

// holderRetire is control op 2 v2 (design section 3.9.3): the three-account witness at the EVM state the parent certified, the frozen check
// order, then the holder-scoped record once.
func (p *posStep) holderRetire(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) error {
	h, err := recordcodec.DecodeHolderRetirement(c.Data)
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	if svc.Registry.State == nil {
		return fmt.Errorf("%w: no VR witness verifier", ErrVRMode)
	}
	if err := certifiedState(c.Retire.EVMBlockHash, c.Retire.EVMStateRoot, svc, env); err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	witness, err := witnessOf(c, svc)
	if err != nil {
		return err
	}
	progress, err := p.state.Progress(block.Round)
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	maxLiabilityAnchor, err := svc.Registry.State.VerifyRetirement(witness, c.Retire.EVMStateRoot, h, progress, env.InFlight)
	if err != nil {
		return err
	}
	next, rec, err := p.state.HolderRetire(h.Holder, h.ID, h.Generation, h.RefDigest, maxLiabilityAnchor, block.Round, block.Timestamp)
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	p.set(next)
	if rec != nil {
		p.records = append(p.records, *rec)
	}
	return nil
}

// rejectV2 is control op 3 v2 (design section 5.6): ordered only at a quiet control state, for an unresolved result, naming the root's
// authority and next attempt and the EVM state the parent certified; the witness's due table gives the reason. It projects OutputRejected
// and then SessionClosed and aborts the root's attempt, exactly as the P85 rejection does.
func (p *posStep) rejectV2(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) (*handoffstate.ControlState, error) {
	ctl := env.Control
	if ctl == nil || svc.Registry.State == nil || env.vr == nil {
		return nil, fmt.Errorf("%w: no control state or VR witness verifier", ErrVRMode)
	}
	data, err := recordcodec.DecodeOutputRejected(c.Data)
	if err != nil {
		return nil, errors.Join(ErrVRControlRefused, err)
	}
	if svc.Registry.Deployment.StandingConsent && (data.ReadyBitmap != 0 || c.Reject.Misses != nil) {
		return nil, fmt.Errorf("%w: standing-consent rejections reserve the bitmap and miss list", ErrVRControlRefused)
	}
	next, err := rejectNext(ctl, block.Round)
	if err != nil {
		return nil, errors.Join(ErrVRControlRefused, err)
	}
	switch {
	case len(p.state.Pending) > 0:
		return nil, errors.Join(ErrVRControlRefused, ErrRejectNotQuiet, errors.New("a committed handoff awaits its acknowledgement"))
	case p.state.Frozen:
		return nil, errors.Join(ErrVRControlRefused, ErrRejectNotQuiet, errors.New("the progress tracker is frozen at an H"))
	case p.state.IsResolved(data.ResultID):
		return nil, errors.Join(ErrVRControlRefused, ErrResolvedResult)
	case !bytes.Equal(c.Reject.PredecessorBodyID[:], ctl.PredecessorBodyID):
		return nil, fmt.Errorf("%w: another predecessor than the root's authority", ErrVRControlRefused)
	case c.Reject.Attempt != next:
		return nil, errors.Join(ErrVRControlRefused, ErrRejectAttempt, fmt.Errorf("attempt %d is not the next attempt %d", c.Reject.Attempt, next))
	}
	if err := certifiedState(c.Reject.EVMBlockHash, c.Reject.EVMStateRoot, svc, env); err != nil {
		return nil, errors.Join(ErrVRControlRefused, err)
	}
	witness, err := witnessOf(c, svc)
	if err != nil {
		return nil, err
	}
	expiresAtProgress, err := svc.Registry.State.VerifyReject(witness, c.Reject.EVMStateRoot, VRRejectContext{
		Record: data, Deployment: svc.Registry.Deployment, Acknowledged: env.vr.step.state.Acknowledged,
	}, env.vr.committee)
	if err != nil {
		return nil, err
	}
	var deadline uint64
	var missed uint16
	if c.Reject.Misses != nil {
		if deadline, missed, err = p.certifiedMisses(c, data, expiresAtProgress, block, env); err != nil {
			return nil, errors.Join(ErrVRControlRefused, err)
		}
	}
	state, recs, err := p.state.RejectOutputMissed(data.ResultID, data.Reason, data.MemberID, data.ReadyBitmap, deadline, missed, block.Round, block.Timestamp)
	if err != nil {
		return nil, errors.Join(ErrVRControlRefused, err)
	}
	p.set(state)
	p.records = append(p.records, recs...)
	if v := env.vr.step; v.state.Request != nil && bytes.Equal(v.state.Request.ResultID, data.ResultID[:]) {
		next := v.state
		next.Request = nil // consumed: the rejection resolves the request's result
		v.set(next)
	}
	return &handoffstate.ControlState{Network: ctl.Network, Epoch: ctl.Epoch, PredecessorBodyID: bytes.Clone(ctl.PredecessorBodyID), Attempt: next,
		Phase: "aborted", OrderedRound: block.Round, PreviousDigest: ctl.Digest(), UnackedParent: bytes.Clone(ctl.UnackedParent)}, nil
}

// certifiedMisses judges the certified handoff-PoP misses an Expired RejectResult v2 carries (#1319, astra option (a)): the committed
// request is of this result, attempt and epoch; the block is at or past its cutoff, and the cutoff is at or before the result's proven
// expiresAtProgress (the whole response window lay within the lifetime); every certificate names a roster member and is signed by distinct
// members of the entire predecessor committee whose weight reaches its ordinary commit quorum. It returns the request's deadline and the
// missed bitmap (bit i: the i-th roster member). Each certificate stands alone; a member without one is not named.
func (p *posStep) certifiedMisses(c rctypes.PosControl, data recordcodec.OutputRejected, expiresAtProgress uint64, block *rctypes.BlockData, env posEnv) (uint64, uint16, error) {
	if data.Reason != recordcodec.RejExpired {
		return 0, 0, errors.New("certified PoP misses on a rejection that is not an expiry")
	}
	r := env.vr.step.state.Request
	switch {
	case r == nil:
		return 0, 0, errors.New("certified PoP misses without a committed PoP request")
	case !bytes.Equal(r.ResultID, data.ResultID[:]):
		return 0, 0, errors.New("the committed PoP request is of another result")
	case r.Attempt != c.Reject.Attempt:
		return 0, 0, fmt.Errorf("the committed PoP request is of attempt %d, the rejection names %d", r.Attempt, c.Reject.Attempt)
	case r.Epoch != block.Epoch:
		return 0, 0, fmt.Errorf("the committed PoP request is of root epoch %d, not this block's %d", r.Epoch, block.Epoch)
	case r.Deadline > expiresAtProgress:
		return 0, 0, fmt.Errorf("the PoP request's cutoff %d is after the result's expiry %d: its window did not fit the lifetime", r.Deadline, expiresAtProgress)
	}
	progress, err := p.state.Progress(block.Round)
	if err != nil {
		return 0, 0, err
	}
	if progress < r.Deadline {
		return 0, 0, fmt.Errorf("certified PoP misses at progress %d, before the request's cutoff %d", progress, r.Deadline)
	}
	if env.vr.root == nil {
		return 0, 0, errors.New("no predecessor committee to judge the miss certificates against")
	}
	committee, threshold, err := MissCommittee(env.vr.root(), env.vr.quorum)
	if err != nil {
		return 0, 0, err
	}
	missed, err := possession.VerifyMissCertificates(*r, MissCertificatesOf(c.Reject.Misses), committee, threshold)
	if err != nil {
		return 0, 0, err
	}
	return r.Deadline, missed, nil
}

// MissCommittee is the predecessor root committee as miss signers, and its ordinary commit quorum by weight: the larger of the trust
// base's own threshold (trustQuorum, 0 when unknown) and Threshold(total).
func MissCommittee(root []trust.RootMember, trustQuorum uint64) ([]possession.CommitteeMember, uint64, error) {
	if len(root) == 0 {
		return nil, 0, errors.New("an empty predecessor committee")
	}
	out := make([]possession.CommitteeMember, len(root))
	var total uint64
	for i, m := range root {
		var err error
		if total, err = quorumweight.Add(total, m.Weight); err != nil {
			return nil, 0, err
		}
		out[i] = possession.CommitteeMember{NodeID: m.NodeID, Key: m.Key, Weight: m.Weight}
	}
	threshold, err := quorumweight.Threshold(total)
	return out, max(threshold, trustQuorum), err
}

// MissCertificatesOf converts the control's certificates to the schema's.
func MissCertificatesOf(cs []rctypes.MissCertificate) []possession.MissCertificate {
	out := make([]possession.MissCertificate, len(cs))
	for i, c := range cs {
		out[i].StakingID = c.StakingID
		for _, x := range c.Sigs {
			out[i].Sigs = append(out[i].Sigs, possession.MissSig{NodeID: x.NodeID, Sig: bytes.Clone(x.Sig)})
		}
	}
	return out
}

// intentQuery is the query the intent rule of control ops 5 and 6 reads at this point of the block (#1659): the root state the block
// started from (carried explicitly: an ordered handoff record in the same block replaces the control state without it), with the backoff
// and the record log as this block has changed them so far. A result the block resolved before the control (its acknowledgement, an
// Abort closure or a rejection) is therefore already resolved, and no view or request of it is admitted.
func (p *posStep) intentQuery(env posEnv) VRIntentQuery {
	q := env.vr.query
	q.Backoff = env.vr.step.state.Backoff
	if q.Control != nil {
		c := *q.Control
		c.VR = env.vr.step.start
		if p.on {
			if p.changed {
				p.raw, p.changed = p.state.Bytes(), false
			}
			c.Pos = p.raw
		}
		q.Control = &c
	}
	return q
}

// popRequest is control op 6 (#1319, root-only, no record): the PoP request of the intent derivable over this block's state, once per
// intent, with its cutoff POP_WINDOW past the block's root progress. It binds the network, predecessor, result, attempt and roster of the
// intent and is what every later miss statement names.
func (p *posStep) popRequest(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) error {
	if env.vr == nil || svc.Registry.Intents == nil {
		return fmt.Errorf("%w: no intent derivation", ErrVRMode)
	}
	v := env.vr.step
	q := p.intentQuery(env)
	in, ok, err := svc.Registry.Intents.Intent(q)
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	if !ok || in.Digest != c.Request.IntentDigest || !bytes.Equal(in.Request.Intent, in.Digest[:]) {
		return fmt.Errorf("%w: the PoP request names no derivable intent", ErrVRControlRefused)
	}
	progress, err := p.state.Progress(block.Round)
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	if progress > ^uint64(0)-possession.PoPWindow {
		return fmt.Errorf("%w: the PoP request's cutoff overflows", ErrVRControlRefused)
	}
	r := in.Request
	r.Epoch, r.Deadline = block.Epoch, progress+possession.PoPWindow
	next, err := v.state.ApplyPoPRequest(r)
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	v.set(next)
	return nil
}

// ruleSupport is control op 4 (root-only, no record): commitments by the exact current bindings of the acknowledged committee or a pending
// K, for rules of the committed schedule, enter the committed support table.
func (p *posStep) ruleSupport(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) error {
	if env.vr == nil {
		return ErrVRMode
	}
	_, members, err := env.vr.committee()
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	schedule := env.vr.step.state.Schedule
	cs := make([]rulesupport.SupportCommitment, len(c.Support))
	for i, x := range c.Support {
		cs[i] = rulesupport.SupportCommitment{Network: x.Network, StakingID: x.StakingID, Generation: x.Generation, RootKeyHash: x.RootKeyHash, BindingRef: x.BindingRef,
			RuleID: x.RuleID, ReleaseDigest: x.ReleaseDigest, Sig: x.Sig}
	}
	v := env.vr.step
	table, err := rulesupport.ApplyRuleSupport(v.state.Support, svc.Registry.Deployment.RootNetwork, cs, members, schedule)
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	next := v.state
	next.Support = table
	v.set(next)
	return nil
}

// handoffView is control op 5 (root-only, no record): the replay rule over the committed backoff and the derivable intent, then the HV
// transition. The live-vote residence rule is not evaluated here: it is a voting policy, never a validity rule.
func (p *posStep) handoffView(c rctypes.PosControl, block *rctypes.BlockData, svc *PosServices, env posEnv) error {
	if env.vr == nil || svc.Registry.Intents == nil {
		return fmt.Errorf("%w: no intent derivation", ErrVRMode)
	}
	v := env.vr.step
	q := p.intentQuery(env)
	in, ok, err := svc.Registry.Intents.Intent(q)
	if err != nil {
		return errors.Join(ErrVRUnavailable, err)
	}
	views := 0
	for _, x := range block.Payload.PosControls {
		if x.Registry && x.Op == rctypes.OpHandoffView {
			views++
		}
	}
	intent := c.View.IntentDigest
	next, err := v.state.ApplyHandoffView(intent[:], c.View.View, rootregistry.ViewEnv{IntentDerivable: ok && in.Digest == intent,
		AnchorUCTime: in.AnchorUCTime, InBlock: views, BlockUCTime: block.Timestamp})
	if err != nil {
		return errors.Join(ErrVRControlRefused, err)
	}
	v.set(next)
	return nil
}
