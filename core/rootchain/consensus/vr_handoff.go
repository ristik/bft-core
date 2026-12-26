package consensus

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

var ErrVRHandoff = errors.New("VR handoff")

// vrProposalState holds local proposal inputs shared with the registry coordinator.
type vrProposalState struct {
	*handoffview.LeaderState
	// Existing private hooks allow the proposer tests to substitute local inputs.
	opening          func() (storage.VROpening, bool, error)
	recoveryEligible func(*storage.ExecutedBlock, assignment.Candidate) error
	retained         func([]byte) ([]byte, error)
}

// EnableVRHandoff binds the registry coordinator's leader state and planner before Run.
func (x *ConsensusManager) EnableVRHandoff(state *handoffview.LeaderState, plan func(uint64, *storage.ExecutedBlock, *rctypes.QuorumCert) ([][]byte, error)) error {
	if state == nil || plan == nil {
		return fmt.Errorf("%w: the VR leader state and proposal planner are required", ErrVRHandoff)
	}
	if err := x.requireVRHandoffServices(); err != nil {
		return err
	}
	x.vr = &vrProposalState{LeaderState: state}
	x.vrRecordsForRound = plan
	return nil
}

func (x *ConsensusManager) requireVRHandoffServices() error {
	if x.q3 == nil {
		return fmt.Errorf("%w: a VR handoff needs the verified Q3 history", ErrVRHandoff)
	}
	if svc := x.VRServices(); svc == nil || svc.Intents == nil {
		return fmt.Errorf("%w: the VR services and intent provider are required", ErrVRHandoff)
	}
	return nil
}

func (x *ConsensusManager) checkVRStartup() error {
	_, _, on, err := x.blockStore().CommittedSchedule()
	if err != nil {
		return fmt.Errorf("reading the committed activation schedule: %w", err)
	}
	if !on {
		return nil
	}
	if err := x.requireVRHandoffServices(); err != nil {
		return err
	}
	if x.vr == nil || x.vr.LeaderState == nil || x.vrRecordsForRound == nil {
		return fmt.Errorf("%w: the VR leader state and proposal planner are required", ErrVRHandoff)
	}
	return nil
}

func (x *ConsensusManager) VRStore() *storage.BlockStore            { return x.blockStore() }
func (x *ConsensusManager) VRLogger() *slog.Logger                  { return x.log }
func (x *ConsensusManager) VRNodeID() peer.ID                       { return x.id }
func (x *ConsensusManager) VRHashAlgorithm() crypto.Hash            { return x.params.HashAlgorithm }
func (x *ConsensusManager) VRRecovering() bool                      { return x.recovery.InRecovery() }
func (x *ConsensusManager) VRTrustBase() *types.RootTrustBaseV1     { return x.trustBase.Load() }
func (x *ConsensusManager) VRTrustStore() *trustbase.TrustBaseStore { return x.trustBaseStore }
func (x *ConsensusManager) VRProtocol() Q3Authority                 { return x.q3 }

// RefreshVRDuties rechecks incomplete duties after the observer durably advances or records a verified publication. The observer reads the
// same execution client as the custody proof, so a head whose proof failed because the client did not have its block is proven again now
// rather than after the cooldown, and so is one whose proof is still running and fails.
func (x *ConsensusManager) RefreshVRDuties(store *storage.BlockStore) {
	if x.duties != nil && store == x.blockStore() {
		x.dutiesMu.Lock()
		x.custodyFailedHead = custodyProofPosition{}
		x.custodyRefreshes++
		x.dutiesMu.Unlock()
		x.duties.request(true)
	}
}

// VRReadinessProjection exposes the genesis-selected roster view to the registry collector.
func (x *ConsensusManager) VRReadinessProjection() (func(q3format.BodyV3, q3format.ReceiptContext, []byte) (*q3format.ReadinessRoster, error), error) {
	if x.q3 == nil {
		return nil, nil
	}
	cfg, err := x.q3.ProtocolConfig()
	if err != nil {
		return nil, fmt.Errorf("load pinned handoff protocol: %w", err)
	}
	if !cfg.Derived() {
		return nil, nil
	}
	if x.blockStore() == nil || !x.blockStore().DerivedRules() {
		return nil, fmt.Errorf("%w: revision 4 needs a revision-4 Freeze authority", storage.ErrFreezeV3Disabled)
	}
	return func(b q3format.BodyV3, ctx q3format.ReceiptContext, preimage []byte) (*q3format.ReadinessRoster, error) {
		return q3format.ProjectHandoffReadiness(cfg, b, ctx, preimage)
	}, nil
}
func (x *ConsensusManager) VRObserveSchedule(a []rules.Activation, epoch uint64) {
	x.noteSchedule(a, epoch)
}
func (x *ConsensusManager) VRObservePending(a []rules.Activation, epoch uint64) {
	x.notePending(a, epoch)
}

func (x *ConsensusManager) VRPreferRejection(ctx context.Context, parentRound, round uint64, qc *rctypes.QuorumCert) bool {
	return x.preferRejection(ctx, parentRound, round, qc)
}

func (x *ConsensusManager) vrOpening() (storage.VROpening, bool, error) {
	if x.vr.opening != nil {
		return x.vr.opening()
	}
	return x.blockStore().CommittedVROpening()
}

// VRPrepareAllowed applies the root's refusal policy to a locally held prepare candidate.
func (x *ConsensusManager) VRPrepareAllowed(control *handoffstate.ControlState, predecessor []byte, attempt uint64, body q3format.BodyV3, round uint64, check func() error) bool {
	id := body.Identity()
	key := refusalKey(control.Network, control.Epoch, predecessor, attempt, id[:], "prepare")
	if x.skipRefused(key, round) {
		return false
	}
	if err := check(); err != nil {
		if handoffRefusalClass(err) == handoffRefusedDeterministic {
			x.noteHandoffRefused(context.Background(), key, "prepare", control.Epoch, attempt, id[:], round, err)
			return false
		}
		x.log.Debug("VR handoff: the candidate check before the Prepare is unavailable", "round", round, "error", err)
	}
	return true
}

func (x *ConsensusManager) VRRecordAllowed(raw []byte, round uint64) bool {
	r, err := storage.DecodeOrderedHandoffRecord(raw)
	return err != nil || !x.skipRefused(recordRefusalKey(r), round)
}

// VRServices are the VR-mode collaborators installed into the control executor (nil on a root that is not in VR mode).
func (x *ConsensusManager) VRServices() *storage.VRServices {
	if svc := x.blockStore().PosServices(); svc != nil {
		return svc.Registry
	}
	return nil
}

// orderHandoffView adds the next HandoffView to a proposal that orders no handoff record (proposer priority: a Prepare is preferred), once
// the leader's own residence wait for the committed opening has passed and the trial execution over the parent (the replay rule) admits
// it. The voters apply the same residence rule before voting.
//
// A root whose vote is needed may not have the opening yet, or may still be waiting. While every leader ahead of it proposes the view, no
// block is certified and nothing helps that root to catch up. So the view is ordered only when the certificate of the block's parent commits
// this root's own committed head, which gives every voter the same opening, and never right after a round that timed out.
func (x *ConsensusManager) orderHandoffView(ctx context.Context, block *rctypes.BlockData) {
	if qc := block.Qc; qc == nil || block.Round != qc.GetRound()+1 || qc.GetCommitRound() != x.blockStore().CommittedRound() || !x.vrIntentAtHand(qc.GetRound()) {
		return
	}
	x.orderHandoffViewWith(ctx, block, func(b *rctypes.BlockData) error { return x.blockStore().TrialExecute(b, x.irReqVerifier) })
}

// vrIntentAtHand reports whether the trial of a view or request over the parent finds the intent in memory. Otherwise the trial would read it
// from the execution client and hold up the leader's proposal; the output is read in the background, so a later round can order it.
func (x *ConsensusManager) vrIntentAtHand(parentRound uint64) bool {
	svc := x.VRServices()
	if x.vr == nil || svc == nil || svc.Intents == nil {
		return false
	}
	parent, err := x.blockStore().Block(parentRound)
	if err != nil {
		return false
	}
	q, on, err := x.blockStore().VRQueryAt(parent)
	if err != nil || !on {
		return false
	}
	_, _, err = svc.Intents.IntentCached(q)
	return err == nil
}

func (x *ConsensusManager) orderHandoffViewWith(ctx context.Context, block *rctypes.BlockData, trialExecute func(*rctypes.BlockData) error) {
	if x.vr == nil || block == nil || block.Payload == nil || len(block.Payload.HandoffRecords) != 0 || len(block.Payload.PosControls) >= rctypes.MaxPosControls {
		return
	}
	if x.vr.LeaderState != nil && x.vr.CanPrepare() {
		return // a complete verified certificate: the Prepare comes first, never another view
	}
	o, on, err := x.vrOpening()
	if err != nil || !on {
		return
	}
	b := o.State.Backoff
	if b.Prepared || b.Settled {
		return
	}
	var intent [32]byte
	switch {
	case b.LastView != 0:
		copy(intent[:], b.Intent)
	case o.IntentOK:
		intent = o.Intent.Digest
	default:
		return
	}
	view := b.LastView + 1
	now := x.residenceNow()
	if x.residence == nil {
		x.residence = newVRResidence(now)
	}
	if wait, held, ok := x.residence.wait(o, intent, view, now); !ok || !held || wait != 0 {
		return
	}
	d := x.VRServices().Deployment
	c := rctypes.PosControl{Registry: true, Network: d.RootNetwork, ChainID: d.ChainID, Custody: d.Registry, OrderingEpoch: block.Epoch, OrderingRound: block.Round,
		Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: intent, View: view}}
	trial := *block
	payload := *block.Payload
	payload.PosControls = append(append([]rctypes.PosControl(nil), payload.PosControls...), c)
	trial.Payload = &payload
	if err := trialExecute(&trial); err != nil {
		x.log.DebugContext(ctx, "VR handoff: the next view is not due at this parent", "view", view, "error", err)
		return
	}
	block.Payload = trial.Payload
	x.log.InfoContext(ctx, "VR handoff: proposing HandoffView", "intent", fmt.Sprintf("%x", intent[:8]), "view", view)
}

// orderPoPRequest adds the PoP request of the committed opening's intent to a proposal that orders no handoff record (#1319), once per
// intent: when the committed state holds no request of that intent and the trial execution over the parent admits it. The executor sets the
// request's cutoff from the block's root progress.
func (x *ConsensusManager) orderPoPRequest(ctx context.Context, block *rctypes.BlockData) {
	if block == nil || block.Qc == nil || !x.vrIntentAtHand(block.Qc.GetRound()) {
		return
	}
	x.orderPoPRequestWith(ctx, block, func(b *rctypes.BlockData) error { return x.blockStore().TrialExecute(b, x.irReqVerifier) })
}

func (x *ConsensusManager) orderPoPRequestWith(ctx context.Context, block *rctypes.BlockData, trialExecute func(*rctypes.BlockData) error) {
	if x.vr == nil || block == nil || block.Payload == nil || len(block.Payload.HandoffRecords) != 0 || len(block.Payload.PosControls) >= rctypes.MaxPosControls {
		return
	}
	o, on, err := x.vrOpening()
	if err != nil || !on || !o.IntentOK {
		return
	}
	intent := o.Intent.Digest
	if r := o.State.Request; r != nil && bytes.Equal(r.Intent, intent[:]) {
		return
	}
	for _, c := range block.Payload.PosControls {
		if c.Registry && (c.Op == rctypes.OpPoPRequest || c.Op == rctypes.OpHandoffView) {
			return
		}
	}
	d := x.VRServices().Deployment
	if d.StandingConsent {
		return
	}
	c := rctypes.PosControl{Registry: true, Network: d.RootNetwork, ChainID: d.ChainID, Custody: d.Registry, OrderingEpoch: block.Epoch, OrderingRound: block.Round,
		Op: rctypes.OpPoPRequest, Request: &rctypes.RequestContext{IntentDigest: intent}}
	trial := *block
	payload := *block.Payload
	payload.PosControls = append(append([]rctypes.PosControl(nil), payload.PosControls...), c)
	trial.Payload = &payload
	if err := trialExecute(&trial); err != nil {
		x.log.DebugContext(ctx, "VR handoff: the PoP request is not admitted at this parent", "intent", fmt.Sprintf("%x", intent[:8]), "error", err)
		return
	}
	block.Payload = trial.Payload
	x.log.InfoContext(ctx, "VR handoff: proposing the PoP request", "intent", fmt.Sprintf("%x", intent[:8]), "round", block.Round)
}

// vrMissCertificates are the certified handoff-PoP misses this leader can attach to an Expired rejection of resultID at attempt (#1319): the
// committed request must be of that result and attempt, and each certificate the service holds is kept only if it alone reaches the
// ordinary commit quorum by weight of the whole committee of the committed epoch. Nil when there are none.
func (x *ConsensusManager) vrMissCertificates(resultID [32]byte, attempt uint64) []rctypes.MissCertificate {
	if x.vr == nil || x.vr.LeaderState == nil {
		return nil
	}
	if svc := x.VRServices(); svc != nil && svc.Deployment.StandingConsent {
		return nil
	}
	o, on, _ := x.vrOpening() // an intent that isn't known here yet doesn't matter: the request is in the committed state
	if !on {
		return nil
	}
	r := o.State.Request
	if r == nil || !bytes.Equal(r.ResultID, resultID[:]) || r.Attempt != attempt {
		return nil
	}
	tb := x.trustBase.Load()
	if tb == nil || tb.Epoch != r.Epoch {
		return nil
	}
	var root []trust.RootMember
	for _, n := range tb.RootNodes {
		if n == nil {
			return nil
		}
		root = append(root, trust.RootMember{NodeID: n.NodeID, Key: n.SigKey, Weight: n.Stake})
	}
	committee, threshold, err := storage.MissCommittee(root, tb.QuorumThreshold)
	if err != nil {
		return nil
	}
	digest, err := r.Digest()
	if err != nil {
		return nil
	}
	keys := map[string][]byte{}
	for _, m := range committee {
		keys[m.NodeID] = m.Key
	}
	var out []rctypes.MissCertificate
	for _, c := range x.vr.MissCertificates(*r) {
		// keep only the signers this committee recognizes with a valid statement (one stale key must not cost the whole certificate), then
		// require the quorum of what is left
		msg, err := possession.MissStatementBytes(digest, c.StakingID)
		if err != nil {
			continue
		}
		trimmed := possession.MissCertificate{StakingID: c.StakingID}
		for _, s := range c.Sigs {
			if key, ok := keys[s.NodeID]; ok && possession.VerifySignature(key, s.Sig, msg) == nil {
				trimmed.Sigs = append(trimmed.Sigs, s)
			}
		}
		if len(trimmed.Sigs) == 0 {
			continue
		}
		if _, err := possession.VerifyMissCertificates(*r, []possession.MissCertificate{trimmed}, committee, threshold); err != nil {
			continue
		}
		mc := rctypes.MissCertificate{StakingID: trimmed.StakingID}
		for _, s := range trimmed.Sigs {
			mc.Sigs = append(mc.Sigs, rctypes.MissSig{NodeID: s.NodeID, Sig: bytes.Clone(s.Sig)})
		}
		out = append(out, mc)
	}
	return out
}

// installVRCandidate writes the staged members and candidate digest of a verified candidate (under the operator barrier).
func (x *ConsensusManager) InstallVRCandidate(b q3format.BodyV3, identities []assignment.Identity, digest [32]byte, attempt uint64) error {
	return x.operator(func() error {
		if x.q3 == nil {
			return fmt.Errorf("%w: no Q3 history to stage into", ErrVRHandoff)
		}
		cfg, err := x.q3.ProtocolConfig()
		if err != nil {
			return errors.Join(ErrVRHandoff, err)
		}
		old := x.trustBase.Load()
		if old == nil || b.Config != cfg || b.Network != uint64(old.NetworkID) || b.Epoch != old.Epoch+1 {
			return fmt.Errorf("%w: the candidate is not the next epoch of this chain", ErrVRHandoff)
		}
		self := false
		for _, m := range b.Members {
			self = self || m.NodeID == x.id.String()
		}
		if !self {
			return fmt.Errorf("%w: this node is not a member of the successor committee", ErrVRHandoff)
		}
		ids, roots := devStagedExtras(identities, b.Members)
		x.storeStagedEVM(b.Epoch, assignment.Candidate{Identities: ids}, roots)
		x.q3Staged.Store(&Q3Staged{CandidateDigest: digest, BodyID: b.Identity(), Attempt: attempt, Config: b.Config.Identity()})
		return nil
	})
}

// stageVRIntentMembers stores the staged successor's members for the root epoch (nothing, with epoch 0, clears them). It never touches the
// digest a verified candidate staged (Q3Staged).
func (x *ConsensusManager) StageVRIntentMembers(epoch uint64, ids []assignment.Identity, roots []trust.Member) error {
	return x.operator(func() error {
		if epoch == 0 {
			x.q3StagedEVM.Store(nil)
			x.q3Staged.Store(nil)
			return nil
		}
		if old := x.trustBase.Load(); old == nil || epoch != old.Epoch+1 {
			return fmt.Errorf("%w: the intent's successor is not the next epoch of this chain", ErrVRHandoff)
		}
		ids, roots = devStagedExtras(ids, roots)
		x.storeStagedEVM(epoch, assignment.Candidate{Identities: ids}, roots)
		return nil
	})
}
