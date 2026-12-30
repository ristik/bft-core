package storage

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrAssignmentHistory reports committed assignment history that is missing,
	// inconsistent or unverifiable. It refuses readiness: the genesis or a
	// retired configuration is never used instead.
	ErrAssignmentHistory = errors.New("EVM assignment history unavailable or inconsistent")
	// ErrAssignmentEvidence defers an H whose endorsed Freeze bound an assignment candidate this root does not retain (#1381): the root
	// writes nothing and does not vote until it holds bytes of the bound digest. It is also ErrAssignmentHistory.
	ErrAssignmentEvidence = fmt.Errorf("%w: the candidate the endorsed Freeze bound is not retained", ErrAssignmentHistory)
	// ErrActivationBoundary refuses an activation whose configuration does not start at the committed activation round.
	ErrActivationBoundary = errors.New("configuration start is not the committed activation round")
)

// DerivedConfigInstaller is the orchestration's internal writer. Verified
// derivation from committed history and genesis initialization are its only
// callers for the designated EVM shard.
type DerivedConfigInstaller interface {
	InstallDerivedShardConfig(conf *types.PartitionDescriptionRecord, provenance []byte) error
}

// DerivedBatchInstaller installs everything one handoff derives atomically.
type DerivedBatchInstaller interface {
	InstallDerivedShardConfigs(confs []*types.PartitionDescriptionRecord, provenance []byte) error
}

// InstallDerived installs a handoff's derived configurations: atomically when the orchestration can, else one by one.
func InstallDerived(orchestration Orchestration, confs []*types.PartitionDescriptionRecord, provenance []byte) error {
	if batch, ok := orchestration.(DerivedBatchInstaller); ok {
		return batch.InstallDerivedShardConfigs(confs, provenance)
	}
	installer, ok := orchestration.(DerivedConfigInstaller)
	if !ok {
		return fmt.Errorf("%w: orchestration cannot install a derived configuration", ErrAssignmentHistory)
	}
	for _, conf := range confs {
		if err := installer.InstallDerivedShardConfig(conf, provenance); err != nil {
			return err
		}
	}
	return nil
}

// derivedHistory is the orchestration's committed-history-derived record.
type derivedHistory interface {
	DerivedChain(partition types.PartitionID, shard types.ShardID, afterEpoch uint64) ([]assignment.ChainStep, error)
	ShardConfigByEpoch(partition types.PartitionID, shard types.ShardID, epoch uint64) (*types.PartitionDescriptionRecord, error)
}

// CommittedChain reads the committed, unacknowledged assignment steps of the
// shard from the derived history: every derived configuration above the
// acknowledged shard epoch, on the acknowledged base. An empty chain means no
// assignment is pending.
func CommittedChain(orchestration Orchestration, partition types.PartitionID, shard types.ShardID, acknowledged uint64) (assignment.Chain, error) {
	history, ok := orchestration.(derivedHistory)
	if !ok {
		return assignment.Chain{}, fmt.Errorf("%w: orchestration keeps no derived history", ErrAssignmentHistory)
	}
	steps, err := history.DerivedChain(partition, shard, acknowledged)
	if err != nil {
		return assignment.Chain{}, errors.Join(ErrAssignmentHistory, err)
	}
	if len(steps) == 0 {
		return assignment.Chain{}, nil
	}
	base, err := history.ShardConfigByEpoch(partition, shard, acknowledged)
	if err != nil || base == nil {
		return assignment.Chain{}, fmt.Errorf("%w: acknowledged configuration unavailable", ErrAssignmentHistory)
	}
	baseHash, err := trust.PDRHash(base)
	if err != nil {
		return assignment.Chain{}, err
	}
	for i, step := range steps {
		if step.ShardEpoch != acknowledged+uint64(i)+1 || step.RootEpoch != steps[0].RootEpoch+uint64(i) {
			return assignment.Chain{}, fmt.Errorf("%w: derived steps are not consecutive", ErrAssignmentHistory)
		}
	}
	return assignment.Chain{BaseRootEpoch: steps[0].RootEpoch - 1, BaseShardEpoch: acknowledged,
		BaseActiveHash: baseHash[:], Steps: steps}, nil
}

// candidateSource retains the verified H3 candidate preimages by body id.
type candidateSource interface {
	HandoffCandidate(bodyID []byte) ([]byte, error)
}

// successorTechnicalRecord derives the technical record that installing pdr
// gives the shard: the next monotone shard round, the successor epoch, the new
// set's leader and the rolled fee/stat commitments. It is what Commit binds in
// SuccessorTRHash, and exactly what the shard's next ordinary round would
// produce, so activation and ordinary progression cannot disagree.
func successorTechnicalRecord(si *ShardInfo, pdr *types.PartitionDescriptionRecord, hashAlg crypto.Hash, identities ...[]assignment.Identity) (certification.TechnicalRecord, error) {
	return successorTechnicalRecordWith(si, pdr, hashAlg, (*ShardInfo).resetTrustBase, identities...)
}

// candidateTechnicalRecord is successorTechnicalRecord for the configuration pdr that candidate c installs.
func candidateTechnicalRecord(si *ShardInfo, pdr *types.PartitionDescriptionRecord, hashAlg crypto.Hash, c assignment.Candidate) (certification.TechnicalRecord, error) {
	return deriveTechnicalRecord(si, pdr, hashAlg, (*ShardInfo).resetTrustBase, c.Parameters, c.Identities)
}

// successorTechnicalRecordWith is successorTechnicalRecord with the successor's trust base derivation supplied.
func successorTechnicalRecordWith(si *ShardInfo, pdr *types.PartitionDescriptionRecord, hashAlg crypto.Hash,
	reset func(*ShardInfo, *types.PartitionDescriptionRecord, crypto.Hash, []byte) error, identities ...[]assignment.Identity) (certification.TechnicalRecord, error) {
	return deriveTechnicalRecord(si, pdr, hashAlg, reset, false, identities...)
}

// deriveTechnicalRecord does the work of both. After a parameter result (parameters) the first service summary is the closing one instead of
// an empty one.
func deriveTechnicalRecord(si *ShardInfo, pdr *types.PartitionDescriptionRecord, hashAlg crypto.Hash,
	reset func(*ShardInfo, *types.PartitionDescriptionRecord, crypto.Hash, []byte) error, parameters bool, identities ...[]assignment.Identity) (certification.TechnicalRecord, error) {
	if si == nil || pdr == nil || si.TR.Epoch == ^uint64(0) || pdr.Epoch != si.TR.Epoch+1 {
		return certification.TechnicalRecord{}, ErrAssignmentHistory
	}
	// the one transition operation: what H commits is exactly what the first successor block installs
	next, _, err := advanceShardConfigurationWith(si, pdr, hashAlg, reset, identities...)
	if err != nil {
		return certification.TechnicalRecord{}, fmt.Errorf("deriving successor technical record: %w", err)
	}
	if si.Stat.Summary != nil {
		if len(identities) != 1 {
			return certification.TechnicalRecord{}, quality.ErrMissing
		}
		old, err := quality.DecodeSummary(si.Stat.Summary)
		if err != nil || old.RootEpoch == math.MaxUint64 {
			return certification.TechnicalRecord{}, errors.Join(quality.ErrBounds, err)
		}
		a, _, err := qualityMembers(identities[0], pdr)
		if err != nil {
			return certification.TechnicalRecord{}, err
		}
		var first quality.Summary
		if parameters {
			first, err = old.Carry(old.RootEpoch+1, pdr.Epoch, a)
		} else {
			var live *quality.State
			if live, err = quality.NewState(old.Profile, old.RootEpoch+1, a); err == nil {
				first = live.Summary(pdr.Epoch, 0)
			}
		}
		if err != nil {
			return certification.TechnicalRecord{}, err
		}
		next.Stat.Summary, err = first.Encode()
		if err != nil {
			return certification.TechnicalRecord{}, err
		}
		next.TR.StatHash, err = next.statHash(hashAlg)
		if err != nil {
			return certification.TechnicalRecord{}, err
		}
	}
	return next.TR, nil
}

func RootOnlySuccessorTRHash(si *ShardInfo, rootEpoch uint64) ([]byte, error) {
	if si == nil {
		return nil, ErrAssignmentHistory
	}
	tr, err := handoff.RecertifiedTechnicalRecord(si.TR, si.Stat, si.PrevEpochStat, rootEpoch)
	if err != nil {
		return nil, err
	}
	return tr.Hash()
}

// candidateActivatedPDR decodes a verified preimage and applies the committed
// activation round.
func candidateActivatedPDR(preimage []byte, activation uint64) (assignment.Candidate, *types.PartitionDescriptionRecord, error) {
	view, _, err := ResolveCommittedCandidate(preimage) // a candidate v6 is read through its v5 view
	if err != nil {
		return assignment.Candidate{}, nil, err
	}
	c, pdr, err := assignment.ActivatedFromPreimage(view, activation)
	if err != nil {
		return c, nil, errors.Join(ErrAssignmentHistory, err)
	}
	return c, pdr, nil
}

// DeriveActivatedPDR verifies the committed record, successor body and
// candidate preimage against each other and returns the configuration that
// activates at the record's activation round, with its provenance digest.
// The chain is: record.NextBodyID (old root quorum) <- body identity <-
// body.ChangeRecordHash <- candidate digest <- preimage. The caller supplies
// the verified frozen parent so the possession proofs are checked in context.
func DeriveActivatedPDR(record handoffstate.OrderedHandoffRecord, body trust.TrustBaseBodyV2, preimage, _ []byte) (*types.PartitionDescriptionRecord, []byte, error) {
	id := body.Identity()
	return deriveActivatedPDR(record, id[:], body.Epoch, body.EarliestActivation, body.ChangeRecordHash, preimage, weightvalidation.ModeUnit, false)
}

// deriveActivatedPDR is DeriveActivatedPDR over the facts of a body of either version: its identity, epoch, earliest activation and
// change-record hash. mode selects the validator weight rules of the successor assignment; only a verified V3 activation passes
// ModeWeighted. standing is the body's standing-consent profile, which pins the candidate codec (assignment.VerifyCommittedKind).
func deriveActivatedPDR(record handoffstate.OrderedHandoffRecord, bodyID []byte, bodyEpoch, earliest uint64, changeRecordHash, preimage []byte,
	mode weightvalidation.Mode, standing bool) (*types.PartitionDescriptionRecord, []byte, error) {
	// a VR handoff's body binds the candidate v6; its v5 view is what the rest of the derivation and the provenance index read
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(bodyID, record.NextBodyID) || bodyEpoch != record.Epoch+1 ||
		!bytes.Equal(changeRecordHash, handoffstate.D4CandidateContextHash(record.Network, record.PredecessorBodyID, record.Attempt, cc.digest[:], earliest)) {
		return nil, nil, ErrAssignmentHistory
	}
	c, pdr, err := candidateActivatedPDR(cc.view, record.ActivationRound)
	if err != nil {
		return nil, nil, err
	}
	if c.Network != record.Network || !bytes.Equal(c.Predecessor, record.PredecessorBodyID) || c.Attempt != record.Attempt {
		return nil, nil, ErrAssignmentHistory
	}
	succ, err := c.Successor()
	if err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	if err := validateAssignment(succ, mode); err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	if err := assignment.VerifyCommittedKind(cc.view, c, succ, standing); err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	digest := sha256.Sum256(cc.view)
	provenance, err := assignment.Provenance{RecordID: record.ID(), CandidateDigest: digest[:], RootEpoch: record.Epoch + 1,
		Kind: c.Kind, Preimage: cc.view}.Bytes()
	if err != nil {
		return nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	return pdr, provenance, nil
}

// validateAssignment is evmassign.ValidateAssignment under the validator weight rules of mode: the unit rules unchanged, or, for
// a verified Q3 activation, the bounded weights of the weighted rules.
func validateAssignment(succ *types.PartitionDescriptionRecord, mode weightvalidation.Mode) error {
	if mode == weightvalidation.ModeUnit {
		return assignment.ValidateAssignment(succ)
	}
	if err := weightvalidation.PDR(succ, weightvalidation.RoleEVM, mode); err != nil {
		return fmt.Errorf("%w: %v", trust.ErrAssignment, err)
	}
	if succ.EpochStart != 0 {
		return fmt.Errorf("%w: activation round is set before commit", trust.ErrEpoch)
	}
	return nil
}

// ErrRecordNotCommitted refuses a handoff record that is not a verified committed record (a freeze, an abort, a malformed record,
// or one the committed history does not vouch for) as the source of an activation. It is also ErrAssignmentHistory.
var ErrRecordNotCommitted error = &requestSentinel{"handoff record is not a verified committed record", ErrAssignmentHistory}

// CommittedHandoffs is the committed consensus history that vouches for a handoff record: the commit proof and the predecessor
// linkage against an established anchor. The record's contents agreeing with its body and candidate is not that.
type CommittedHandoffs interface {
	VerifyCommitted(record handoffstate.OrderedHandoffRecord) error
}

// ActivationFromHandoff authenticates a committed handoff (record, successor body and candidate preimage verified against each
// other by DeriveActivatedPDR) and returns the assignment it activates at record.ActivationRound, with the root identity that
// authorises it and the successor technical record digest it committed. Coupling is rechecked where the configuration
// requires it. Production policy is unit; a weighted policy is not reachable from here before Q3.
func ActivationFromHandoff(committed CommittedHandoffs, record handoffstate.OrderedHandoffRecord, body trust.TrustBaseBodyV2, preimage, frozenParent []byte, hashAlg crypto.Hash, version uint64) (*RequestActivation, error) {
	// only a verified committed record mints an activation: checked before anything is derived from its contents
	if committed == nil {
		return nil, fmt.Errorf("%w: no committed history", ErrRecordNotCommitted)
	}
	if !record.Valid() {
		return nil, fmt.Errorf("%w: kind %q", ErrRecordNotCommitted, record.Kind)
	}
	if err := committed.VerifyCommitted(record); err != nil {
		return nil, errors.Join(ErrRecordNotCommitted, err)
	}
	pdr, _, err := DeriveActivatedPDR(record, body, preimage, frozenParent)
	if err != nil {
		return nil, err
	}
	c, err := decodeCommittedCandidate(preimage)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	if trust.CouplingRequired(pdr) {
		if err := trust.ValidateCoupling(c.RootMembers, pdr, c.Bindings); err != nil {
			return nil, errors.Join(ErrAssignmentHistory, err)
		}
	}
	activation, err := newRequestActivation(pdr, hashAlg, quorumweight.PolicyUnit, nil, record.Epoch+1, record.NextBodyID, record.ActivationRound, record.SuccessorTRHash, version)
	if err != nil {
		return nil, err
	}
	activation.assignmentIdentities, activation.parameters = c.Identities, c.Parameters
	return activation, nil
}

// VerifiedActivation is the verified Q3 history's entry for an activated epoch (q3format.Entry, which only the history mints, from
// the old committee's authenticated commit). The storage package states it as an interface because q3format's own tests build on
// this package; like CommittedHandoffs it is provenance by the verifier the caller holds, and an entry that is not an activation
// (a legacy or zero one) answers Handoff false and is refused.
type VerifiedActivation interface {
	Handoff() (handoffmodel.VerifiedHandoff, handoffstate.EpochGenesis, bool)
	Epoch() uint64
	Start() uint64
	EarliestActivation() uint64
	BodyID() [32]byte
	ActivationCommitID() [32]byte
	Projection() *types.RootTrustBaseV1
}

// ActivationFromVerifiedV3 is ActivationFromHandoff for a Q3 activation, and the only way a weighted request policy is reached.
// The committed record is the verified history's own (the entry's activation record id, body and boundary must be the record's,
// so a freeze, an abort or a record the history did not mint cannot be presented), the successor assignment is validated under
// the weighted rules, the candidate's root members must be the entry's committee with its exact weights, and the EVM request
// context is the mirrored weighted one built from that coupling. A legacy entry has no weighted branch: it is refused.
func ActivationFromVerifiedV3(entry VerifiedActivation, record handoffstate.OrderedHandoffRecord, preimage []byte, hashAlg crypto.Hash, version uint64) (*RequestActivation, error) {
	commit := entry.ActivationCommitID()      // zero for a legacy or zero entry: no record has that id
	if !bytes.Equal(record.ID(), commit[:]) { // the id commits to the record's kind, epoch, boundary, body and candidate context
		return nil, fmt.Errorf("%w: the record is not the one that activated epoch %d", ErrRecordNotCommitted, entry.Epoch())
	}
	body, projection := entry.BodyID(), entry.Projection()
	profile, hasProfile := entry.(interface{ StandingConsent() bool })
	pdr, _, err := deriveActivatedPDR(record, body[:], entry.Epoch(), entry.EarliestActivation(), projection.ChangeRecordHash, preimage, weightvalidation.ModeWeighted,
		hasProfile && profile.StandingConsent())
	if err != nil {
		return nil, err
	}
	c, err := decodeCommittedCandidate(preimage)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	if len(c.RootMembers) != len(projection.RootNodes) {
		return nil, fmt.Errorf("%w: the candidate's root committee is not the activated one", ErrAssignmentHistory)
	}
	for i, m := range c.RootMembers {
		n := projection.RootNodes[i]
		if m.NodeID != n.NodeID || m.Weight != n.Stake || !bytes.Equal(m.Key, n.SigKey) {
			return nil, fmt.Errorf("%w: the candidate's root member %q is not the activated committee's", ErrAssignmentHistory, m.NodeID)
		}
	}
	if err := trust.ValidateCoupling(c.RootMembers, pdr, c.Bindings); err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	coupling := &quorumweight.Coupling{RootEpoch: entry.Epoch(), RootBodyID: bytes.Clone(body[:]), Root: c.RootMembers, Bindings: c.Bindings}
	activation, err := newRequestActivation(pdr, hashAlg, quorumweight.PolicyEVMWeighted, coupling, entry.Epoch(), body[:], record.ActivationRound, record.SuccessorTRHash, version)
	if err != nil {
		return nil, err
	}
	activation.assignmentIdentities, activation.parameters = c.Identities, c.Parameters
	return activation, nil
}

// VerifiedContinuation is a VerifiedActivation that also says whether its committed candidate is the root-only operator candidate of its
// members (q3format.Entry.RootOnly): the authenticated commitment that no shard changed.
type VerifiedContinuation interface {
	VerifiedActivation
	RootOnly() bool
}

// RequestContinuationFromVerifiedV3 is the request activation of a root epoch that leaves the shard of previous unchanged: previous's
// assignment under the next root authorization interval. It is not a new assignment or an installation. Everything but the authorising
// root epoch, body and first round is copied from previous (the configuration, its immutable request context, the protocol version and
// the original successor-record commitment); the context keeps its original coupling and weights: a root-only transition never
// re-mirrors the new root committee into the EVM shard.
//
// The entry must be the verified history's, linked to previous (adjacent root epoch, committed predecessor equal to previous's body,
// increasing first round, the record the entry's activation commit names). That the shard is unchanged is proved, not assumed: a
// root-only entry's operator-candidate commitment proves it, any other entry's retained candidate must be the committed one, must
// designate another shard and must not replace this shard's validators. Missing candidate bytes are never evidence of non-change.
func RequestContinuationFromVerifiedV3(previous *RequestActivation, entry VerifiedContinuation, preimage []byte, hashAlg crypto.Hash, version uint64) (*RequestActivation, error) {
	if previous == nil || entry == nil || previous.pdr == nil || version == 0 {
		return nil, fmt.Errorf("%w: incomplete continuation", ErrAssignmentHistory)
	}
	v, _, ok := entry.Handoff()
	if !ok {
		return nil, fmt.Errorf("%w: epoch %d is not a verified activation", ErrRecordNotCommitted, entry.Epoch())
	}
	record := v.Record
	commit := entry.ActivationCommitID()
	body := entry.BodyID()
	if !bytes.Equal(record.ID(), commit[:]) {
		return nil, fmt.Errorf("%w: the record is not the one that activated epoch %d", ErrRecordNotCommitted, entry.Epoch())
	}
	if !bytes.Equal(record.NextBodyID, body[:]) || record.Epoch+1 != entry.Epoch() || record.ActivationRound != entry.Start() {
		return nil, fmt.Errorf("%w: the record does not describe the activation of epoch %d", ErrAssignmentHistory, entry.Epoch())
	}
	if previous.rootEpoch == ^uint64(0) || entry.Epoch() != previous.rootEpoch+1 || record.ActivationRound <= previous.start ||
		!bytes.Equal(record.PredecessorBodyID, previous.rootBody) || record.Network != uint64(previous.pdr.NetworkID) || version != previous.version {
		return nil, fmt.Errorf("%w: epoch %d does not follow the root interval of the previous activation", ErrAssignmentHistory, entry.Epoch())
	}
	if !entry.RootOnly() {
		if len(preimage) == 0 {
			return nil, fmt.Errorf("%w: epoch %d: no retained candidate proves that the shard is unchanged", ErrAssignmentHistory, entry.Epoch())
		}
		// the candidate is authenticated exactly as for a real activation, then inspected for anything that touches this shard
		if _, err := ActivationFromVerifiedV3(entry, record, preimage, hashAlg, version); err != nil {
			return nil, err
		}
		c, err := decodeCommittedCandidate(preimage)
		if err != nil {
			return nil, errors.Join(ErrAssignmentHistory, err)
		}
		evm, err := c.Successor()
		if err != nil {
			return nil, errors.Join(ErrAssignmentHistory, err)
		}
		if evm.PartitionID == previous.pdr.PartitionID && evm.ShardID.Equal(previous.pdr.ShardID) {
			return nil, fmt.Errorf("%w: epoch %d changes the assignment of this shard", ErrAssignmentHistory, entry.Epoch())
		}
		for _, ch := range c.Changes {
			if ch.Kind != assignment.ChangeReplaceShardValidators {
				return nil, errors.Join(ErrAssignmentHistory, assignment.ErrUnsupportedChange)
			}
			_, succ, err := assignment.DecodeReplaceShardValidators(ch.Payload)
			if err != nil {
				return nil, errors.Join(ErrAssignmentHistory, err)
			}
			if succ.PartitionID == previous.pdr.PartitionID && succ.ShardID.Equal(previous.pdr.ShardID) {
				return nil, fmt.Errorf("%w: epoch %d replaces the validators of this shard", ErrAssignmentHistory, entry.Epoch())
			}
		}
		// a VR handoff's Accepted root-side changes are the other half of the candidate: none may touch this shard or its partition
		if ch, ok, err := registryChangeOf(preimage, previous.pdr.PartitionID, previous.pdr.ShardID); err != nil {
			return nil, err
		} else if ok {
			return nil, fmt.Errorf("%w: epoch %d changes the configuration of this shard (VR change %d of kind %d)", ErrAssignmentHistory, entry.Epoch(), ch.ID, ch.Kind)
		}
	}
	own, err := clonePDR(previous.pdr)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	// defense in depth: a faithful clone of a configuration that hashed to previous.confHash cannot differ; unreachable from a constructed previous
	hash, err := own.Hash(hashAlg)
	if err != nil || !bytes.Equal(hash, previous.confHash) {
		return nil, fmt.Errorf("%w: the copied configuration is not the previous one", ErrAssignmentHistory)
	}
	return &RequestActivation{pdr: own, confHash: hash, ctx: previous.ctx, rootEpoch: entry.Epoch(), rootBody: bytes.Clone(body[:]), start: record.ActivationRound,
		trHash: bytes.Clone(previous.trHash), version: previous.version, continuation: true, predecessorRootBody: bytes.Clone(previous.rootBody)}, nil
}

// DeriveActivatedConfigsAt is DeriveActivatedPDR, over a retained successor body of either version (rawBody), plus the configurations the same candidate installs with it: one per P85 aggregator
// validator replacement (sorted as committed) and, for a VR handoff, one per shard its Accepted root-side changes touch, installed against
// installed, the configurations in effect at the record's ordering round (the startup reconciliation of archived handoffs derives every
// committed epoch again, so it passes the orchestration's configurations of each epoch's ordering round). The EVM configuration is first;
// all are verified against the record, body and preimage, with the shared provenance. The state-dependent half of a P85 replacement (it
// replaces exactly the installed configuration of an existing non-EVM shard) is checked by the callers that hold the shard states.
func DeriveActivatedConfigsAt(record handoffstate.OrderedHandoffRecord, rawBody, preimage []byte,
	installed map[types.PartitionShardID]*types.PartitionDescriptionRecord) ([]*types.PartitionDescriptionRecord, []byte, error) {
	body, err := decodeRetainedBody(rawBody)
	if err != nil {
		return nil, nil, err
	}
	// nil is "no configurations known", refused for a VR handoff's root-side changes; an empty map is a known empty set
	confs, provenance, _, err := deriveActivatedConfigs(record, body, preimage, nil, installed)
	return confs, provenance, err
}

// retainedBody is what the derivation needs of a retained successor body of either version: its identity, epoch, earliest activation and
// change-record hash, and the validator weight rules of its assignment.
type retainedBody struct {
	id               []byte
	epoch, earliest  uint64
	changeRecordHash []byte
	mode             weightvalidation.Mode
	// derived says the body carries a tuple of protocol revision 4, which every body of its chain does (q3format.History): the rules of
	// that revision apply to what it installs. standing says that tuple is the standing-consent profile, which pins the candidate codec.
	derived, standing bool
}

const retainedV3Domain = "UNICITY_TRUSTBASE_V3"

// decodeRetainedBody reads the body retained under the committed body identity. A V2 body is decoded and validated in full, as before.
// A V3 body is a domain-tagged array whose identity is the SHA-256 of exactly these bytes: the facts the derivation reads are
// authenticated by that identity, which deriveActivatedPDR compares with the committed record's NextBodyID, and the body was
// validated in full when the verified history minted its activation. Its assignment weights are the weighted rules'.
func decodeRetainedBody(raw []byte) (retainedBody, error) {
	var outer []any
	if err := types.Cbor.Unmarshal(raw, &outer); err == nil && len(outer) == 2 {
		if domain, _ := outer[0].(string); domain == retainedV3Domain {
			fields, ok := outer[1].([]any)
			if !ok || len(fields) != 10 {
				return retainedBody{}, ErrHandoffRecord
			}
			epoch, eOK := fields[2].(uint64)
			earliest, aOK := fields[3].(uint64)
			crh, cOK := optionalD3Bytes(fields[7])
			if version, _ := fields[0].(uint64); version != 3 || !eOK || !aOK || !cOK {
				return retainedBody{}, ErrHandoffRecord
			}
			id := sha256.Sum256(raw)
			var revision uint64
			var profile string
			if config, ok := fields[9].([]any); ok && len(config) != 0 {
				revision, _ = config[0].(uint64)
				if len(config) > 5 { // the tuple's fields (q3format.ProtocolConfig): revision, network, genesis, scheme, vote codec, quorum profile, ...
					profile, _ = config[5].(string)
				}
			}
			derived := revision == q3format.ConfigRevisionDerived
			return retainedBody{id: id[:], epoch: epoch, earliest: earliest, changeRecordHash: crh, mode: weightvalidation.ModeWeighted,
				derived: derived, standing: derived && (profile == q3format.QuorumProfileCheckpointConsent || profile == q3format.QuorumProfileGovernedGenesis)}, nil
		}
	}
	body, err := DecodeHandoffBody(raw)
	if err != nil {
		return retainedBody{}, err
	}
	id := body.Identity()
	return retainedBody{id: id[:], epoch: body.Epoch, earliest: body.EarliestActivation, changeRecordHash: body.ChangeRecordHash, mode: weightvalidation.ModeUnit}, nil
}

// deriveActivatedConfigs derives everything one committed handoff installs at its activation round: the EVM configuration first, then
// one configuration per P85 aggregator replacement (sorted as committed), then, for a VR handoff, the configurations of its Accepted
// root-side changes. The latter are state-dependent (vradmit.Install over installed, the configurations of the ordering round, and the
// old checkpoint's shard states): a caller without them (nil installed) is refused a VR handoff that carries any, never given a partial
// install.
func deriveActivatedConfigs(record handoffstate.OrderedHandoffRecord, body retainedBody, preimage []byte, states map[types.PartitionShardID]*ShardInfo,
	installed map[types.PartitionShardID]*types.PartitionDescriptionRecord) ([]*types.PartitionDescriptionRecord, []byte, []assignment.DecodedChange, error) {
	evm, provenance, err := deriveActivatedPDR(record, body.id, body.epoch, body.earliest, body.changeRecordHash, preimage, body.mode, body.standing)
	if err != nil {
		return nil, nil, nil, err
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return nil, nil, nil, err
	}
	c, err := assignment.DecodeCommittedCandidate(cc.view)
	if err != nil {
		return nil, nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	var pop assignment.PoPContext
	pop.Network, pop.Attempt = c.Network, c.Attempt
	copy(pop.Predecessor[:], c.Predecessor)
	changes, err := assignment.ValidateChanges(c.Changes, c.SourceRef, pop, handoffstate.D4ControlPartition)
	if err != nil {
		return nil, nil, nil, errors.Join(ErrAssignmentHistory, err)
	}
	confs := []*types.PartitionDescriptionRecord{evm}
	for _, d := range changes {
		activated, err := trust.Activate(d.Successor, record.ActivationRound)
		if err != nil {
			return nil, nil, nil, errors.Join(ErrAssignmentHistory, err)
		}
		confs = append(confs, activated)
	}
	if len(cc.registry) != 0 {
		if installed == nil {
			return nil, nil, nil, fmt.Errorf("%w: a VR handoff's root-side changes need the installed configurations", ErrAssignmentHistory)
		}
		registry, err := installRegistryChanges(cc, c, record, evm.PartitionID, states, installed)
		if err != nil {
			return nil, nil, nil, err
		}
		confs = append(confs, registry...)
	}
	return confs, provenance, changes, nil
}

// activateEVMAssignment installs the committed successor assignment into the
// designated EVM shard at the first new-root execution boundary. epochStart is the COMMITTED activation round of the handoff
// (record.ActivationRound, the root epoch's start): every configuration it installs must start exactly there. It is deliberately not
// the round of the block that executes the boundary: that block is the first one a successor-committee leader manages to propose,
// and rounds that time out before it (a restarting committee, a faulty leader) move it past the epoch start. A shard whose
// installed configuration already equals the one in effect is untouched, which
// makes the activation idempotent: it runs once per (epoch, configuration, H).
// The successor technical record derived from the new configuration must equal
// the one H committed, or the whole checkpoint is refused.
//
// The same boundary activates every aggregator validator replacement the committed candidate names (derived, a key of
// derivedShards): their technical record advances at once and the new trust base is installed immediately, so the retired
// key's first post-boundary request is refused. Such a shard has no committed successor technical record: every root derives it
// from the same configuration and shard state, exactly as an ordinary round would.
func activateEVMAssignment(states map[types.PartitionShardID]*ShardInfo, shardConfs map[types.PartitionShardID]*types.PartitionDescriptionRecord,
	record handoffstate.OrderedHandoffRecord, epochStart uint64, hashAlg crypto.Hash, derivedShards map[types.PartitionShardID]struct{}, histories ...ConfigHistory) (map[types.PartitionShardID]*ShardInfo, error) {
	out := maps.Clone(states)
	var history ConfigHistory
	if len(histories) != 0 {
		history = histories[0]
	}
	for key, conf := range shardConfs {
		si := states[key]
		if si == nil || conf == nil {
			continue
		}
		if _, derived := derivedShards[key]; derived && conf.PartitionTypeID != trust.EVMPartitionTypeID {
			installed, err := trust.CanonicalPDR(conf).Hash(hashAlg)
			if err != nil {
				return nil, err
			}
			if bytes.Equal(installed, si.ShardConfHash) {
				continue
			}
			if conf.EpochStart != epochStart || conf.Epoch != si.TR.Epoch+1 {
				return nil, fmt.Errorf("%w: %w: shard %s configuration epoch %d starting at %d does not follow the installed epoch %d at the committed activation %d",
					ErrControlCheckpoint, ErrActivationBoundary, key, conf.Epoch, conf.EpochStart, si.TR.Epoch, epochStart)
			}
			next, _, err := advanceShardConfiguration(si, conf, hashAlg)
			if err != nil {
				return nil, err
			}
			out[key] = next
			continue
		}
		if conf.PartitionTypeID != trust.EVMPartitionTypeID {
			continue
		}
		installed, err := trust.CanonicalPDR(conf).Hash(hashAlg)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(installed, si.ShardConfHash) {
			continue
		}
		if conf.EpochStart != epochStart || conf.Epoch != si.TR.Epoch+1 {
			return nil, fmt.Errorf("%w: %w: configuration epoch %d starting at %d does not follow the installed epoch %d at the committed activation %d",
				ErrControlCheckpoint, ErrActivationBoundary, conf.Epoch, conf.EpochStart, si.TR.Epoch, epochStart)
		}
		ids, err := evmOrderIdentities(conf, history)
		if err != nil {
			return nil, err
		}
		next, _, err := advanceShardConfigurationWith(si, conf, hashAlg, (*ShardInfo).resetTrustBase, ids)
		if err != nil {
			return nil, err
		}
		digest, err := next.TR.Hash()
		if err != nil || (si.Stat.Summary == nil && !bytes.Equal(digest, record.SuccessorTRHash)) {
			return nil, fmt.Errorf("%w: committed successor technical record differs from the derived assignment", ErrControlCheckpoint)
		}
		out[key] = next
	}
	return out, nil
}

// expectedCommitSuccessorTR is the successor technical record H must commit for the frozen shard and whether H installs an assignment. The kind
// is the endorsed state's: its CandidateDigest, recorded when the Freeze was admitted, names the candidate of an assignment-bearing handoff, and
// its absence a root-only one. What this root retained is evidence only. An assignment H needs retained bytes of exactly that digest
// and is deferred with ErrAssignmentEvidence without them (or with bytes of another digest, a partial
// retention included); its record is the one the candidate's configuration derives. A root-only H commits the frozen shard's unchanged
// technical record (recertified with empty quality in the governed profile),
// which installation requires; a root-only state contradicted by a retained candidate is refused (#1381). It runs at Commit
// admission and never reads local schedules.
func expectedCommitSuccessorTR(candidates candidateSource, endorsed *handoffstate.ControlState, record handoffstate.OrderedHandoffRecord, si *ShardInfo, hashAlg crypto.Hash) ([]byte, bool, error) {
	if endorsed == nil || si == nil {
		return nil, false, ErrHandoffRecord
	}
	var preimage []byte
	if candidates != nil {
		var err error
		if preimage, err = readCandidate(candidates, record.NextBodyID); err != nil {
			return nil, false, err
		}
	}
	if len(endorsed.CandidateDigest) == 0 {
		if len(preimage) != 0 {
			return nil, false, fmt.Errorf("%w: the endorsed state names no candidate, this root retains one", ErrAssignmentEvidence)
		}
		own, err := RootOnlySuccessorTRHash(si, record.Epoch+1)
		return own, false, err
	}
	if len(preimage) == 0 {
		return nil, true, ErrAssignmentEvidence
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return nil, true, err
	}
	if !bytes.Equal(cc.digest[:], endorsed.CandidateDigest) {
		return nil, true, fmt.Errorf("%w: the retained candidate is not the one the endorsed Freeze bound", ErrAssignmentEvidence)
	}
	c, pdr, err := candidateActivatedPDR(cc.view, record.ActivationRound)
	if err != nil {
		return nil, true, err
	}
	tr, err := candidateTechnicalRecord(si, pdr, hashAlg, c)
	if err != nil {
		return nil, true, err
	}
	h, err := tr.Hash()
	return h, true, err
}

// freezeCandidateDigest is the assignment evidence an admitted P85 or V3 Freeze companion records in the endorsed state: the digest its
// successor body binds of the candidate preimage it carries, or nil for a root-only companion.
func freezeCandidateDigest(companion []byte) ([]byte, error) {
	fc, err := ParseFreezeCompanion(companion)
	if err != nil {
		return nil, ErrHandoffRecord
	}
	if len(fc.Preimage) == 0 {
		return nil, nil
	}
	cc, err := resolveCommittedCandidate(fc.Preimage)
	if err != nil {
		return nil, errors.Join(ErrHandoffRecord, err)
	}
	return cc.digest[:], nil
}

// CommitEvidence is the candidate an endorsed control binds for its H: the successor body id the candidate is retained under and its
// digest. ok is false for a control that binds none (not endorsed, or a root-only Freeze).
func CommitEvidence(c *handoffstate.ControlState) (bodyID, digest []byte, ok bool) {
	if c == nil || c.Phase != "endorsed" || len(c.CandidateDigest) != 32 {
		return nil, nil, false
	}
	r, err := decodeOrderedRecord(c.RecordBytes)
	if err != nil || len(r.NextBodyID) != 32 {
		return nil, nil, false
	}
	return r.NextBodyID, c.CandidateDigest, true
}

// AssignmentSuccessorTRHash is the successor technical record hash a leader
// commits in H for a retained candidate preimage.
func AssignmentSuccessorTRHash(si *ShardInfo, preimage []byte, activation uint64, hashAlg crypto.Hash) ([]byte, error) {
	c, pdr, err := candidateActivatedPDR(preimage, activation)
	if err != nil {
		return nil, err
	}
	tr, err := candidateTechnicalRecord(si, pdr, hashAlg, c)
	if err != nil {
		return nil, err
	}
	return tr.Hash()
}

// derivedChangeShards names the existing shards the committed candidate of H replaces the configuration of: the aggregator shards of
// its P85 validator replacements, or the shards of a VR handoff's Accepted kind 6 and 8 changes.
func derivedChangeShards(candidates candidateSource, record handoffstate.OrderedHandoffRecord) (map[types.PartitionShardID]struct{}, error) {
	if candidates == nil {
		return nil, nil
	}
	preimage, err := retainedCommittedPreimage(candidates, record.NextBodyID)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	if len(preimage) == 0 {
		return nil, nil
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return nil, err
	}
	c, err := assignment.DecodeCommittedCandidate(cc.view)
	if err != nil {
		return nil, errors.Join(ErrAssignmentHistory, err)
	}
	out := make(map[types.PartitionShardID]struct{}, len(c.Changes)+len(cc.registry))
	for _, ch := range c.Changes {
		if ch.Kind != assignment.ChangeReplaceShardValidators {
			return nil, errors.Join(ErrAssignmentHistory, assignment.ErrUnsupportedChange)
		}
		_, succ, err := assignment.DecodeReplaceShardValidators(ch.Payload)
		if err != nil {
			return nil, errors.Join(ErrAssignmentHistory, err)
		}
		out[types.PartitionShardID{PartitionID: succ.PartitionID, ShardID: succ.ShardID.Key()}] = struct{}{}
	}
	vrDerivedShards(cc, out)
	return out, nil
}
