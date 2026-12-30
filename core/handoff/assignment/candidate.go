package assignment

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sort"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-go-base/types"
)

// CandidateVersion is the only encoding of an assignment-bearing candidate.
// The legacy root-only operator candidate (version 1) is unchanged.
const CandidateVersion uint64 = 5

// MaxCandidateBytes bounds the retained preimage: it is carried once in the
// freeze companion and the handoff bundle, never in the root-input D[] payload.
const MaxCandidateBytes = 256 * 1024

const candidateDomain = "UNICITY_H3_EVM_ASSIGNMENT_CANDIDATE"

// Supersession binds a replacement of an installed, still unacknowledged
// assignment on the same frozen parent. The base is the registry assignment
// authenticated from P; the chain commits the already committed steps from
// the base up to and including SupersededH.
type Supersession struct {
	_               struct{} `cbor:",toarray"`
	SupersededH     []byte   // record ID of the latest committed H being replaced
	BaseRootEpoch   uint64   // registry assignment.rootEpoch at P
	BaseShardEpoch  uint64   // registry assignment.epoch at P
	BaseActiveHash  []byte   // registry assignment.activeConfHash at P
	ChainLen        uint64   // committed steps from the base through SupersededH
	ChainCommitment []byte   // ChainCommit over those steps
}

// Candidate is the one byte sequence fixed before root endorsements are
// collected. Its digest is the existing 32-byte candidate hash that D4's
// candidate context, and so TrustBaseBodyV2.ChangeRecordHash, binds.
type Candidate struct {
	_             struct{} `cbor:",toarray"`
	Version       uint64
	Kind          uint64 // KindPrimary or KindRecovery
	Network       uint64
	Predecessor   []byte // predecessor root BodyID
	Attempt       uint64
	RootMembers   []epochtrust.RootMember
	OldShardEpoch uint64
	OldActiveHash []byte // full hash of the installed configuration being replaced
	Assignment    []byte // canonical CBOR of the successor PDR, EpochStart zero
	PoPs          []PoP
	Supersedes    *Supersession
	Bindings      []epochtrust.Binding // one per successor root member, sorted by RootNodeID
	// Identities are the frozen identity records, sorted by StakingID: the one authenticated description of the coupled set that
	// RootMembers, Bindings and the successor validators must agree with, operator payees included.
	Identities []Identity
	// Authorization is the recovery authorization (K) both kinds carry; ReplacedAssignment is set by a recovery only.
	Authorization      *Authorization
	ReplacedAssignment []byte
	Changes            []Change // aggregator validator replacements, at most one per shard (kind 1 only)
	SourceRef          []byte   // reserved: must be empty
	Quality            []byte   `cbor:"-"` // exact extension, encoded by the governed envelope
	// Parameters marks the registry's own result for a timing record, by the registry changes of the encoding this candidate was read
	// from. Such a result keeps the committee and the observations about it.
	Parameters bool `cbor:"-"`
}

// Lifecycle is the candidate's kind-defining part.
func (c Candidate) Lifecycle() Lifecycle {
	return Lifecycle{Kind: c.Kind, Identities: c.Identities, Authorization: c.Authorization, ReplacedAssignment: c.ReplacedAssignment, Quality: c.Quality}
}

// PoPContext is the context every possession proof of this candidate signs.
func (c Candidate) PoPContext() (PoPContext, error) {
	pop := PoPContext{Network: c.Network, Attempt: c.Attempt}
	if len(c.Predecessor) != 32 {
		return pop, ErrCandidate
	}
	copy(pop.Predecessor[:], c.Predecessor)
	digest, err := IdentitiesDigest(c.Identities)
	if err != nil {
		return pop, err
	}
	pop.Identities = digest
	return pop, nil
}

// VerifyCandidatePoPs verifies the possession proofs of a primary candidate under the context it carries. A recovery carries none.
func VerifyCandidatePoPs(c Candidate, succ *types.PartitionDescriptionRecord) error {
	pop, err := c.PoPContext()
	if err != nil {
		return err
	}
	return VerifyPoPs(pop, succ, c.PoPs)
}

func (c Candidate) Encode() ([]byte, error) {
	if c.Version == QualityRecoveryVersion {
		base := c
		base.Version = CandidateVersion
		base.Quality = nil
		raw, err := base.Encode()
		if err != nil {
			return nil, err
		}
		if err = c.AttachQuality(QualityRecoveryVersion, c.Quality); err != nil {
			return nil, err
		}
		return WrapQualityCandidate(raw, QualityRecoveryVersion, c.Quality)
	}
	if c.Version != CandidateVersion || len(c.Quality) != 0 {
		return nil, ErrCandidate
	}
	if err := c.Lifecycle().validShape(len(c.PoPs)); err != nil {
		return nil, errors.Join(ErrCandidate, err)
	}
	b, err := types.Cbor.Marshal([]any{candidateDomain, c})
	if err != nil || len(b) > MaxCandidateBytes {
		return nil, ErrCandidate
	}
	return b, nil
}

// Digest is the candidate hash carried in the approval, the freeze companion
// and the D3 body's change-record context.
func (c Candidate) Digest() ([32]byte, error) {
	b, err := c.Encode()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// DecodeCandidate accepts exactly one canonical encoding.
func DecodeCandidate(data []byte) (Candidate, error) {
	if base, q, err := UnwrapQualityCandidate(data, QualityRecoveryVersion, CandidateVersion); err == nil {
		c, err := decodeLegacyCandidate(base)
		if err != nil {
			return Candidate{}, err
		}
		if err = c.AttachQuality(QualityRecoveryVersion, q); err != nil {
			return Candidate{}, err
		}
		return c, nil
	}
	return decodeLegacyCandidate(data)
}

func decodeLegacyCandidate(data []byte) (Candidate, error) {
	var c Candidate
	if len(data) == 0 || len(data) > MaxCandidateBytes {
		return c, ErrCandidate
	}
	var wrapper struct {
		_      struct{} `cbor:",toarray"`
		Domain string
		Body   Candidate
	}
	if err := types.Cbor.Unmarshal(data, &wrapper); err != nil || wrapper.Domain != candidateDomain {
		return c, ErrCandidate
	}
	canonical, err := wrapper.Body.Encode()
	if err != nil || !bytes.Equal(canonical, data) {
		return c, ErrCandidate
	}
	return wrapper.Body, nil
}

// Successor decodes and canonically checks the carried successor PDR.
func (c Candidate) Successor() (*types.PartitionDescriptionRecord, error) {
	var pdr types.PartitionDescriptionRecord
	if len(c.Assignment) == 0 || types.Cbor.Unmarshal(c.Assignment, &pdr) != nil {
		return nil, epochtrust.ErrAssignment
	}
	again, err := types.Cbor.Marshal(&pdr)
	if err != nil || !bytes.Equal(again, c.Assignment) {
		return nil, epochtrust.ErrAssignment
	}
	return epochtrust.CanonicalPDR(&pdr), nil
}

// NewCandidate assembles the candidate. PoPs must already be collected: every
// successor key signs PoPMessage for this context before propose.
func NewCandidate(c PoPContext, root []epochtrust.RootMember, current, succ *types.PartitionDescriptionRecord,
	pops []PoP, supersedes *Supersession, bindings []epochtrust.Binding, lc Lifecycle, changes []Change) (Candidate, error) {
	return NewCandidateWith(epochtrust.UnitRules, c, root, current, succ, pops, supersedes, bindings, lc, changes)
}

// NewCandidateWith is NewCandidate with the successor's validator set checked under the rules r.
func NewCandidateWith(r epochtrust.Rules, c PoPContext, root []epochtrust.RootMember, current, succ *types.PartitionDescriptionRecord,
	pops []PoP, supersedes *Supersession, bindings []epochtrust.Binding, lc Lifecycle, changes []Change) (Candidate, error) {
	if err := ValidateSuccessorWith(r, current, succ); err != nil {
		return Candidate{}, err
	}
	if err := epochtrust.ValidateCoupling(root, succ, bindings); err != nil {
		return Candidate{}, err
	}
	if len(lc.Quality) != 0 {
		if err := ValidateIdentityProjection(lc.Identities, root, succ, bindings); err != nil {
			return Candidate{}, err
		}
	} else if err := ValidateIdentities(lc.Identities, root, succ, bindings); err != nil {
		return Candidate{}, err
	}
	digest, err := IdentitiesDigest(lc.Identities)
	if err != nil {
		return Candidate{}, err
	}
	c.Identities = digest
	if lc.Kind == KindPrimary {
		if err := VerifyPoPs(c, succ, pops); err != nil {
			return Candidate{}, err
		}
	}
	old, err := epochtrust.PDRHash(current)
	if err != nil {
		return Candidate{}, err
	}
	raw, err := types.Cbor.Marshal(epochtrust.CanonicalPDR(succ))
	if err != nil {
		return Candidate{}, err
	}
	out := Candidate{Version: CandidateVersion, Kind: lc.Kind, Network: c.Network, Predecessor: bytes.Clone(c.Predecessor[:]),
		Attempt: c.Attempt, RootMembers: root, OldShardEpoch: current.Epoch,
		OldActiveHash: old[:], Assignment: raw, PoPs: pops, Supersedes: supersedes, Bindings: bindings,
		Identities: lc.Identities, Authorization: lc.Authorization, ReplacedAssignment: lc.ReplacedAssignment, Changes: changes}
	if len(lc.Quality) != 0 {
		if err := out.AttachQuality(QualityRecoveryVersion, lc.Quality); err != nil {
			return Candidate{}, err
		}
	}
	if err := out.checkQualityProfile(succ); err != nil {
		return Candidate{}, err
	}
	if _, err := out.Encode(); err != nil {
		return Candidate{}, err
	}
	return out, nil
}

// BindingContext is what a verifier knows independently of the candidate and
// of the installed EVM configuration.
type BindingContext struct {
	PoPContext
	// SuccessorRoot is the member list of the successor trust-base body.
	SuccessorRoot []epochtrust.RootMember
	// Digest is the candidate hash the approval, companion and D3 context carry.
	Digest []byte
	// ControlPartition is the reserved control partition id, which no change may target.
	ControlPartition types.PartitionID
	// Rules are the validator weight rules of the successor assignment; nil is UnitRules. Only a verified Q3 activation sets them.
	Rules epochtrust.Rules
	// Derived says the chain runs protocol revision 4: every node ID must be a canonical peer ID (#1498) and a coupled shard's root committee
	// stays within the registry's ceiling (CheckMemberCeiling). A chain of an older tuple keeps the rules its binaries have always applied to
	// what it ordered (#1511 final review B1).
	Derived bool
}

func (b BindingContext) rules() epochtrust.Rules {
	if b.Rules == nil {
		return epochtrust.UnitRules
	}
	return b.Rules
}

// VerifyContext adds the authenticated installed EVM configuration.
type VerifyContext struct {
	BindingContext
	// Current is the authenticated installed EVM configuration.
	Current *types.PartitionDescriptionRecord
	// CurrentRoot is the old root committee; nil skips the EVM-only refusal (see VerifyInstalled).
	CurrentRoot []epochtrust.RootMember
}

// sameValidators compares the two validator sets, not their order: a successor assignment is sorted by node id (NewSuccessor), while the installed
// configuration keeps the order it was generated in (the genesis lists its validators in the order of the trust base's root nodes, which the genesis
// plan pairs by index), so a committee that did not change would otherwise always read as an EVM-only change.
func sameValidators(a, b []*types.NodeInfo) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] == nil || b[i] == nil {
			return false
		}
	}
	byID := func(nodes []*types.NodeInfo) []*types.NodeInfo {
		sorted := slices.Clone(nodes)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].NodeID < sorted[j].NodeID })
		return sorted
	}
	a, b = byID(a), byID(b)
	for i := range a {
		if a[i] == nil || b[i] == nil || a[i].NodeID != b[i].NodeID || a[i].Stake != b[i].Stake || !bytes.Equal(a[i].SigKey, b[i].SigKey) {
			return false
		}
	}
	return true
}

// sameCommittee compares two root committees as sets: the order a candidate lists its members in is not part of who they are. The
// EVM-only refusal must not depend on it (a reordered, unchanged committee would otherwise pass as a change). sameRoot, the exact
// comparison of the listed order, stays for the binding to the preimage.
func sameCommittee(a, b []epochtrust.RootMember) bool {
	if len(a) != len(b) {
		return false
	}
	byID := func(members []epochtrust.RootMember) []epochtrust.RootMember {
		sorted := slices.Clone(members)
		sort.SliceStable(sorted, func(i, j int) bool {
			if sorted[i].NodeID != sorted[j].NodeID {
				return sorted[i].NodeID < sorted[j].NodeID
			}
			return bytes.Compare(sorted[i].Key, sorted[j].Key) < 0
		})
		return sorted
	}
	return sameRoot(byID(a), byID(b))
}

func sameRoot(a, b []epochtrust.RootMember) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].NodeID != b[i].NodeID || a[i].Weight != b[i].Weight || !bytes.Equal(a[i].Key, b[i].Key) {
			return false
		}
	}
	return true
}

// VerifyBinding decodes the preimage and checks every binding that needs no
// EVM state: digest, root/attempt/parent context, no combined change, the
// successor assignment and a possession proof for every successor key.
func VerifyBinding(data []byte, v BindingContext) (Candidate, *types.PartitionDescriptionRecord, error) {
	c, err := DecodeCandidate(data)
	if err != nil {
		return Candidate{}, nil, err
	}
	digest := sha256.Sum256(data)
	if !bytes.Equal(digest[:], v.Digest) {
		return Candidate{}, nil, fmt.Errorf("%w: candidate digest", handoffstate.ErrCandidateContext)
	}
	succ, err := VerifyCandidateBinding(c, v)
	if err != nil {
		return Candidate{}, nil, err
	}
	return c, succ, nil
}

// VerifyCandidateBinding is VerifyBinding for a candidate the caller has decoded and compared with the committed digest: the view of a committed
// candidate of either generation (DecodeCommittedCandidate).
func VerifyCandidateBinding(c Candidate, v BindingContext) (*types.PartitionDescriptionRecord, error) {
	return verifyCandidateBinding(c, v, false)
}

// VerifyStandingCandidateBinding checks the installable bindings of a canonical standing candidate.
// Admission must also verify the offer references under the pinned registry at the certified parent.
func VerifyStandingCandidateBinding(s StandingCandidate, v BindingContext) (*types.PartitionDescriptionRecord, error) {
	if !v.Derived || s.Candidate.Kind != KindPrimary || len(s.References) == 0 ||
		len(s.References) != len(s.Candidate.Identities) || len(s.Candidate.PoPs) != 0 {
		return nil, ErrStandingCandidate
	}
	return verifyCandidateBinding(s.Candidate, v, true)
}

func verifyCandidateBinding(c Candidate, v BindingContext, standing bool) (*types.PartitionDescriptionRecord, error) {
	for _, check := range []struct {
		ok   bool
		what string
	}{
		{c.Network == v.Network, "network"},
		{bytes.Equal(c.Predecessor, v.Predecessor[:]), "predecessor"},
		{c.Attempt == v.Attempt, "attempt"},
	} {
		if !check.ok {
			return nil, fmt.Errorf("%w: %s", handoffstate.ErrCandidateContext, check.what)
		}
	}
	if !sameRoot(c.RootMembers, v.SuccessorRoot) {
		return nil, fmt.Errorf("%w: successor root members", handoffstate.ErrCandidateContext)
	}
	succ, err := c.Successor()
	if err != nil {
		return nil, err
	}
	if err := c.checkQualityProfile(succ); err != nil {
		return nil, err
	}
	if err := ValidateAssignmentWith(v.rules(), succ); err != nil {
		return nil, err
	}
	if v.Derived {
		if err := epochtrust.CheckNodeIDs(c.RootMembers, succ); err != nil {
			return nil, err
		}
	}
	if err := epochtrust.ValidateCoupling(c.RootMembers, succ, c.Bindings); err != nil {
		return nil, err
	}
	if err := verifyKind(c, succ, standing); err != nil {
		return nil, err
	}
	if _, err := ValidateChanges(c.Changes, c.SourceRef, v.PoPContext, v.ControlPartition); err != nil {
		return nil, err
	}
	if s := c.Supersedes; s != nil {
		if len(s.SupersededH) != 32 || len(s.BaseActiveHash) != 32 || len(s.ChainCommitment) != 32 ||
			s.ChainLen == 0 || s.BaseRootEpoch == 0 || s.BaseShardEpoch >= succ.Epoch-1 {
			return nil, fmt.Errorf("%w: supersession shape", handoffstate.ErrCandidateContext)
		}
	}
	return succ, nil
}

// RebindingOnly reports whether the successor EVM set differs from the installed one only by binding replacements of retained root
// members (#1286, astra: an EVM-key recovery is a new EVM node identity for an unchanged root entity). Each binding is checked against
// that root entity's own authorized binding in the frozen incumbent K (the candidate's Authorization, bound here to the installed
// configuration by its assignment hash): either kept exactly (node id, key, weight) or replaced by a node id and key the installed set
// does not hold, at the same weight. K's root entities are the candidate's (node id, key, weight; order-independent), the successor is
// coupled one to one (ValidateCoupling) and at least one binding is replaced. A swap of delegates between entities, an EVM validator
// added or removed without its root entity, a weight or count change and a key change under a kept node id are refused. Possession
// proofs of every successor key are VerifyBinding's; endorsement, root epoch advance and continuity are the handoff's as for any other.
func RebindingOnly(c Candidate, succ, current *types.PartitionDescriptionRecord) bool {
	replaced, ok := checkRebinding(c, succ, current)
	return ok && replaced > 0
}

// checkRebinding is RebindingOnly's per-entity check; it returns the number of replaced bindings.
func checkRebinding(c Candidate, succ, current *types.PartitionDescriptionRecord) (int, bool) {
	a := c.Authorization
	if a == nil || succ == nil || current == nil || len(a.K) != len(c.RootMembers) || len(succ.Validators) != len(current.Validators) ||
		len(current.Validators) != len(a.K) || epochtrust.ValidateCoupling(c.RootMembers, succ, c.Bindings) != nil {
		return 0, false
	}
	kd, err := IdentitiesDigest(a.K)
	if err != nil {
		return 0, false
	}
	if h, err := AssignmentHash(current, kd); err != nil || !bytes.Equal(h[:], a.BaseAssignmentHash) {
		return 0, false
	}
	kRoot := make([]epochtrust.RootMember, len(a.K))
	byRoot := make(map[string]Identity, len(a.K))
	for i, k := range a.K {
		kRoot[i] = epochtrust.RootMember{NodeID: k.RootNodeID, Key: k.RootKey, Weight: k.Weight}
		byRoot[k.RootNodeID] = k
	}
	if !sameCommittee(kRoot, c.RootMembers) {
		return 0, false
	}
	installed := make(map[string]*types.NodeInfo, len(current.Validators))
	keys := make(map[string]bool, len(current.Validators))
	for _, v := range current.Validators {
		if v == nil {
			return 0, false
		}
		installed[v.NodeID] = v
		keys[string(v.SigKey)] = true
	}
	next := make(map[string]*types.NodeInfo, len(succ.Validators))
	for _, v := range succ.Validators {
		if v == nil {
			return 0, false
		}
		next[v.NodeID] = v
	}
	replaced := 0
	for _, b := range c.Bindings {
		k, ok := byRoot[b.RootNodeID]
		v := next[b.EVMNodeID]
		old := installed[k.EVMNodeID]
		if !ok || v == nil || old == nil || !bytes.Equal(old.SigKey, k.EVMKey) {
			return 0, false
		}
		if v.NodeID == k.EVMNodeID {
			if !bytes.Equal(v.SigKey, old.SigKey) || v.Stake != old.Stake {
				return 0, false // a key or weight change under the entity's kept node id
			}
			continue
		}
		if installed[v.NodeID] != nil || keys[string(v.SigKey)] || v.Stake != old.Stake {
			return 0, false // another entity's delegate (a swap), a reused key, or a weight change
		}
		replaced++
	}
	return replaced, true
}

// VerifyInstalled checks a bound candidate against the authenticated installed
// configuration it replaces. currentRoot is the old root committee: an EVM validator change while it is unchanged is
// refused (ErrEVMOnly) unless it is only binding replacements of retained root members (RebindingOnly). A caller that has only the installed configuration (re-derivation at activation, after the
// freeze already enforced this) passes nil.
func VerifyInstalled(c Candidate, succ, current *types.PartitionDescriptionRecord, currentRoot []epochtrust.RootMember) error {
	return VerifyInstalledWith(epochtrust.UnitRules, c, succ, current, currentRoot)
}

// RecoversK reports whether c is a recovery that reinstalls exactly its authorized incumbent K over a committed, unacknowledged
// primary (#1286, review P1-1: after a rebinding primary J the committee is unchanged and only the EVM set differs, now from J to K;
// astra: "a subsequent committed recovery may reinstall the exact authorized K"). The identities are exactly K, the root entities are
// K's (node id, key, weight; order-independent), every binding is K's own and the successor EVM set is exactly K's EVM set (node id,
// key, weight). The lineage (the head's authorization, the replaced assignment, the allowance) is VerifyLifecycle's.
func RecoversK(c Candidate, succ *types.PartitionDescriptionRecord) bool {
	a := c.Authorization
	if c.Kind != KindRecovery || a == nil || succ == nil || len(a.K) == 0 || len(succ.Validators) != len(a.K) || len(c.Bindings) != len(a.K) {
		return false
	}
	kd, err1 := IdentitiesDigest(a.K)
	cd, err2 := IdentitiesDigest(c.Identities)
	if err1 != nil || err2 != nil || kd != cd {
		return false
	}
	kRoot := make([]epochtrust.RootMember, len(a.K))
	byRoot := make(map[string]Identity, len(a.K))
	for i, k := range a.K {
		kRoot[i] = epochtrust.RootMember{NodeID: k.RootNodeID, Key: k.RootKey, Weight: k.Weight}
		byRoot[k.RootNodeID] = k
	}
	if !sameCommittee(kRoot, c.RootMembers) || epochtrust.ValidateCoupling(c.RootMembers, succ, c.Bindings) != nil {
		return false
	}
	next := make(map[string]*types.NodeInfo, len(succ.Validators))
	for _, v := range succ.Validators {
		if v == nil {
			return false
		}
		next[v.NodeID] = v
	}
	for _, b := range c.Bindings {
		k, ok := byRoot[b.RootNodeID]
		v := next[b.EVMNodeID]
		if !ok || v == nil || b.EVMNodeID != k.EVMNodeID || !bytes.Equal(v.SigKey, k.EVMKey) || v.Stake != k.Weight {
			return false
		}
	}
	return true
}

// swapsAuthorizedBindings reports whether the candidate's root entities are K's and some binding names another EVM node than the
// entity's authorized one in K (an unchanged EVM set whose delegates moved between entities).
func swapsAuthorizedBindings(c Candidate) bool {
	a := c.Authorization
	kRoot := make([]epochtrust.RootMember, len(a.K))
	byRoot := make(map[string]string, len(a.K))
	for i, k := range a.K {
		kRoot[i] = epochtrust.RootMember{NodeID: k.RootNodeID, Key: k.RootKey, Weight: k.Weight}
		byRoot[k.RootNodeID] = k.EVMNodeID
	}
	if !sameCommittee(kRoot, c.RootMembers) {
		return false
	}
	for _, b := range c.Bindings {
		if byRoot[b.RootNodeID] != b.EVMNodeID {
			return true
		}
	}
	return false
}

// CheckMemberCeiling holds the registry's member ceiling over a candidate on a chain of protocol revision 4. Whether the ceiling applies is read
// from the installed configuration, which the root state commits to, and not from a setting of the node: every root has the same answer for the
// same block (#1495).
func CheckMemberCeiling(c Candidate, current *types.PartitionDescriptionRecord) error {
	if epochtrust.CouplingRequired(current) && len(c.RootMembers) > B1MaxValidators {
		return fmt.Errorf("%w: %d members, the registry imports at most %d", ErrMemberCeiling, len(c.RootMembers), B1MaxValidators)
	}
	return nil
}

// VerifyInstalledWith is VerifyInstalled under the rules r.
func VerifyInstalledWith(r epochtrust.Rules, c Candidate, succ, current *types.PartitionDescriptionRecord, currentRoot []epochtrust.RootMember) error {
	if r == nil {
		r = epochtrust.UnitRules
	}
	if err := c.checkQualityProfile(current); err != nil {
		return err
	}
	if err := ValidateSuccessorWith(r, current, succ); err != nil {
		return err
	}
	if currentRoot != nil && sameCommittee(c.RootMembers, currentRoot) {
		if !sameValidators(succ.Validators, current.Validators) {
			if !RebindingOnly(c, succ, current) && !RecoversK(c, succ) {
				return ErrEVMOnly
			}
		} else if c.Authorization != nil && swapsAuthorizedBindings(c) {
			return ErrEVMOnly // the same EVM set with delegates swapped between the authorized root entities
		}
	}
	old, err := epochtrust.PDRHash(current)
	if err != nil {
		return err
	}
	if c.OldShardEpoch != current.Epoch {
		return fmt.Errorf("%w: installed assignment epoch", handoffstate.ErrCandidateContext)
	}
	if !bytes.Equal(c.OldActiveHash, old[:]) {
		return fmt.Errorf("%w: installed assignment hash", handoffstate.ErrCandidateContext)
	}
	return nil
}

// Verify is VerifyBinding followed by VerifyInstalled.
func Verify(data []byte, v VerifyContext) (Candidate, *types.PartitionDescriptionRecord, error) {
	c, succ, err := VerifyBinding(data, v.BindingContext)
	if err != nil {
		return Candidate{}, nil, err
	}
	if err := VerifyInstalledWith(v.rules(), c, succ, v.Current, v.CurrentRoot); err != nil {
		return Candidate{}, nil, err
	}
	if v.Derived {
		if err := CheckMemberCeiling(c, v.Current); err != nil {
			return Candidate{}, nil, err
		}
	}
	return c, succ, nil
}

// Provenance is what the orchestration records beside a derived configuration:
// the committed record that activated it and the candidate it came from. It is
// an index entry, never an authority; supersession verification re-reads it only
// to name the committed chain a replacement is built on.
type Provenance struct {
	_               struct{} `cbor:",toarray"`
	RecordID        []byte   // committed H record id
	CandidateDigest []byte
	RootEpoch       uint64 // successor root epoch H activates
	Kind            uint64 // KindPrimary or KindRecovery of the committed candidate
	// Preimage is the committed candidate. It is an index copy re-verified against CandidateDigest and Kind on every decode, so the
	// lifecycle rules (incumbent, head, spent recovery allowance) are read from retained committed data, never from a local flag.
	Preimage []byte
}

func (p Provenance) Bytes() ([]byte, error) {
	if len(p.RecordID) != 32 || len(p.CandidateDigest) != 32 || p.RootEpoch < 2 {
		return nil, handoffstate.ErrCandidateContext
	}
	digest := sha256.Sum256(p.Preimage)
	c, err := DecodeCommittedCandidate(p.Preimage)
	if err != nil || !bytes.Equal(digest[:], p.CandidateDigest) || c.Kind != p.Kind {
		return nil, fmt.Errorf("%w: provenance candidate", handoffstate.ErrCandidateContext)
	}
	return types.Cbor.Marshal(p)
}

func DecodeProvenance(raw []byte) (Provenance, error) {
	var p Provenance
	if err := types.Cbor.Unmarshal(raw, &p); err != nil {
		return p, handoffstate.ErrCandidateContext
	}
	if canonical, err := p.Bytes(); err != nil || !bytes.Equal(canonical, raw) {
		return Provenance{}, handoffstate.ErrCandidateContext
	}
	return p, nil
}

// Chain describes the committed, still unacknowledged assignment steps of one
// shard, oldest first, and the acknowledged base they extend.
type Chain struct {
	BaseRootEpoch  uint64
	BaseShardEpoch uint64
	BaseActiveHash []byte
	Steps          []ChainStep
}

// ChainStep is one committed handoff in a Chain.
type ChainStep struct {
	ShardEpoch      uint64
	ConfHash        []byte
	RecordID        []byte
	CandidateDigest []byte
	RootEpoch       uint64
	Kind            uint64
	Preimage        []byte
}

// Commitment is ChainCommit over the steps' record identifiers.
func (c Chain) Commitment() ([32]byte, error) {
	ids := make([][]byte, 0, len(c.Steps))
	for _, s := range c.Steps {
		ids = append(ids, s.RecordID)
	}
	return handoffstate.ChainCommit(c.BaseRootEpoch, c.BaseShardEpoch, c.BaseActiveHash, ids)
}

// Supersession returns the candidate field binding this chain: the latest
// committed H it replaces and the acknowledged base it extends.
func (c Chain) Supersession() (*Supersession, error) {
	if len(c.Steps) == 0 {
		return nil, handoffstate.ErrCandidateContext
	}
	commit, err := c.Commitment()
	if err != nil {
		return nil, err
	}
	return &Supersession{SupersededH: bytes.Clone(c.Steps[len(c.Steps)-1].RecordID), BaseRootEpoch: c.BaseRootEpoch,
		BaseShardEpoch: c.BaseShardEpoch, BaseActiveHash: bytes.Clone(c.BaseActiveHash), ChainLen: uint64(len(c.Steps)),
		ChainCommitment: commit[:]}, nil
}

// VerifyChain checks a candidate's supersession binding against the chain read
// from the verifier's own committed history.
func VerifyChain(s *Supersession, c Chain) error {
	want, err := c.Supersession()
	if err != nil {
		return err
	}
	if s == nil || !bytes.Equal(s.SupersededH, want.SupersededH) || s.BaseRootEpoch != want.BaseRootEpoch ||
		s.BaseShardEpoch != want.BaseShardEpoch || !bytes.Equal(s.BaseActiveHash, want.BaseActiveHash) ||
		s.ChainLen != want.ChainLen || !bytes.Equal(s.ChainCommitment, want.ChainCommitment) {
		return fmt.Errorf("%w: supersession differs from the committed chain", handoffstate.ErrCandidateContext)
	}
	return nil
}

// ActivatedFromPreimage decodes a candidate preimage and applies the committed
// activation round: the configuration the shard runs from that round, whose
// Hash is the shard configuration hash the root certifies afterwards. It is
// the one derivation shared by the root and by shard nodes following handoffs.
func ActivatedFromPreimage(preimage []byte, activation uint64) (Candidate, *types.PartitionDescriptionRecord, error) {
	c, err := DecodeCommittedCandidate(preimage)
	if err != nil {
		return c, nil, err
	}
	succ, err := c.Successor()
	if err != nil {
		return c, nil, err
	}
	pdr, err := epochtrust.Activate(succ, activation)
	if err != nil {
		return c, nil, err
	}
	return c, pdr, nil
}
