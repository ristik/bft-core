package registry

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

// CandidateV6Version is the candidate version in VR mode.
const CandidateV6Version uint64 = 6

// CandidateDomain is evmassign's candidate domain, unchanged.
const CandidateDomain = "UNICITY_H3_EVM_ASSIGNMENT_CANDIDATE"

// RegistryChange is one bound VR change in candidate v6, with the root-derived verdict.
type RegistryChange struct {
	_       struct{} `cbor:",toarray"`
	ID      uint64   `json:"id"`
	Kind    uint64   `json:"kind"`
	Payload []byte   `json:"payload"`
	Verdict uint64   `json:"verdict"`
}

// CandidateV6 is candidate v5 (evmassign.Candidate, field for field and in the same order) with Version 6, SourceRef the 32-byte VR
// resultId, Changes empty (encoded as CBOR null: the aggregator changes are derived from the Accepted RegistryChanges at verification,
// so payloads appear only once), and RegistryChanges appended as the twentieth field.
type CandidateV6 struct {
	_                  struct{} `cbor:",toarray"`
	Version            uint64
	Kind               uint64
	Network            uint64
	Predecessor        []byte
	Attempt            uint64
	RootMembers        []epochtrust.RootMember
	OldShardEpoch      uint64
	OldActiveHash      []byte
	Assignment         []byte
	PoPs               []assignment.PoP
	Supersedes         *assignment.Supersession
	Bindings           []epochtrust.Binding
	Identities         []assignment.Identity
	Authorization      *assignment.Authorization
	ReplacedAssignment []byte
	Changes            []assignment.Change
	SourceRef          []byte
	RegistryChanges    []RegistryChange
	Standing           []assignment.StandingReference `cbor:"-"`
	Quality            []byte                         `cbor:"-"`
}

// DerivedChangeKind maps a VR root-side kind to the evmassign candidate change kind it is derived into.
var DerivedChangeKind = map[uint8]uint64{KindReplaceAggregator: 1, KindAddPartition: 2, KindUpdatePartition: 3}

// CheckRegistryChanges is the stateless shape of a candidate's RegistryChanges list: the bounds (CheckRegistryBounds), a defined root
// verdict, EVM-side and membership kinds (1, 3, 4, 5, 10) Accepted, and at most one entry per binding scope (ChangeScope: one per
// singleton kind, one per shard across kinds 6 and 8, one per partition for kind 7, one per rule for kind 9), since VR's binding
// selection defers every second change of a scope.
func CheckRegistryChanges(rc []RegistryChange) error {
	if err := CheckRegistryBounds(rc); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, c := range rc {
		k := uint8(c.Kind)
		if c.Verdict > uint64(VerdictCeiling) {
			return fmt.Errorf("%w: verdict %d", vrword.ErrRange, c.Verdict)
		}
		switch k {
		case KindSetModule, KindSetGovernor, KindCommitteeLimits, KindFeeParams, KindForceRemove:
			if c.Verdict != uint64(VerdictAccepted) {
				return fmt.Errorf("%w: kind %d must be Accepted", vrword.ErrRange, k)
			}
		}
		scope, err := ChangeScope(k, c.Payload)
		if err != nil {
			continue // an unreadable scope is the fold's Malformed verdict; VR never binds it twice in one output
		}
		if scope != "" {
			if seen[scope] {
				return fmt.Errorf("%w: second change of scope %s", vrword.ErrRange, scope)
			}
			seen[scope] = true
		}
	}
	return nil
}

// CheckRegistryBounds: strictly ascending nonzero ids, at most 16 entries, at most 8 root-side, each payload at most 16 KiB and in
// total at most 64 KiB, a bindable kind (never ModuleAction). A SetParameters is alone, because the registry makes a result of its own for it.
func CheckRegistryBounds(rc []RegistryChange) error {
	if len(rc) > MaxBoundTotal {
		return fmt.Errorf("%w: %d registry changes", vrword.ErrOversize, len(rc))
	}
	root, total := 0, 0
	for i, c := range rc {
		if i > 0 && rc[i-1].ID >= c.ID {
			return vrword.ErrOrder
		}
		if c.ID == 0 || c.Kind == 0 || c.Kind > uint64(KindSetStakeValues) || c.Kind == uint64(KindModuleAction) {
			return fmt.Errorf("%w: change kind %d", vrword.ErrUnknownKind, c.Kind)
		}
		if c.Kind == uint64(KindSetParameters) && len(rc) != 1 {
			return fmt.Errorf("%w: SetParameters beside another change", vrword.ErrRange)
		}
		if len(c.Payload) > MaxChangePayload {
			return vrword.ErrOversize
		}
		total += len(c.Payload)
		if RootSide(uint8(c.Kind)) {
			root++
		}
	}
	if root > MaxBoundRootSide || total > MaxBoundPayload {
		return fmt.Errorf("%w: binding bounds", vrword.ErrOversize)
	}
	return nil
}

// RejectedBitmap is the Boundary bitmap: bit i set iff the i-th entry is not Accepted.
func RejectedBitmap(rc []RegistryChange) uint16 {
	var b uint16
	for i, c := range rc {
		if c.Verdict != uint64(VerdictAccepted) {
			b |= 1 << uint(i)
		}
	}
	return b
}

// Encode is the canonical CBOR [domain, candidate]; only the v6-specific shape is checked here (VT-05a adds the v5 lifecycle checks).
func (c CandidateV6) Encode() ([]byte, error) {
	if c.Version == assignment.QualityCandidateVersion {
		base := c
		base.Version = CandidateV6Version
		base.Quality = nil
		raw, err := base.Encode()
		if err != nil {
			return nil, err
		}
		v := V5Of(c)
		if err = v.AttachQuality(c.Version, c.Quality); err != nil {
			return nil, err
		}
		if !bytes.Equal(c.SourceRef, v.Authorization.ResultID) {
			return nil, assignment.ErrQualityResult
		}
		return assignment.WrapQualityCandidate(raw, c.Version, c.Quality)
	}
	if c.Version == assignment.StandingCandidateVersion || c.Version == assignment.QualityStandingVersion {
		if c.Changes != nil {
			return nil, fmt.Errorf("%w: registry candidate carries direct changes", vrword.ErrCanonical)
		}
		if err := CheckRegistryChanges(c.RegistryChanges); err != nil {
			return nil, err
		}
		return c.standingCandidate().Encode()
	}
	if c.Version != CandidateV6Version || len(c.Quality) != 0 || len(c.SourceRef) != 32 || vrword.IsZero(c.SourceRef) || c.Changes != nil || len(c.Standing) != 0 {
		return nil, fmt.Errorf("%w: candidate v6 shape", vrword.ErrCanonical)
	}
	if err := CheckRegistryChanges(c.RegistryChanges); err != nil {
		return nil, err
	}
	c = c.canonicalLists()
	b, err := types.Cbor.Marshal([]any{CandidateDomain, c})
	if err != nil {
		return nil, err
	}
	if len(b) > assignment.MaxCandidateBytes {
		return nil, vrword.ErrOversize
	}
	return b, nil
}

func (c CandidateV6) standingCandidate() assignment.StandingCandidate {
	changes := make([]assignment.RegistryChangeView, len(c.RegistryChanges))
	for i, rc := range c.RegistryChanges {
		changes[i] = assignment.RegistryChangeView{ID: rc.ID, Kind: rc.Kind, Payload: rc.Payload, Verdict: rc.Verdict}
	}
	return assignment.StandingCandidate{
		Candidate: V5Of(c), SourceRef: c.SourceRef, RegistryChanges: changes, References: c.Standing,
	}
}

// canonicalLists encodes every list field as an array, empty or not; only Changes is null. A decoded null therefore never re-encodes
// to the bytes read, so DecodeCandidateV6 refuses it.
func (c CandidateV6) canonicalLists() CandidateV6 {
	if c.RootMembers == nil {
		c.RootMembers = []epochtrust.RootMember{}
	}
	if c.PoPs == nil {
		c.PoPs = []assignment.PoP{}
	}
	if c.Bindings == nil {
		c.Bindings = []epochtrust.Binding{}
	}
	if c.Identities == nil {
		c.Identities = []assignment.Identity{}
	}
	if c.RegistryChanges == nil {
		c.RegistryChanges = []RegistryChange{}
	}
	return c
}

// Digest is SHA-256 of Encode, the candidate digest.
func (c CandidateV6) Digest() ([32]byte, error) {
	b, err := c.Encode()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// DecodeCandidateV6 accepts exactly the canonical encoding.
func DecodeCandidateV6(data []byte) (CandidateV6, error) {
	if base, q, err := assignment.UnwrapQualityCandidate(data, assignment.QualityCandidateVersion, CandidateV6Version); err == nil {
		c, err := decodeLegacyCandidateV6(base)
		if err != nil {
			return CandidateV6{}, err
		}
		v := V5Of(c)
		if err = v.AttachQuality(assignment.QualityCandidateVersion, q); err != nil {
			return CandidateV6{}, err
		}
		if !bytes.Equal(c.SourceRef, v.Authorization.ResultID) {
			return CandidateV6{}, assignment.ErrQualityResult
		}
		c.Version = v.Version
		c.Quality = v.Quality
		c.Identities = v.Identities
		c.Authorization = v.Authorization
		return c, nil
	}
	return decodeLegacyCandidateV6(data)
}

func decodeLegacyCandidateV6(data []byte) (CandidateV6, error) {
	var w struct {
		_      struct{} `cbor:",toarray"`
		Domain string
		Body   CandidateV6
	}
	if len(data) == 0 || len(data) > assignment.MaxCandidateBytes {
		return CandidateV6{}, vrword.ErrLength
	}
	if err := types.Cbor.Unmarshal(data, &w); err != nil || w.Domain != CandidateDomain || w.Body.Version != CandidateV6Version {
		return CandidateV6{}, vrword.ErrCanonical
	}
	again, err := w.Body.Encode()
	if err != nil {
		return CandidateV6{}, err
	}
	if !bytes.Equal(again, data) {
		return CandidateV6{}, vrword.ErrCanonical
	}
	return w.Body, nil
}

// DecodeCandidate decodes the registry candidate of the given protocol profile.
func DecodeCandidate(data []byte, standing bool) (CandidateV6, error) {
	if !standing {
		return DecodeCandidateV6(data)
	}
	s, err := assignment.DecodeStandingCandidate(data)
	if err != nil {
		return CandidateV6{}, err
	}
	v := s.Candidate
	c := CandidateV6{
		Version: assignment.StandingCandidateVersion, Quality: v.Quality, Kind: v.Kind, Network: v.Network, Predecessor: v.Predecessor,
		Attempt: v.Attempt, RootMembers: v.RootMembers, OldShardEpoch: v.OldShardEpoch, OldActiveHash: v.OldActiveHash,
		Assignment: v.Assignment, Supersedes: v.Supersedes, Bindings: v.Bindings, Identities: v.Identities,
		Authorization: v.Authorization, SourceRef: s.SourceRef, Standing: s.References,
		RegistryChanges: make([]RegistryChange, len(s.RegistryChanges)),
	}
	if v.Version == assignment.QualityStandingVersion {
		c.Version = v.Version
	}
	for i, rc := range s.RegistryChanges {
		c.RegistryChanges[i] = RegistryChange{ID: rc.ID, Kind: rc.Kind, Payload: rc.Payload, Verdict: rc.Verdict}
	}
	if err := CheckRegistryChanges(c.RegistryChanges); err != nil {
		return CandidateV6{}, err
	}
	return c, nil
}

// DecodeCandidateView reads either registry codec for a parent-authenticated
// intent or an already committed candidate. Admission selects the pinned codec.
func DecodeCandidateView(data []byte) (CandidateV6, error) {
	if c, err := DecodeCandidateV6(data); err == nil {
		return c, nil
	}
	return DecodeCandidate(data, true)
}

// DecodeCandidateForProfile only accepts the codec pinned by the deployment.
func DecodeCandidateForProfile(data []byte, standing bool, quality uint8) (CandidateV6, error) {
	c, err := DecodeCandidate(data, standing)
	if err != nil {
		return CandidateV6{}, err
	}
	if !c.MatchesProfile(standing, quality) {
		return CandidateV6{}, vrword.ErrCanonical
	}
	return c, nil
}

func (c CandidateV6) MatchesProfile(standing bool, quality uint8) bool {
	want := uint64(CandidateV6Version)
	if standing {
		want = assignment.StandingCandidateVersion
	}
	if quality != 0 {
		want = assignment.QualityCandidateVersion
		if standing {
			want = assignment.QualityStandingVersion
		}
	}
	if c.Version != want {
		return false
	}
	if quality == 0 {
		return len(c.Quality) == 0
	}
	q, err := assignment.DecodeQualityResult(c.Quality)
	return err == nil && q.Policy.Profile == quality
}

func (c CandidateV6) IsStanding() bool {
	return c.Version == assignment.StandingCandidateVersion || c.Version == assignment.QualityStandingVersion
}
