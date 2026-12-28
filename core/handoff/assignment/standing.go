package assignment

import (
	"bytes"
	"errors"
	"fmt"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-go-base/types"
)

const StandingCandidateVersion = 7

var ErrStandingCandidate = errors.New("evmassign: invalid standing-consent candidate")

// StandingReference binds one captured offer, in the order of the candidate's identities.
type StandingReference struct {
	_       struct{} `cbor:",toarray"`
	Version uint64
	Digest  vrword.Word
}

// StandingCandidate is the primary candidate of the standing-consent profile.
// The storage witness authenticates its references at the frozen parent.
type StandingCandidate struct {
	Candidate       Candidate
	SourceRef       []byte
	RegistryChanges []RegistryChangeView
	References      []StandingReference
}

type standingCandidateWire struct {
	_               struct{} `cbor:",toarray"`
	Version         uint64
	Network         uint64
	Predecessor     []byte
	Attempt         uint64
	RootMembers     []epochtrust.RootMember
	OldShardEpoch   uint64
	OldActiveHash   []byte
	Assignment      []byte
	Supersedes      *Supersession
	Bindings        []epochtrust.Binding
	Identities      []Identity
	Authorization   *Authorization
	SourceRef       []byte
	RegistryChanges []RegistryChangeView
	References      []StandingReference
}

func (s StandingCandidate) Encode() ([]byte, error) {
	c := s.Candidate
	if c.Version == QualityStandingVersion {
		base := s
		base.Candidate.Version = CandidateVersion
		base.Candidate.Quality = nil
		raw, err := base.Encode()
		if err != nil {
			return nil, err
		}
		if err = c.AttachQuality(QualityStandingVersion, c.Quality); err != nil {
			return nil, err
		}
		if !bytes.Equal(s.SourceRef, c.Authorization.ResultID) {
			return nil, ErrQualityResult
		}
		return WrapQualityCandidate(raw, QualityStandingVersion, c.Quality)
	}
	if c.Version != CandidateVersion || len(c.Quality) != 0 || c.Kind != KindPrimary || c.Authorization == nil ||
		len(c.PoPs) != 0 || len(c.Changes) != 0 || len(c.SourceRef) != 0 || len(c.ReplacedAssignment) != 0 ||
		len(s.SourceRef) != DigestLen || isZero(s.SourceRef) || len(s.References) == 0 || len(s.References) > B1MaxValidators ||
		len(s.References) != len(c.Identities) || len(c.RootMembers) != len(c.Identities) || len(c.Bindings) != len(c.Identities) {
		return nil, ErrStandingCandidate
	}
	for i, ref := range s.References {
		if ref.Version == 0 || ref.Digest == (vrword.Word{}) {
			return nil, fmt.Errorf("%w: missing offer reference at seat %d", ErrStandingCandidate, i)
		}
	}
	changes := s.RegistryChanges
	if changes == nil {
		changes = []RegistryChangeView{}
	}
	w := standingCandidateWire{
		Version: StandingCandidateVersion, Network: c.Network, Predecessor: c.Predecessor,
		Attempt: c.Attempt, RootMembers: c.RootMembers, OldShardEpoch: c.OldShardEpoch,
		OldActiveHash: c.OldActiveHash, Assignment: c.Assignment, Supersedes: c.Supersedes,
		Bindings: c.Bindings, Identities: c.Identities, Authorization: c.Authorization,
		SourceRef: s.SourceRef, RegistryChanges: changes, References: s.References,
	}
	b, err := types.Cbor.Marshal([]any{candidateDomain, w})
	if err != nil || len(b) > MaxCandidateBytes {
		return nil, ErrStandingCandidate
	}
	return b, nil
}

func DecodeStandingCandidate(data []byte) (StandingCandidate, error) {
	if base, q, err := UnwrapQualityCandidate(data, QualityStandingVersion, StandingCandidateVersion); err == nil {
		s, err := decodeLegacyStandingCandidate(base)
		if err != nil {
			return StandingCandidate{}, err
		}
		if err = s.Candidate.AttachQuality(QualityStandingVersion, q); err != nil {
			return StandingCandidate{}, err
		}
		if !bytes.Equal(s.SourceRef, s.Candidate.Authorization.ResultID) {
			return StandingCandidate{}, ErrQualityResult
		}
		return s, nil
	}
	return decodeLegacyStandingCandidate(data)
}

func decodeLegacyStandingCandidate(data []byte) (StandingCandidate, error) {
	var envelope struct {
		_      struct{} `cbor:",toarray"`
		Domain string
		Body   standingCandidateWire
	}
	if len(data) == 0 || len(data) > MaxCandidateBytes {
		return StandingCandidate{}, ErrStandingCandidate
	}
	if err := types.Cbor.Unmarshal(data, &envelope); err != nil || envelope.Domain != candidateDomain ||
		envelope.Body.Version != StandingCandidateVersion {
		return StandingCandidate{}, ErrStandingCandidate
	}
	w := envelope.Body
	s := StandingCandidate{
		Candidate: Candidate{
			Version: CandidateVersion, Kind: KindPrimary, Network: w.Network, Predecessor: w.Predecessor,
			Attempt: w.Attempt, RootMembers: w.RootMembers, OldShardEpoch: w.OldShardEpoch, OldActiveHash: w.OldActiveHash,
			Assignment: w.Assignment, Supersedes: w.Supersedes, Bindings: w.Bindings, Identities: w.Identities,
			Authorization: w.Authorization, Parameters: parametersOnly(w.RegistryChanges),
		},
		SourceRef: w.SourceRef, RegistryChanges: w.RegistryChanges, References: w.References,
	}
	again, err := s.Encode()
	if err != nil || !bytes.Equal(again, data) {
		return StandingCandidate{}, ErrStandingCandidate
	}
	return s, nil
}
