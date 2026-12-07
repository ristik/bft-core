package assignment

import (
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
)

func TestStandingCodecCarriesOneOfferPerIdentity(t *testing.T) {
	s := StandingCandidate{
		Candidate: Candidate{
			Version: CandidateVersion, Kind: KindPrimary, Authorization: &Authorization{},
			RootMembers: []epochtrust.RootMember{{}}, Bindings: []epochtrust.Binding{{}}, Identities: []Identity{{}},
		},
		SourceRef:  make([]byte, DigestLen),
		References: []StandingReference{{Version: 4, Digest: vrword.Keccak([]byte("standing offer"))}},
	}
	s.SourceRef[0] = 1
	encoded, err := s.Encode()
	require.NoError(t, err)
	decoded, err := DecodeStandingCandidate(encoded)
	require.NoError(t, err)
	require.Equal(t, s.References, decoded.References)
	require.Equal(t, s.Candidate, decoded.Candidate)
	require.Empty(t, decoded.Candidate.PoPs)
	_, err = DecodeCandidate(encoded)
	require.Error(t, err)
	_, _, _, err = DecodeCandidateV6View(encoded)
	require.Error(t, err)

	s.Candidate.PoPs = []PoP{{}}
	_, err = s.Encode()
	require.ErrorIs(t, err, ErrStandingCandidate)
	s.Candidate.PoPs = nil
	s.References[0].Version = 0
	_, err = s.Encode()
	require.ErrorIs(t, err, ErrStandingCandidate)
}
