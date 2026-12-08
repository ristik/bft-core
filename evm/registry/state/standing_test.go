package vrstate

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func TestStandingOutputAuthenticatesTheCapturedVersionAndRoster(t *testing.T) {
	resultID := vrword.Keccak([]byte("reserved result"))
	member := vrschema.Member{ID: 8, Generation: 2, Weight: 1, RawWeight: 10, Payee: [20]byte{1}}
	members := []vrschema.Member{member}
	membersDigest, err := vrschema.MembersDigest(members)
	require.NoError(t, err)
	output := vrschema.OutputRecord{
		State: vrschema.OutPublished, Attempt: 1, ReservedProgress: 1, ExpiresAtProgress: 1 + vrschema.Lifetime,
		SourceModule: [20]byte{1}, MembersDigest: membersDigest,
	}
	words, err := output.Words()
	require.NoError(t, err)
	limit, err := (vrschema.CommitteeLimits{NMin: 1, NTarget: 1, NMax: 1}).Word()
	require.NoError(t, err)
	consent := vrword.Keccak([]byte("captured consent"))
	idWord := vrword.U64(member.ID)
	domain := vrword.Keccak([]byte("UNICITY_STANDING_ROSTER_V1"))
	slots := map[vrword.Word]vrword.Word{
		vrschema.VRSlot(vrschema.SlotStandingCustody):   vrword.AddrWord([20]byte{1}),
		vrschema.VRSlot(vrschema.SlotCommitteeLimits):   limit,
		vrschema.OutputConsentSlot(resultID, member.ID): vrword.U64(3),
		vrschema.StandingOfferSlot(member.ID, 3, 0):     member.BindingRef(),
		vrschema.StandingOfferSlot(member.ID, 3, 1):     consent,
		vrschema.StandingOfferSlot(member.ID, 3, 2):     vrword.U64(2),
		vrschema.StandingOfferSlot(member.ID, 4, 0):     member.BindingRef(),
		vrschema.StandingOfferSlot(member.ID, 4, 1):     vrword.Keccak([]byte("later consent")),
		vrschema.StandingOfferSlot(member.ID, 4, 2):     vrword.U64(2),
		vrschema.StandingRosterSlot(resultID):           vrword.Keccak(domain[:], idWord[:], consent[:]),
	}
	for i, word := range words {
		slots[vrschema.OutputSlot(resultID, uint64(i))] = word
	}
	pins := Pins{Registry: vrschema.ValidatorRegistry, RegistryCode: vrCode}
	world := evmstatetest.NewWorld(t, evmstatetest.Contract{Addr: pins.Registry, CodeHash: pins.RegistryCode, Storage: slots})
	raw, err := BuildStandingOutputWitness(t.Context(), world, pins, resultID, members)
	require.NoError(t, err)
	state, err := VerifyStandingOutput(raw, world.Root(), pins, resultID, members)
	require.NoError(t, err)
	require.Equal(t, []assignment.StandingReference{{Version: 3, Digest: consent}}, state.Standing)

	tampered := slices.Clone(members)
	tampered[0].Weight++
	_, err = VerifyStandingOutput(raw, world.Root(), pins, resultID, tampered)
	require.ErrorIs(t, err, ErrState)
	legacy, _, err := BuildOutputWitness(t.Context(), world, pins, resultID)
	require.NoError(t, err)
	_, err = VerifyStandingOutput(legacy, world.Root(), pins, resultID, members)
	require.Error(t, err)

	slots[vrschema.StandingOfferSlot(member.ID, 3, 2)] = vrword.U64(1)
	wrongGeneration := evmstatetest.NewWorld(t, evmstatetest.Contract{Addr: pins.Registry, CodeHash: pins.RegistryCode, Storage: slots})
	_, err = BuildStandingOutputWitness(t.Context(), wrongGeneration, pins, resultID, members)
	require.ErrorIs(t, err, ErrState)
}
