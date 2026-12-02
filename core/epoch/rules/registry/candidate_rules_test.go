package registry

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// The supersession rule of item 5 (F6, approved by astra): an Accepted change of kind 6, 7 or 8 in a supersession is refused, a rejected
// one is allowed (it installs nothing), other kinds are unaffected, and a change the fold Accepts cannot pass labelled rejected: item 6
// refuses the false verdict.
func TestSupersessionCarriesNoAcceptedRootSideChange(t *testing.T) {
	sup := &assignment.Supersession{}
	for _, k := range []uint8{KindReplaceAggregator, KindAddPartition, KindUpdatePartition} {
		c := CandidateV6{Supersedes: sup, RegistryChanges: []RegistryChange{{ID: 5, Kind: uint64(k)}}}
		require.ErrorIs(t, supersessionChanges(c), ErrH3, "kind %d", k)
		c.RegistryChanges[0].Verdict = uint64(VerdictInvalid)
		require.NoError(t, supersessionChanges(c), "kind %d rejected: the control", k)
		c.Supersedes = nil
		c.RegistryChanges[0].Verdict = 0
		require.NoError(t, supersessionChanges(c), "kind %d outside a supersession", k)
	}
	require.NoError(t, supersessionChanges(CandidateV6{Supersedes: sup, RegistryChanges: []RegistryChange{{ID: 4, Kind: uint64(KindCommitteeLimits)}}}))

}
