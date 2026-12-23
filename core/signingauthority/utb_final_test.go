package signingauthority

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// An authority whose chain endorses final handoffs (#1493) moves only by an activation it has verified with both proofs, so it has no operator-trusted advance.
func TestAFinalLineageHasNoUncheckedAdvance(t *testing.T) {
	f := newFixture(t, 1)
	chain := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	genesis, protocol := chain.Old, chain.Protocol()
	enroll := f.enroll
	enroll.ShardConfHash = nil
	_, err := New(enroll, trustStub{tb: f.tb}, WithPinnedLineage(genesis, protocol), WithUncheckedAdvance())
	require.ErrorIs(t, err, ErrLineageUnverified)
	_, err = New(enroll, trustStub{tb: f.tb}, WithUncheckedAdvance(), WithPinnedLineage(genesis, protocol))
	require.ErrorIs(t, err, ErrLineageUnverified, "in either order")

	_, err = New(enroll, trustStub{tb: f.tb}, WithLineage(genesis, true), WithUncheckedAdvance())
	require.ErrorIs(t, err, ErrLineageUnverified, "the default UTB lineage also requires both proofs")
	a, err := New(enroll, trustStub{tb: f.tb}, WithLineage(genesis, false), WithUncheckedAdvance())
	require.NoError(t, err, "another chain keeps the recovery policy")
	a.Close()
}

// An authority enrolled in a later epoch takes that epoch's root trust from its operator. On a chain of the final rule it does not sign there before its own
// lineage has verified the activations up to it; on any other chain it signs as before.
func TestAFinalLineageSignsOnlyInAnEpochItHasVerified(t *testing.T) {
	const later = 2
	chain := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	genesis, protocol := chain.Old, chain.Protocol()
	for name, tc := range map[string]struct {
		lineage Option
		signs   bool
	}{
		"final rule":             {WithPinnedLineage(genesis, protocol), false},
		"default UTB lineage":    {WithLineage(genesis, true), false},
		"without signed entries": {WithLineage(genesis, false), true},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, 1)
			enroll := f.enroll
			enroll.ShardConfHash, enroll.RootEpoch = nil, PinRootEpoch(later)
			a, err := New(enroll, trustStub{tb: successorTrust(f, later)}, tc.lineage)
			require.NoError(t, err)
			t.Cleanup(a.Close)
			conf := ownConf(t, a)
			require.NoError(t, a.CompleteEnrollment(conf))
			session, err := a.ReplaceSession()
			require.NoError(t, err, "a joiner prepares before its epoch starts")

			req := successorRequest(t, f, conf, later, assignedRound)
			_, err = a.Authenticate(t.Context(), req)
			if tc.signs {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrLineageUnverified)
			_, err = a.Reserve(t.Context(), session, req)
			require.ErrorIs(t, err, ErrLineageUnverified)
			require.Error(t, a.Sign(session), "nothing is reserved, so nothing is signed")
		})
	}
}
