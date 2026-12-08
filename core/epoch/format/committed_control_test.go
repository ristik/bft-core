package q3format_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// The live stall of a coupled revision-4 activation: every root committed H and then refused its own evidence (and every peer's) with "evidence
// differs from the certified assignment commitment", because the history compared the link's candidate digest with the committed control's.
// ControlState.CandidateDigest is the endorsed state's alone (#1381): the committed control the executor writes never carries it. The
// fixture's committed control comes from the executor's own Commit transition (storage.CommittedHandoffControl), and the coupled activation
// verifies on it. On the unfixed history q3fixture.New already fails here with the stall's error. (q3fixture builds no standing candidate, so
// the standing-consent profile's primary is not among these; the check it lost was the same on every revision-4 profile.)
func TestCoupledActivationVerifiesOnTheExecutorsCommittedControl(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{
		"candidate v5": {Derived: true, Assignment: true, Weights: []uint64{1, 1, 1, 1}},
		"candidate v6": {Derived: true, Assignment: true, V6: true, Weights: []uint64{1, 1, 1, 1}},
	} {
		t.Run(name, func(t *testing.T) {
			f := q3fixture.New(t, o)
			require.Equal(t, "committed", f.Proof.Control.Phase)
			require.Empty(t, f.Proof.Control.CandidateDigest, "a committed control carries no candidate digest")
			require.NotEmpty(t, f.Candidate, "a coupled handoff")
			roster, err := q3format.SuccessorRoster(f.Body, f.Proof.Record.Attempt, [32]byte(f.Evidence.CandidateDigest), f.Candidate)
			require.NoError(t, err)
			require.False(t, roster.RootOnly)

			h, err := f.NewHistory(t).WithV3(f.Link)
			require.NoError(t, err)
			require.Equal(t, f.Body.Epoch, h.Tip().Epoch())
		})
	}
}

// Without the comparison with the committed control the candidate is still bound under the commit proof: the committed record's FrozenID and
// the body's change-record hash commit to it, so a link that presents another candidate digest, including the positive root-only one, is refused.
func TestCoupledActivationStillBindsTheCommittedCandidate(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	genesis := f.NewHistory(t)
	operator, err := handoffstate.D4OperatorCandidateDigest(f.Body.Members)
	require.NoError(t, err)

	for name, mutate := range map[string]func(*q3format.Link){
		"root-only claim": func(l *q3format.Link) { l.Evidence.CandidateDigest, l.Preimage = operator[:], nil },
		"other digest": func(l *q3format.Link) {
			l.Evidence.CandidateDigest = append([]byte{^l.Evidence.CandidateDigest[0]}, l.Evidence.CandidateDigest[1:]...)
		},
	} {
		t.Run(name, func(t *testing.T) {
			l := f.Link
			l.Evidence.CandidateDigest = append([]byte(nil), f.Link.Evidence.CandidateDigest...)
			mutate(&l)
			_, err := genesis.WithV3(l)
			require.ErrorIs(t, err, q3format.ErrBinding)
		})
	}
}
