package q3format_test

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func rosterOf(f *q3fixture.Fixture) (q3format.ReadinessRoster, error) {
	return q3format.SuccessorRoster(f.Body, f.Proof.Record.Attempt, [32]byte(f.Evidence.CandidateDigest), f.Candidate)
}

func direct(c *assignment.Candidate) {
	c.Changes = []assignment.Change{{Kind: assignment.ChangeReplaceShardValidators, Payload: []byte{1}}}
}

// The roster is the successor's committee as the root and its coupled shard see it, for both generations of the candidate.
func TestSuccessorRosterNamesEveryMemberAndItsValidator(t *testing.T) {
	rootOnly := q3fixture.New(t, q3fixture.Options{Derived: true})
	roster, err := rosterOf(rootOnly)
	require.NoError(t, err)
	require.Equal(t, q3format.ReadinessRoster{RootOnly: true}, roster)

	for name, o := range map[string]q3fixture.Options{"candidate v5": {Derived: true, Assignment: true}, "candidate v6": {Derived: true, Assignment: true, V6: true}} {
		f := q3fixture.New(t, o)
		roster, err := rosterOf(f)
		require.NoError(t, err, name)
		require.False(t, roster.RootOnly, name)
		require.Len(t, roster.Shards, 1, name)
		shard := roster.Shards[0]
		require.Equal(t, f.Successor.PartitionID, shard.ID.PartitionID, name)
		require.Equal(t, quorumweight.PolicyEVMWeighted, shard.Policy, name)
		require.Len(t, shard.Bindings, len(f.Body.Members), name)
		weights := map[string]uint64{}
		for _, m := range f.Body.Members {
			weights[m.NodeID] = m.Weight
		}
		validators := map[string]bool{}
		for _, b := range shard.Bindings {
			require.NotNil(t, b.Validator, name)
			require.Equal(t, weights[b.RootID], b.Validator.Stake, name)
			validators[b.Validator.NodeID] = true
			delete(weights, b.RootID)
		}
		require.Empty(t, weights, name)
		require.Len(t, validators, len(f.Successor.Validators), name)
	}
}

// Each case changes the body or the candidate; the hashes that bind them are right wherever the case is not about them.
func TestSuccessorRosterRefusesWhatNoRootCanInstall(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true})
	rootOnly := q3fixture.New(t, q3fixture.Options{Derived: true})
	other := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true})
	older := q3fixture.New(t, q3fixture.Options{UTBFinal: true, Assignment: true})
	attempt, digest := f.Proof.Record.Attempt, [32]byte(f.Evidence.CandidateDigest)
	operator, err := handoffstate.D4OperatorCandidateDigest(f.Body.Members)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		body      q3format.BodyV3
		attempt   uint64
		digest    [32]byte
		candidate []byte
		want      error
	}{
		"an older revision":                              {older.Body, attempt, [32]byte(older.Evidence.CandidateDigest), older.Candidate, q3format.ErrConfig},
		"a coupled change without its candidate":         {f.Body, attempt, digest, nil, q3format.ErrCandidateMissing},
		"a root-only change with candidate bytes":        {rootOnly.Body, attempt, [32]byte(rootOnly.Evidence.CandidateDigest), f.Candidate, q3format.ErrSuccessor},
		"the operator candidate of a coupled change":     {f.Body, attempt, operator, f.Candidate, q3format.ErrSuccessor},
		"another candidate than the digest's":            {f.Body, attempt, digest, other.Candidate, q3format.ErrSuccessor},
		"another candidate than the body's":              {f.Body, attempt, sha256.Sum256(other.Candidate), other.Candidate, q3format.ErrSuccessor},
		"another attempt":                                {f.Body, attempt + 1, digest, f.Candidate, q3format.ErrSuccessor},
		"bytes that are no candidate":                    {f.Body, attempt, sha256.Sum256([]byte("x")), []byte("x"), q3format.ErrSuccessor},
		"a candidate that is too large for every reader": {f.Body, attempt, digest, make([]byte, 1<<20+1), q3format.ErrTooLarge},
	} {
		_, err := q3format.SuccessorRoster(tc.body, tc.attempt, tc.digest, tc.candidate)
		require.ErrorIs(t, err, tc.want, name)
	}
	for name, o := range map[string]q3fixture.Options{
		"other root weights than the body's":              {CandidateRootWeights: []uint64{5, 5, 5, 5}},
		"validator weights that do not mirror the root's": {EVMWeights: []uint64{5, 5, 5, 5}},
		"a missing proof of possession":                   {MutateCandidate: func(c *assignment.Candidate) { c.PoPs = c.PoPs[1:] }},
		"a missing binding":                               {MutateCandidate: func(c *assignment.Candidate) { c.Bindings = c.Bindings[1:] }},
		"a short predecessor":                             {MutateCandidate: func(c *assignment.Candidate) { c.Predecessor = c.Predecessor[:5] }},
		"another network":                                 {MutateCandidate: func(c *assignment.Candidate) { c.Network++ }},
	} {
		o.Derived, o.Assignment = true, true
		_, err := rosterOf(q3fixture.New(t, o))
		require.ErrorIs(t, err, q3format.ErrSuccessor, name)
	}
	_, err = rosterOf(q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true, MutateCandidate: direct}))
	require.ErrorIs(t, err, q3format.ErrDirectShardChange)
}

// The verified history, which every install passes, applies the same rule to each activation of revision 4: a committed epoch whose candidate is missing or
// changes another shard itself is refused. The older revisions keep their rules.
func TestHistoryOfRevision4RequiresAnInstallableSuccessor(t *testing.T) {
	verify := func(f *q3fixture.Fixture, e q3format.Envelope) error {
		_, err := f.NewHistory(t).VerifyEnvelope(e)
		return err
	}
	without := func(f *q3fixture.Fixture) q3format.Envelope {
		e := f.Envelope
		e.Links = append([]q3format.Link(nil), e.Links...)
		e.Links[len(e.Links)-1].Preimage = nil
		return e
	}
	for name, v6 := range map[string]bool{"candidate v5": false, "candidate v6": true} {
		f := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true, V6: v6})
		require.NoError(t, verify(f, f.Envelope), name)
		require.ErrorIs(t, verify(f, without(f)), q3format.ErrCandidateMissing, name)
	}
	f := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true, MutateCandidate: direct})
	require.ErrorIs(t, verify(f, f.Envelope), q3format.ErrDirectShardChange)

	older := q3fixture.New(t, q3fixture.Options{UTBFinal: true, Assignment: true, MutateCandidate: direct})
	require.NoError(t, verify(older, older.Envelope))
	require.NoError(t, verify(older, without(older)))
}
