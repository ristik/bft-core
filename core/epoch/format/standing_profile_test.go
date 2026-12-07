package q3format_test

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func standingProfile(b q3format.BodyV3) q3format.BodyV3 {
	b.Config.QuorumProfile = q3format.QuorumProfileCheckpointConsent
	return b
}

// standingBytes re-encodes a fixture's primary as a standing-consent candidate: the same successor, no proofs, one offer reference per seat.
func standingBytes(t *testing.T, f *q3fixture.Fixture) []byte {
	c, err := assignment.DecodeCommittedCandidate(f.Candidate)
	require.NoError(t, err)
	c.PoPs = nil
	refs := make([]assignment.StandingReference, len(c.Identities))
	for i := range refs {
		refs[i] = assignment.StandingReference{Version: 1, Digest: vrword.Keccak([]byte("offer"), []byte{byte(i)})}
	}
	raw, err := assignment.StandingCandidate{Candidate: c, SourceRef: bytes.Repeat([]byte{0x5e}, 32), References: refs}.Encode()
	require.NoError(t, err)
	return raw
}

// The profile pins the candidate codec, never the bytes (#1546 review F1): on the standing-consent profile a primary with possession
// proofs yields no readiness roster, a standing candidate yields none on any other profile, and the exact-K recovery stays the committed
// encoding on both.
func TestSuccessorRosterPinsTheCandidateCodecToTheProfile(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"candidate v5": {Derived: true, Assignment: true}, "candidate v6": {Derived: true, Assignment: true, V6: true}} {
		f := q3fixture.New(t, o)
		_, err := rosterOf(f)
		require.NoError(t, err, name)
		_, err = q3format.SuccessorRoster(standingProfile(f.Body), f.Proof.Record.Attempt, [32]byte(f.Evidence.CandidateDigest), f.Candidate)
		require.ErrorIs(t, err, q3format.ErrSuccessor, name)
		require.ErrorIs(t, err, assignment.ErrStandingCandidate, name)
	}

	f := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true})
	raw := standingBytes(t, f)
	_, err := q3format.SuccessorRoster(f.Body, f.Proof.Record.Attempt, sha256.Sum256(raw), raw)
	require.ErrorIs(t, err, q3format.ErrSuccessor)
	require.ErrorIs(t, err, assignment.ErrStandingCandidate)

	primary := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true})
	recovery := q3fixture.New(t, q3fixture.Options{After: primary, Derived: true, Assignment: true, Recovery: true, Installed: primary.Successor})
	for _, body := range []q3format.BodyV3{recovery.Body, standingProfile(recovery.Body)} {
		roster, err := q3format.SuccessorRoster(body, recovery.Proof.Record.Attempt, [32]byte(recovery.Evidence.CandidateDigest), recovery.Candidate)
		require.NoError(t, err, body.Config.QuorumProfile)
		require.Len(t, roster.Shards, 1)
	}
}

// Replay of committed history applies the same profile rule in both directions (#1546 review F2).
func TestVerifyCommittedKindPinsTheCandidateCodecToTheProfile(t *testing.T) {
	check := func(raw []byte, standing bool) error {
		c, err := assignment.DecodeCommittedCandidate(raw)
		require.NoError(t, err)
		succ, err := c.Successor()
		require.NoError(t, err)
		return assignment.VerifyCommittedKind(raw, c, succ, standing)
	}
	primary := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true})
	require.NoError(t, check(primary.Candidate, false))
	require.ErrorIs(t, check(primary.Candidate, true), assignment.ErrStandingCandidate, "a proof-carrying primary on the standing profile")

	raw := standingBytes(t, primary)
	require.ErrorIs(t, check(raw, false), assignment.ErrStandingCandidate, "a standing candidate outside the standing profile")
	require.NoError(t, check(raw, true))

	recovery := q3fixture.New(t, q3fixture.Options{After: primary, Derived: true, Assignment: true, Recovery: true, Installed: primary.Successor})
	require.NoError(t, check(recovery.Candidate, false))
	require.NoError(t, check(recovery.Candidate, true), "the exact-K recovery stays replayable on the standing profile")
}
