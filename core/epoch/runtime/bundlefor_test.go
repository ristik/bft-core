package q3active_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3process"
)

// evidenceOf is what consensus.Q3ActivationEvidence hands over: the fixture's link without the claim the history derives.
func evidenceOf(f *q3fixture.Fixture) (q3format.Link, []byte) {
	l := f.Link
	l.Claim = q3format.Claim{}
	return l, f.Candidate
}

func TestBundleForAssemblesTheActivationTheHistoryAuthenticates(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	p := q3process.New(t, f)
	rt := p.Start()
	link, candidate := evidenceOf(f)

	b, err := rt.BundleFor(link, f.Snapshot, candidate)
	require.NoError(t, err)
	_, env, err := q3active.DecodeBundle(mustEncode(t, b))
	require.NoError(t, err)
	require.Len(t, env.Links, 1)
	require.Equal(t, f.Claim, env.Links[0].Claim, "the claim is the history's derivation, not the caller's")
	require.Equal(t, f.Candidate, b.Candidate)

}

func TestAnAssembledBundleInstallsThroughTheJournalAndIsThenServedAsStaged(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	p := q3process.New(t, f)
	rt := p.Start()
	link, candidate := evidenceOf(f)
	b, err := rt.BundleFor(link, f.Snapshot, candidate)
	require.NoError(t, err)
	require.NoError(t, rt.Recover(context.Background()))
	require.NoError(t, rt.Activate(context.Background(), b))
	require.NoError(t, rt.Admit(f.Claim.Epoch))

	again, err := rt.BundleFor(link, f.Snapshot, candidate)
	require.NoError(t, err)
	require.Equal(t, mustEncode(t, b), mustEncode(t, again), "once staged, the journal's own bundle is what is served")
}

func TestBundleForRefusesWhatTheHistoryDoesNotAuthenticate(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	for name, tc := range map[string]struct {
		mutate func(*q3format.Link)
		want   error
	}{
		"a commit proof that is not a proof":    {func(l *q3format.Link) { l.Proof = []byte("not a proof") }, q3format.ErrFormat},
		"a receipt set that misses a member":    {func(l *q3format.Link) { l.Receipts = l.Receipts[:len(l.Receipts)-1] }, q3format.ErrReceiptMissing},
		"another frozen parent in the evidence": {func(l *q3format.Link) { l.Evidence.FrozenParent = append([]byte{9}, l.Evidence.FrozenParent...) }, q3format.ErrBinding},
	} {
		p := q3process.New(t, f)
		rt := p.Start()
		link, candidate := evidenceOf(f)
		tc.mutate(&link)
		_, err := rt.BundleFor(link, f.Snapshot, candidate)
		require.ErrorIs(t, err, tc.want, name)
	}
}

// The second activation's bundle carries its own link only (#1035): its lineage is the receiver's verified history, which holds the first.
func TestBundleForCarriesOnlyTheActivatingLink(t *testing.T) {
	first := q3fixture.New(t, q3fixture.Options{})
	second := q3fixture.New(t, q3fixture.Options{After: first})
	p := q3process.New(t, first)
	rt := p.Start()
	l1, c1 := evidenceOf(first)
	b1, err := rt.BundleFor(l1, first.Snapshot, c1)
	require.NoError(t, err)
	require.NoError(t, rt.Recover(context.Background()))
	require.NoError(t, rt.Activate(context.Background(), b1))

	l2, c2 := evidenceOf(second)
	b2, err := rt.BundleFor(l2, second.Snapshot, c2)
	require.NoError(t, err)
	_, env, err := q3active.DecodeBundle(mustEncode(t, b2))
	require.NoError(t, err)
	require.Len(t, env.Links, 1, "the envelope carries no earlier activation")
	require.EqualValues(t, 3, env.Links[0].Body.Epoch)
	require.Equal(t, second.Claim, env.Links[0].Claim)

	// a receiver that holds the first activation installs it; one that does not is told what it lacks, and stages nothing
	behind := q3process.New(t, first).Start()
	require.NoError(t, behind.Recover(context.Background()))
	require.ErrorIs(t, behind.Activate(context.Background(), b2), q3format.ErrMissingHistory)
	_, ok, err := behind.StagedBundle(3)
	require.NoError(t, err)
	require.False(t, ok)
	require.NoError(t, behind.Activate(context.Background(), b1))
	require.NoError(t, behind.Activate(context.Background(), b2))
	require.NoError(t, behind.Admit(3))
}

func mustEncode(t *testing.T, b q3active.Bundle) []byte {
	t.Helper()
	raw, err := q3active.EncodeBundle(b)
	require.NoError(t, err)
	return raw
}

// A completed activation is served from the journal alone: after the roots have moved on there is no live evidence to assemble it from,
// and a restarted process serves it too.
func TestAStagedActivationIsServedFromTheJournalWithoutLiveEvidence(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	p := q3process.New(t, f)
	rt := p.Start()

	_, ok, err := rt.StagedBundle(f.Claim.Epoch)
	require.NoError(t, err)
	require.False(t, ok, "nothing is staged before the activation")

	link, candidate := evidenceOf(f)
	b, err := rt.BundleFor(link, f.Snapshot, candidate)
	require.NoError(t, err)
	require.NoError(t, rt.Recover(context.Background()))
	require.NoError(t, rt.Activate(context.Background(), b))

	got, ok, err := rt.StagedBundle(f.Claim.Epoch)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, mustEncode(t, b), mustEncode(t, got))

	_, ok, err = rt.StagedBundle(f.Claim.Epoch + 1)
	require.NoError(t, err)
	require.False(t, ok, "another epoch is not served")

	restarted := p.Start()
	got, ok, err = restarted.StagedBundle(f.Claim.Epoch)
	require.NoError(t, err)
	require.True(t, ok, "the journal survives the restart")
	require.Equal(t, mustEncode(t, b), mustEncode(t, got))
}
