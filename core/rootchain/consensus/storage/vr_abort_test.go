package storage_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// A handoff in a block that got no certificate changes nothing: a sibling executes the same whether or not this root executed and retained it, the EVM
// shard goes on, and the same result is ordered again on the new branch.
func TestVRAnAbandonedHandoffChangesNothing(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	sibling := evmBlock(f, g, 12)
	extend := func() *storage.ExecutedBlock {
		b, err := storage.ExtendVerifiedForTest(g, sibling, f.orch, f.auth, f.candidates, f.svc, &evmVerifier{})
		require.NoError(t, err)
		return b
	}
	cold := extend()
	lost := f.must(g, f.handoff(g, 11, 1_010, f.freezeV5(0)))
	_, _, v5, v6, ok := storage.VRRetainedForTest(lost)
	require.True(t, ok)
	id := f.q3.Identity()
	f.candidates[string(id[:])], f.candidates["v6:"+string(id[:])] = v5, v6 // retained before the block has a certificate
	warm := extend()
	require.Equal(t, cold.RootHash, warm.RootHash, "local retention outside the branch never changes execution")
	require.Equal(t, cold.ShardState.Control.Digest(), warm.ShardState.Control.Digest())
	require.Equal(t, "idle", warm.ShardState.Control.Phase)
	require.False(t, rootState(t, warm).Backoff.Prepared)

	other := f.must(g, f.block(g, 12, 1_011, nil))
	again := f.must(other, f.handoff(other, 13, 1_012, f.freezeV5(0)))
	require.Equal(t, "committed", again.ShardState.Control.Phase)
	require.NotEqual(t, lost.ShardState.Control.RecordBytes, again.ShardState.Control.RecordBytes, "the record binds its own round")
}

// Determinism on a P85 chain: an Abort extending a prepared parent closes nothing,
// even when this root holds a retained primary candidate for the attempt's body from a Freeze on another branch.
func TestP85AbortOfAPreparedAttemptIgnoresARetainedCandidate(t *testing.T) {
	f := newVXFixture(t)
	g := f.genesis()
	g.ShardState.Control.VR = nil
	f.svc.Registry = nil
	prep := f.must(g, f.block(g, 11, 1_010, [][]byte{f.record("prepare", 0, 11).Bytes()}))
	abort := f.block(prep, 12, 1_020, [][]byte{f.record("abort", 0, 12).Bytes()})
	cold := f.must(prep, abort)
	body := f.q3.Identity()
	v5 := f.v5Bytes()
	f.candidates[string(body[:])] = v5
	warm := f.must(prep, abort)
	require.Equal(t, cold.RootHash, warm.RootHash)
	require.False(t, posState(t, warm).IsResolved(f.r))
}
