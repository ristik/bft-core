package activationproof_test

import (
	"bytes"
	"crypto"
	"os"
	"testing"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/proof"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// A lineage is persistent: an extension copies nothing of the lineage it extends, leaves it as it was, and every epoch's trust stays
// reachable from the tip. The per-extension time is logged for a chain of successive activations (the measurement astra asked for on
// #1087; the history's own envelope verification grows with the links a bundle carries).
func TestALongLineageExtendsWithoutCopyingAndKeepsEveryEpoch(t *testing.T) {
	const epochs = 10
	chain := []*q3fixture.Fixture{q3fixture.New(t, q3fixture.Options{})}
	for len(chain) < epochs-1 {
		chain = append(chain, q3fixture.New(t, q3fixture.Options{After: chain[len(chain)-1]}))
	}
	l, err := activationproof.NewLineage(chain[0].Old, chain[0].UTB)
	require.NoError(t, err)
	lineages := []*activationproof.Lineage{l}
	for _, f := range chain {
		raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
		require.NoError(t, err)
		start := time.Now()
		next, step, err := l.Extend(raw)
		require.NoError(t, err)
		t.Logf("epoch %d: extend %s (%d bytes)", step.Epoch, time.Since(start), len(raw))
		require.False(t, step.Replay)
		require.Equal(t, l.Tip()+1, next.Tip())
		lineages = append(lineages, next)
		l = next
	}
	require.EqualValues(t, epochs, l.Tip())
	for i, old := range lineages {
		require.EqualValues(t, i+1, old.Tip(), "an extension leaves the lineage it extends as it was")
	}
	for epoch := uint64(1); epoch <= epochs; epoch++ {
		tb, err := l.Trust(epoch)
		require.NoError(t, err)
		require.Equal(t, epoch, tb.Epoch)
	}
	_, err = l.Trust(epochs + 1)
	require.ErrorIs(t, err, activationproof.ErrLineage)
}

// activationproof decodes the root's bundle itself (the signing authority must not depend on the root's install runtime, whose stores
// import the consensus storage); the two decoders accept the same bytes and the same contents.
func TestTheBundleDecodersAgree(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Assignment: true})
	raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)
	a, envA, err := activationproof.DecodeBundle(raw)
	require.NoError(t, err)
	b, envB, err := q3active.DecodeBundle(raw)
	require.NoError(t, err)
	require.Equal(t, b.Envelope, a.Envelope)
	require.Equal(t, b.Snapshot, a.Snapshot)
	require.Equal(t, b.Candidate, a.Candidate)
	require.Equal(t, len(envB.Links), len(envA.Links))
	for _, bad := range [][]byte{nil, raw[:len(raw)-1], append(append([]byte(nil), raw...), 0)} {
		_, _, errA := activationproof.DecodeBundle(bad)
		_, _, errB := q3active.DecodeBundle(bad)
		require.Equal(t, errB == nil, errA == nil, "the same bytes are refused by both")
	}
}

// bft-core#1091: the genesis trust base and the first activation bundle of a real --utb generation (tn-pos-staging-20261115i): its roots
// activate epoch 2 with the UTB tuple, which extends only a lineage whose genesis epoch is a UTB epoch. An authority pinned to the same
// trust base without --lineage-utb-genesis refuses it, as all four did on staging (they were started from a compose without the flag).
func TestARealUTBGenerationsFirstActivationExtendsOnlyAUTBLineage(t *testing.T) {
	tb, err := util.ReadJsonFile("testdata/utb-generation-trust-base.json", &types.RootTrustBaseV1{})
	require.NoError(t, err)
	raw, err := os.ReadFile("testdata/utb-generation-bundle-2.cbor")
	require.NoError(t, err)

	l, err := activationproof.NewLineage(tb, true)
	require.NoError(t, err)
	next, step, err := l.Extend(raw)
	require.NoError(t, err, "the UTB lineage verifies the roots' first activation")
	require.EqualValues(t, 2, step.Epoch)
	require.EqualValues(t, 2, next.Tip())

	plain, err := activationproof.NewLineage(tb, false)
	require.NoError(t, err)
	_, _, err = plain.Extend(raw)
	require.ErrorIs(t, err, activationproof.ErrLineage)
	require.ErrorContains(t, err, "the body's tuple (revision 3, vote codec 3) is not the chain's", "the staging refusal, reproduced")
}

// On a chain of the amended revision 4 a shard's verifier (a restore pin, a signing authority) holds the snapshot of H, so ShardTransition and
// OpenCheckpoint open the endorsed entry against it: one the old committee endorsed correctly, which the lineage accepts unopened, is refused when its
// commitment is not the descriptor of the EVM shard's leaf at H: another commitment, or the descriptor of another partition's leaf that presents the
// same block hash.
func TestAShardTransitionOpensTheCheckpointOfTheStateAtH(t *testing.T) {
	aggregator := []q3fixture.ExtraShard{{Partition: 9, Validators: 1, TypeID: 9, Presents: true}}
	for name, tc := range map[string]struct {
		o       q3fixture.Options
		refused bool
	}{
		"the descriptor of H":                 {o: q3fixture.Options{Checkpoint: true}},
		"another leaf presenting N, unused":   {o: q3fixture.Options{Checkpoint: true, ExtraShards: aggregator}},
		"another commitment":                  {o: q3fixture.Options{Checkpoint: true, Commitment: bytes.Repeat([]byte{0x5a}, 32)}, refused: true},
		"the descriptor of another leaf at N": {o: q3fixture.Options{Checkpoint: true, ExtraShards: aggregator, CommitLeaf: 1}, refused: true},
	} {
		f := q3fixture.New(t, tc.o)
		l, err := activationproof.NewPinnedLineage(f.Old, f.Protocol())
		require.NoError(t, err)
		raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
		require.NoError(t, err)
		_, step, err := l.Extend(raw)
		require.NoError(t, err, "%s: the lineage alone keeps the commitment unopened", name)
		conf, err := f.ShardConf.Hash(crypto.SHA256)
		require.NoError(t, err)
		_, transitionErr := activationproof.ShardTransition(l, step, q3fixture.PartitionID, types.ShardID{}, conf)
		openErr := activationproof.OpenCheckpoint(l, step, q3fixture.PartitionID, types.ShardID{})
		if tc.refused {
			require.ErrorIs(t, transitionErr, activationproof.ErrCheckpoint, name)
			require.ErrorIs(t, openErr, activationproof.ErrCheckpoint, name)
		} else {
			require.NoError(t, transitionErr, name)
			require.NoError(t, openErr, name)
		}
	}
	// the leaf is the verifier's own shard, never one the endorsement chooses: a shard H does not hold opens nothing
	f := q3fixture.New(t, q3fixture.Options{Checkpoint: true, ExtraShards: aggregator, CommitLeaf: 1})
	l, err := activationproof.NewPinnedLineage(f.Old, f.Protocol())
	require.NoError(t, err)
	raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)
	_, step, err := l.Extend(raw)
	require.NoError(t, err)
	require.ErrorIs(t, activationproof.OpenCheckpoint(l, step, 7, types.ShardID{}), activationproof.ErrCheckpoint, "a shard H does not hold")
}
