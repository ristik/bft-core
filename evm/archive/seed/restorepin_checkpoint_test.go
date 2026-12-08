package seed

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// checkpointSeed is a seed whose checkpoint is of root epoch 2 of an amended revision-4 chain, after a root-only activation that keeps the shard's
// configuration: its UTB history is the genesis entry and the endorsed entry of epoch 2.
func checkpointSeed(t *testing.T, f *q3fixture.Fixture) (*Verified, [][]byte) {
	t.Helper()
	h, err := f.NewHistory(t).VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	entries, err := h.UTBUnsigned()
	require.NoError(t, err)
	uc := *f.Snapshot.ShardInfo[0].UC
	seal := *uc.UnicitySeal
	seal.Epoch = 2
	uc.UnicitySeal = &seal
	tr := *f.Snapshot.ShardInfo[0].TR
	ucRaw, err := types.Cbor.Marshal(&uc)
	require.NoError(t, err)
	trRaw, err := types.Cbor.Marshal(&tr)
	require.NoError(t, err)
	raw, err := q3active.EncodeBundle(q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate})
	require.NoError(t, err)
	return &Verified{Bundle: &types.TrustBaseBundle{Network: types.NetworkID(q3fixture.Network), Entries: entries}, UC: &uc, TR: &tr,
		Files: map[string][]byte{TipUCFile: ucRaw, TipTRFile: trRaw}}, [][]byte{raw}
}

// The restore pin opens every amended handoff it relies on, also a root-only one that leaves the shard's epoch unchanged: a commitment the old
// committee endorsed correctly but that is not the descriptor of H is refused, and so is a seed whose entry of the epoch is not the opened one.
func TestARestorePinOpensEveryCheckpointItReliesOn(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Checkpoint: true})
	v, bundles := checkpointSeed(t, f)
	pin, err := ResolveRestorePin(v, f.Old, f.Protocol(), bundles, f.ShardConf)
	require.NoError(t, err)
	require.EqualValues(t, 2, pin.RootEpoch)

	forged := q3fixture.New(t, q3fixture.Options{Checkpoint: true, Commitment: bytes.Repeat([]byte{0x5a}, 32)})
	v, bundles = checkpointSeed(t, forged)
	_, err = ResolveRestorePin(v, forged.Old, forged.Protocol(), bundles, forged.ShardConf)
	require.ErrorIs(t, err, ErrSeed)
	require.ErrorContains(t, err, "does not open")

	// the shard the opening reads is this node's own: without its configuration, or with another shard's, nothing is resolved
	v, bundles = checkpointSeed(t, f)
	_, err = ResolveRestorePin(v, f.Old, f.Protocol(), bundles, nil)
	require.ErrorIs(t, err, ErrSeed)
	require.ErrorContains(t, err, "own shard configuration")
	other := *f.ShardConf
	other.PartitionID++
	_, err = ResolveRestorePin(v, f.Old, f.Protocol(), bundles, &other)
	require.ErrorIs(t, err, ErrSeed)
	require.ErrorContains(t, err, "another shard")

	v, bundles = checkpointSeed(t, f)
	tip := v.Bundle.Entries[len(v.Bundle.Entries)-1]
	tip.StateHash = bytes.Repeat([]byte{0x5b}, 32)
	_, err = ResolveRestorePin(v, f.Old, f.Protocol(), bundles, f.ShardConf)
	require.ErrorIs(t, err, ErrSeed)
	require.ErrorContains(t, err, "not the one the opened activation history holds")
}
