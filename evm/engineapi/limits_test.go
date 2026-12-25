package engineapi

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// mostCapacity is the largest ordinary capacity whose transactions fit the reserve: 12,288 of them.
const mostCapacity = 12_289*21_000 - 1

func TestDeriveBuildLimits(t *testing.T) {
	const capacity = 60_000_000
	l, err := DeriveBuildLimits(1<<20, capacity) // every profile's CompanionBytes
	require.NoError(t, err)
	require.Equal(t, BuildLimits{Block: 3_112_960, Transaction: 3_110_912}, l, "ureth's defaults are the same numbers (limits.rs)")
	for _, tooMuch := range []uint64{4 << 20, 8 << 20, 1 << 63, ^uint64(0)} {
		_, err = DeriveBuildLimits(tooMuch, capacity)
		require.ErrorIs(t, err, ErrBuildLimits)
	}
	_, err = DeriveBuildLimits(1<<20, mostCapacity)
	require.NoError(t, err)
	for _, tooMuch := range []uint64{mostCapacity + 1, ^uint64(0)} {
		_, err = DeriveBuildLimits(1<<20, tooMuch)
		require.ErrorIs(t, err, ErrBuildLimits)
	}
}

// The largest block an honest leader can build, with the largest companion the profile admits, has a body every validator retains.
func TestTheLargestBuiltBlockCanBeRetained(t *testing.T) {
	const companionBytes = 1 << 20
	l, err := DeriveBuildLimits(companionBytes, mostCapacity)
	require.NoError(t, err)
	part := func(n int) data { return bytes.Repeat([]byte{0xff}, n) }
	companion := func() *SealCompanion {
		return &SealCompanion{B1Update: part(companionBytes - 65536), RootRecords: part(16384), RootInput: part(16384),
			Witnesses: []data{part(16384), part(16384)}, Provenance: "build", QualityProof: part(2 * quality.MaxRecordBytes)}
	}
	for name, count := range map[string]int{"one transaction": 1, "as many as 60M gas admits": 60_000_000 / 21_000, "as many as any profile admits": mostCapacity / 21_000} {
		payload := samplePayload()
		payload.LogsBloom, payload.ExtraData = part(256), part(32)
		payload.Transactions = nil
		for range count {
			payload.Transactions = append(payload.Transactions, part(int(l.Block)/count)) // #nosec G115 -- a few MiB
		}
		block, err := EncodeBlockWithSealCompanion(payload, companion())
		require.NoError(t, err)
		require.LessOrEqual(t, len(block.Raw), shardnode.MaxBlockBytes, name)
		require.Greater(t, len(block.Raw), shardnode.MaxBlockBytes-bodyRestBytes, "%s: the reserve is not larger than it needs to be", name)
	}
}
