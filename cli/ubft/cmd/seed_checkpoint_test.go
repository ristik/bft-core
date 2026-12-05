package cmd

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/evm/archive/seed"
)

func TestCheckpointSnapshotAgePolicyUsesCertifiedTime(t *testing.T) {
	v := &seed.VerifiedCheckpoint{Verified: &seed.Verified{
		Manifest: &seed.Manifest{ExecutionCheckpoint: &seed.ExecutionCheckpoint{Height: 40}},
		UC: &types.UnicityCertificate{
			InputRecord: &types.InputRecord{Timestamp: uint64(time.Now().Add(-49 * time.Hour).Unix())},
			UnicitySeal: &types.UnicitySeal{Timestamp: uint64(time.Now().Unix())},
		},
	}}
	entry := &types.RootTrustBaseV2{Version: types.TrustBaseV2Version, NetworkID: 5, Epoch: 1}
	v.Pin = &seed.RestorePin{RootEpoch: entry.Epoch}
	v.Bundle = &types.TrustBaseBundle{Entries: []*types.RootTrustBaseV2{entry}}
	var output bytes.Buffer
	require.NoError(t, (checkpointFetchPolicy{}).check(context.Background(), &output, v, 41))
	require.Contains(t, output.String(), "replacing checkpoint block 41 with older block 40")
	require.Contains(t, output.String(), "certified snapshot block 40, age ")
	require.Contains(t, output.String(), "warning: checkpoint pin has no recent independent confirmation", "unknown confirmation warns with default options")
	require.Contains(t, output.String(), "older than one day")
	err := (checkpointFetchPolicy{maxSnapshotAge: 48 * time.Hour}).check(context.Background(), &output, v, 41)
	require.ErrorContains(t, err, "exceeds --max-snapshot-age")
}
