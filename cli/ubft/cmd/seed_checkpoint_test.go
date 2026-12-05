package cmd

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// The checkpoint commands take the tuple from the checkpoint's history unless --utb-protocol-config-id pins one, which must be of this genesis.
func TestCheckpointOptionsPinTheTupleOnlyWhenAsked(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	tbPath := filepath.Join(t.TempDir(), "trust-base.json")
	require.NoError(t, util.WriteJsonFile(tbPath, f.Old))
	pins := seed.Pins{ShardConf: f.ShardConf}
	opt, err := checkpointOptions(pins, tbPath, 0, "")
	require.NoError(t, err)
	require.Zero(t, opt.Protocol, "no pin: the history names the tuple")
	derived, err := q3format.ConfigOf(f.Old, q3format.Q3ConfigDerived)
	require.NoError(t, err)
	id := derived.Identity()
	opt, err = checkpointOptions(pins, tbPath, 0, fmt.Sprintf("0x%x", id))
	require.NoError(t, err)
	require.Equal(t, derived, opt.Protocol)
	id[0] ^= 1
	_, err = checkpointOptions(pins, tbPath, 0, fmt.Sprintf("0x%x", id))
	require.ErrorContains(t, err, "of no tuple this binary knows")
}

func TestCheckpointSnapshotAgePolicyUsesCertifiedTime(t *testing.T) {
	v := &seed.VerifiedCheckpoint{Verified: &seed.Verified{
		Manifest: &seed.Manifest{ExecutionCheckpoint: &seed.ExecutionCheckpoint{Height: 40}},
		UC: &types.UnicityCertificate{
			InputRecord: &types.InputRecord{Timestamp: uint64(time.Now().Add(-49 * time.Hour).Unix())},
			UnicitySeal: &types.UnicitySeal{Timestamp: uint64(time.Now().Unix())},
		},
	}}
	var output bytes.Buffer
	require.NoError(t, (checkpointFetchPolicy{}).check(context.Background(), &output, v, 41))
	require.Contains(t, output.String(), "replacing checkpoint block 41 with older block 40")
	require.Contains(t, output.String(), "certified snapshot block 40, age ")
	require.Contains(t, output.String(), "older than one day")
	err := (checkpointFetchPolicy{maxSnapshotAge: 48 * time.Hour}).check(context.Background(), &output, v, 41)
	require.ErrorContains(t, err, "exceeds --max-snapshot-age")
}
