package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-core/internal/testutils/epochclock"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// A fresh checkpoint needs an independent protocol pin before history is read.
func TestCheckpointOptionsRequireFreshProtocolPin(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	tbPath := filepath.Join(t.TempDir(), "trust-base.json")
	require.NoError(t, util.WriteJsonFile(tbPath, f.Old))
	pins := seed.Pins{ShardConf: f.ShardConf}
	opt, err := checkpointOptions(pins, tbPath, 0, "")
	require.ErrorContains(t, err, "requires the protocol config pin")
	derived, err := q3format.ConfigOf(f.Old, q3format.Q3ConfigCheckpointConsent)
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
	now := time.Unix(1_800_000_000, 0)
	v := &seed.VerifiedCheckpoint{Verified: &seed.Verified{
		Manifest: &seed.Manifest{ExecutionCheckpoint: &seed.ExecutionCheckpoint{Height: 40}},
		UC: &types.UnicityCertificate{
			InputRecord: &types.InputRecord{Timestamp: uint64(now.Add(-49 * time.Hour).Unix())},
			UnicitySeal: &types.UnicitySeal{Timestamp: uint64(now.Unix())},
		},
	}}
	entry := &types.RootTrustBaseV2{Version: types.TrustBaseV2Version, NetworkID: 5, Epoch: 1}
	v.Pin = &seed.RestorePin{RootEpoch: entry.Epoch}
	v.Bundle = &types.TrustBaseBundle{Entries: []*types.RootTrustBaseV2{entry}}
	var output bytes.Buffer
	require.NoError(t, (checkpointFetchPolicy{}).check(context.Background(), &output, v, 41, now))
	require.Contains(t, output.String(), "replacing checkpoint block 41 with older block 40")
	require.Contains(t, output.String(), "certified snapshot block 40, age ")
	require.Contains(t, output.String(), "warning: checkpoint pin has no recent independent confirmation", "unknown confirmation warns with default options")
	require.Contains(t, output.String(), "older than one day")
	err := (checkpointFetchPolicy{maxSnapshotAge: 48 * time.Hour}).check(context.Background(), &output, v, 41, now)
	require.ErrorContains(t, err, "exceeds --max-snapshot-age")
}

func TestFourWeekCheckpointPinWarnsAfterSevenDaysUntilIndependentlyReconfirmed(t *testing.T) {
	ctx := context.Background()
	start := time.Unix(1_800_000_000, 0)
	const reminder = 7 * 24 * time.Hour
	chain := certifiedchain.New(t, 5, 0)
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(chain.TrustBase))
	require.NoError(t, err)
	id, err := entry.EntryID()
	require.NoError(t, err)
	entryID := fmt.Sprintf("0x%x", id)
	v := &seed.VerifiedCheckpoint{
		Verified: &seed.Verified{
			Manifest: &seed.Manifest{ExecutionCheckpoint: &seed.ExecutionCheckpoint{Height: epochclock.Blocks}},
			Bundle:   &types.TrustBaseBundle{Entries: []*types.RootTrustBaseV2{entry}},
			UC:       &types.UnicityCertificate{InputRecord: &types.InputRecord{}, UnicitySeal: &types.UnicitySeal{}},
		},
		Pin: &seed.RestorePin{RootEpoch: entry.Epoch},
	}
	path := filepath.Join(t.TempDir(), "pin-confirmation.json")
	policy := checkpointFetchPolicy{confirmation: path}
	reconfirm := func(at time.Time, id string) {
		t.Helper()
		raw, err := json.Marshal(map[string]any{
			"network": entry.NetworkID, "epoch": entry.Epoch, "entryId": id, "confirmedAt": at.Unix(),
		})
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, raw, 0600))
	}
	check := func(p checkpointFetchPolicy, elapsed time.Duration) (string, error) {
		now := start.Add(elapsed)
		// Even a snapshot freshly certified by the peer is not independent confirmation of the pin.
		v.UC.InputRecord.Timestamp = uint64(now.Unix())
		v.UC.UnicitySeal.Timestamp = uint64(now.Unix())
		var output bytes.Buffer
		err := p.check(ctx, &output, v, epochclock.Blocks, now)
		return output.String(), err
	}

	const warning = "checkpoint pin has no recent independent confirmation"
	out, err := check(policy, 0)
	require.NoError(t, err)
	require.Contains(t, out, warning, "a missing configured confirmation warns immediately")
	reconfirm(start, entryID)
	out, err = check(policy, reminder)
	require.NoError(t, err)
	require.NotContains(t, out, warning, "the seven-day boundary is inclusive")
	for _, elapsed := range []time.Duration{reminder + time.Second, epochclock.Duration} {
		out, err = check(policy, elapsed)
		require.NoError(t, err, "the default warning is advisory")
		require.Contains(t, out, warning)
		require.Contains(t, out, "--expect-id "+entryID)
	}

	strict := checkpointFetchPolicy{confirmation: path, maxPinAge: reminder}
	_, err = check(strict, epochclock.Duration)
	require.ErrorContains(t, err, warning)
	reconfirm(start.Add(epochclock.Duration), fmt.Sprintf("0x%064x", 0))
	_, err = check(strict, epochclock.Duration)
	require.ErrorContains(t, err, warning, "a fresh confirmation of another EntryID cannot renew this pin")
	reconfirm(start.Add(epochclock.Duration), entryID)
	out, err = check(strict, epochclock.Duration)
	require.NoError(t, err)
	require.NotContains(t, out, warning)
}

func TestCheckpointPublisherRetries(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		start := time.Now()
		var attempts []time.Duration
		var log bytes.Buffer
		err := runCheckpointPublisher(ctx, &log, true, time.Minute, 6*time.Hour, func(_ context.Context, startup bool) error {
			require.Equal(t, len(attempts) == 0, startup)
			attempts = append(attempts, time.Since(start))
			switch len(attempts) {
			case 5:
				return nil
			case 7:
				cancel()
			}
			return fmt.Errorf("replica unavailable")
		})
		require.NoError(t, err)
		require.Equal(t, []time.Duration{
			0, time.Minute, 3 * time.Minute, 8 * time.Minute, 13 * time.Minute,
			6*time.Hour + 13*time.Minute, 6*time.Hour + 14*time.Minute,
		}, attempts)
		require.Contains(t, log.String(), "retry in 5m0s")
	})
}

func TestCheckpointReplicaStartup(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		read := func(context.Context) error {
			if time.Since(start) < 4*time.Second {
				return fmt.Errorf("not ready")
			}
			return nil
		}
		require.Error(t, waitForCheckpointReplica(t.Context(), false, read))
		require.NoError(t, waitForCheckpointReplica(t.Context(), true, read))
		require.Equal(t, 4*time.Second, time.Since(start))
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		require.ErrorContains(t, waitForCheckpointReplica(ctx, true, func(context.Context) error {
			return fmt.Errorf("no finalized block")
		}), "no finalized block")
		require.Equal(t, 5*time.Second, time.Since(start))
	})
}
