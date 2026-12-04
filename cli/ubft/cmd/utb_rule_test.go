package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
)

// The manifest names the tuple, the pin selects the rule on every node, and without a pin everything is as before.
func TestTheProtocolPinSelectsTheEndorsementRule(t *testing.T) {
	dir := t.TempDir()
	tbPath := writeGenesisTrustBase(t, dir)
	tb, err := util.ReadJsonFile(tbPath, &types.RootTrustBaseV1{})
	require.NoError(t, err)
	pinOf := func(name string, args ...string) string {
		out := filepath.Join(dir, name)
		cmd := trustBaseUTBManifestCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetArgs(append([]string{"--trust-base", tbPath, "--out-dir", out}, args...))
		require.NoError(t, cmd.Execute())
		manifest := filepath.Join(out, "utb-manifest.json")
		require.NoError(t, checkUTBManifest(manifest), name)
		raw, err := os.ReadFile(manifest)
		require.NoError(t, err)
		var m utbManifest
		require.NoError(t, json.Unmarshal(raw, &m))
		return m.Derived.ProtocolConfigID
	}
	committing, final := pinOf("committing"), pinOf("final", "--final-handoff-endorsement")
	require.NotEqual(t, committing, final)

	for _, tc := range []struct {
		name, pin string
		utb       bool
		final, ok bool
	}{
		{"no pin", "", true, false, true},
		{"no pin, no profile", "", false, false, true},
		{"the committing-vote tuple", committing, true, false, true},
		{"the final-handoff tuple", final, true, true, true},
		{"a pin without the profile", final, false, false, false},
		{"a malformed pin", "0x12", true, false, false},
		{"another deployment's tuple", "0x" + string(bytesHex(make([]byte, 32))), true, false, false},
	} {
		got, err := utbFinalRule(tb, tc.utb, tc.pin)
		require.Equal(t, tc.ok, err == nil, "%s: %v", tc.name, err)
		require.Equal(t, tc.final, got, tc.name)
	}

	for _, rule := range []bool{false, true} {
		rt, err := newRootQ3Runtime(memorydb.New(), tb, true, rule, false)
		require.NoError(t, err)
		cfg, err := rt.Signing(1)
		require.NoError(t, err)
		require.Equal(t, rule, cfg.UTBFinal)
		cfg, err = freshnessSigning(nil, true, rule, tb)(1)
		require.NoError(t, err)
		require.Equal(t, rule, cfg.UTBFinal)
	}
	require.NotNil(t, rootNodeRunCmd(&baseFlags{}).Flags().Lookup("utb-protocol-config-id"))
	require.NotNil(t, shardNodeRunCmd(&baseFlags{}).Flags().Lookup("utb-protocol-config-id"))
	require.NotNil(t, seedRestorePinCmd().Flags().Lookup("utb-protocol-config-id"))

	flags := &signingAuthorityRunFlags{LineageGenesis: tbPath, LineageUTB: true, LineageConfigID: final}
	opts, err := flags.lineageOptions(slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.Len(t, opts, 1)
	flags.LineageUTB = false
	_, err = flags.lineageOptions(slog.New(slog.DiscardHandler))
	require.Error(t, err)
}

// A start with --install-handoff-epoch that holds the final handoff and no endorsement asks its peers once and then goes on in the old epoch: waiting there
// would keep an old member from the vote the endorsement needs.
func TestAStartThatAwaitsTheEndorsementDoesNotWaitForItsPeers(t *testing.T) {
	own := func(err error) func(context.Context, uint64) (q3active.Bundle, error) {
		return func(context.Context, uint64) (q3active.Bundle, error) {
			return q3active.Bundle{Candidate: []byte{1}}, err
		}
	}
	long := installRetry{first: time.Second, max: time.Second, wait: time.Hour}
	var asked installRetry
	peers := func(err error) func(context.Context, installRetry) (q3active.Bundle, error) {
		return func(_ context.Context, r installRetry) (q3active.Bundle, error) {
			asked = r
			return q3active.Bundle{Candidate: []byte{2}}, err
		}
	}
	log, none := slog.New(slog.DiscardHandler), errors.New("not served")
	ctx := context.Background()

	b, wait, err := q3InstallBundle(ctx, log, 2, own(nil), long, true, peers(none))
	require.NoError(t, err)
	require.False(t, wait)
	require.Equal(t, []byte{1}, b.Candidate, "this root's own package")

	b, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, true, peers(nil))
	require.NoError(t, err)
	require.False(t, wait)
	require.Equal(t, []byte{2}, b.Candidate, "a peer's")
	require.Zero(t, asked.wait)

	_, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, true, peers(none))
	require.NoError(t, err)
	require.True(t, wait, "the start goes on in the old epoch")

	_, wait, err = q3InstallBundle(ctx, log, 2, own(handoff.ErrNotEndorsed), long, false, peers(none))
	require.ErrorIs(t, err, handoff.ErrNotEndorsed, "without the in-process switch nothing would install it later")
	require.False(t, wait)

	_, wait, err = q3InstallBundle(ctx, log, 2, own(none), long, true, peers(none))
	require.ErrorIs(t, err, errNoQ3Bundle)
	require.False(t, wait, "any other missing evidence is as before")
	require.Equal(t, time.Hour, asked.wait)
}
