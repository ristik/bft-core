package cmd

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// healthServer answers GET /api/v1/health as a shard node does, with what edit makes of its report.
func healthServer(t *testing.T, edit func(*shardnode.Snapshot)) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		s := shardnode.NewHealth().Snapshot()
		if edit != nil {
			edit(&s)
		}
		_ = json.NewEncoder(w).Encode(s)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func followOnly(s *shardnode.Snapshot) { s.Voting, s.FollowOnly = false, true }

// Only an answer of a shard node that can vote is a yes: a node that started from a base is a no with what to do, and everything else is
// unknown, which the root's member treats as a no.
func TestShardDutyIsAskedAndOnlyAnAnswerIsAYes(t *testing.T) {
	ctx := context.Background()
	require.NoError(t, checkShardDuty(ctx, healthServer(t, nil).URL+"/"))
	require.NoError(t, checkShardDuty(ctx, healthServer(t, func(s *shardnode.Snapshot) { s.Voting = false }).URL), "a joiner that is not a member yet")

	base := healthServer(t, followOnly)
	err := checkShardDuty(ctx, base.URL)
	require.ErrorIs(t, err, ErrShardFollowOnly)
	require.ErrorContains(t, err, "restore the shard node by a replay")

	for name, h := range map[string]http.HandlerFunc{
		"not a shard node": func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) },
		"not JSON":         func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`ok`)) },
		"an error":         func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "starting", http.StatusServiceUnavailable) },
		"a redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, healthServer(t, nil).URL+"/api/v1/health", http.StatusFound)
		},
	} {
		srv := httptest.NewServer(h)
		require.ErrorIs(t, checkShardDuty(ctx, srv.URL), ErrShardDutyUnknown, name)
		srv.Close()
		require.ErrorIs(t, checkShardDuty(ctx, srv.URL), ErrShardDutyUnknown, "%s: gone", name)
	}

	require.ErrorIs(t, vrShardDuty(ctx, "")(), ErrShardDutyUnknown, "a root without --vr-shard-rpc cannot ask, so it declares nothing")
	require.ErrorIs(t, vrShardDuty(ctx, base.URL)(), ErrShardFollowOnly)
}

// Manual readiness: the entity's shard node must have the candidate staged. A node that started from a base takes no candidate that makes it
// a validator, and still takes a root-only one, which gives it nothing.
func TestAFollowOnlyShardNodeStagesNoCoupledCandidate(t *testing.T) {
	x := newStageFixture(t)
	x.st.followOnly = true
	err := x.st.Stage(x.good)
	require.ErrorIs(t, err, ErrShardFollowOnly)
	require.ErrorContains(t, err, "restore the shard node by a replay")
	require.Empty(t, *x.called, "nothing is announced")
	status, err := x.st.status()
	require.NoError(t, err)
	require.Nil(t, status.Staged, "so the readiness command finds nothing staged to attest")

	x.st.followOnly = false
	require.NoError(t, x.st.Stage(x.good), "the same candidate on a node that can vote")

	_, body, cand := laneCommittee(t)
	rootOnly := newShardStaging(body.Config)
	rootOnly.followOnly = true
	require.NoError(t, rootOnly.Stage(shardQ3StageRequest{Body: cand.Body, Candidate: cand.Candidate[:], Attempt: cand.Attempt}))
}

// The enrolling commands ask the validator's own shard node before anything is sent.
func TestValidatorEnrollmentRefusesAFollowOnlyShardNode(t *testing.T) {
	chain, url := fakeNetwork(t)
	home := initHome(t, url)
	_, keys := loadHome(t, home)
	chain.Fund(ethcrypto.PubkeyToAddress(keys.Operator.PublicKey), big.NewInt(1e18))
	base, full := healthServer(t, followOnly), healthServer(t, nil)

	setShardRPC := func(u string) {
		t.Helper()
		path := filepath.Join(home, validatorConfigFile)
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var cfg map[string]any
		require.NoError(t, json.Unmarshal(raw, &cfg))
		cfg["shardRpc"] = u
		raw, err = json.Marshal(cfg)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(path, raw, 0o600))
	}
	newEVM := filepath.Join(t.TempDir(), keyConfFileName)
	_, _, err := ensureKeyConf(newEVM)
	require.NoError(t, err)

	setShardRPC(base.URL)
	for _, args := range [][]string{{"apply"}, {"apply", "--dry-run"}, {"rejoin"}, {"rotate", "--new-evm-keys", newEVM}, {"recover", "--new-evm-keys", newEVM, "--old-authority-home", "old"}} {
		_, err := runValidator(t, home, args...)
		require.ErrorIs(t, err, ErrShardFollowOnly, "%v", args)
		require.ErrorContains(t, err, "nothing was sent")
	}
	require.Zero(t, chain.Sends())
	require.Zero(t, readConfig(t, home).ID)

	gone := healthServer(t, nil)
	gone.Close()
	setShardRPC(gone.URL)
	_, err = runValidator(t, home, "apply")
	require.ErrorIs(t, err, ErrShardDutyUnknown, "a configured node that does not answer")
	require.Zero(t, chain.Sends())

	// the flag names the node that will validate, whatever the config says
	setShardRPC(base.URL)
	out, err := runValidator(t, home, "apply", "--shard-rpc", full.URL)
	require.NoError(t, err, out)
	require.Equal(t, 2, chain.Sends())
	id := readConfig(t, home).ID
	require.NotZero(t, id)

	// a key change: the new node may not run yet, so only its no is final; a payee change leaves the shard node as it is
	out, err = runValidator(t, home, "rotate", "--new-evm-keys", newEVM, "--shard-rpc", gone.URL, "--dry-run")
	require.NoError(t, err, out)
	out, err = runValidator(t, home, "rotate", "--new-payee", "0x00000000000000000000000000000000000000aa", "--dry-run")
	require.NoError(t, err, out)
}

func TestValidatorDoctorReportsAFollowOnlyShardNode(t *testing.T) {
	run := func(u string) (bool, string, string) {
		cs := shardDutyChecks(&loadedValidator{cfg: validatorConfig{ShardRPC: u}})
		require.Len(t, cs, 1)
		return cs[0].run(context.Background())
	}
	require.Empty(t, shardDutyChecks(&loadedValidator{}))
	ok, _, fix := run(healthServer(t, nil).URL)
	require.True(t, ok)
	require.Empty(t, fix)
	ok, _, fix = run(healthServer(t, followOnly).URL)
	require.False(t, ok)
	require.Equal(t, followOnlyRemedy, fix)
	gone := healthServer(t, nil)
	gone.Close()
	ok, _, fix = run(gone.URL)
	require.True(t, ok)
	require.NotEmpty(t, fix, "a warning")
}
