package cmd

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-go-base/types"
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
	require.ErrorContains(t, err, "validator readiness check")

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

	require.ErrorIs(t, vrShardDuty(ctx, "", "", shardReplayed{})("node"), ErrShardDutyUnknown, "a root without --vr-shard-rpc cannot ask, so it declares nothing")
	require.ErrorIs(t, vrShardDuty(ctx, base.URL, "", shardReplayed{})("node"), ErrShardFollowOnly)
}

// A validator whose full shard node is down keeps its handoff duties: the note beside its signing authority speaks for the journal that was started
// last. It is gone before a certified base is requested, and stays gone, whatever was answered earlier.
func TestAShardNodesNoteSpeaksForItWhileItIsDown(t *testing.T) {
	ctx := context.Background()
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 3, PartitionID: 8, PartitionParams: map[string]string{"validator_registry": "0x01"}}
	hash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	note := func(journal string) shardReplayed { return shardReplayedOf(conf, hash, "evm-1", journal) }
	log := slog.New(slog.DiscardHandler)
	started := func() bool { return true }
	complete := func() error { return nil }
	for name, layout := range map[string]struct{ popDir, clientDir string }{
		"one directory": {}, "the root sees only the possession-proof directory": {popDir: "pop"},
		// #1554: the shard container sees only the authority's client directory (and the possession-proof one beside it, to leave its note)
		"the shard node's endpoint in the client directory": {popDir: "pop", clientDir: "client"},
	} {
		popDir := layout.popDir
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.MkdirAll(filepath.Join(dir, popDir), 0o700))
			require.NoError(t, os.MkdirAll(filepath.Join(dir, layout.clientDir), 0o700))
			client, pop := filepath.Join(dir, layout.clientDir, "client.sock"), filepath.Join(dir, popDir, "pop.sock")
			shard := healthServer(t, nil)
			down := "http://127.0.0.1:1"
			duty := func(rpc string) error {
				return vrShardDuty(ctx, rpc, pop, shardReplayedOf(conf, hash, "", ""))("evm-1")
			}

			start := func(journal string) { // a full node's start that succeeds
				require.NoError(t, withdrawShardReplayed(client))
				publishShardReplayed(ctx, client, note(journal), started, complete, time.Millisecond, log)
			}

			// the root first: it waits for the shard node's first start
			require.ErrorIs(t, duty(down), ErrShardDutyUnknown)
			start("journal-1")
			require.NoError(t, duty(shard.URL))
			require.NoError(t, duty(down), "an outage is no reason, however long")
			require.NoError(t, duty(""), "nor is a root that was not given the shard node's address")
			// the shard node first, or both restarted: a new root process knows nothing but the note
			require.NoError(t, duty(down))
			require.ErrorIs(t, duty(healthServer(t, followOnly).URL), ErrShardFollowOnly, "the shard node's own answer comes first")

			// only for this validator and chain
			other := *conf
			other.PartitionParams = map[string]string{"validator_registry": "0x02"} // another generation with the same network and shard IDs
			otherHash, err := other.Hash(crypto.SHA256)
			require.NoError(t, err)
			require.ErrorIs(t, vrShardDuty(ctx, down, pop, shardReplayedOf(conf, hash, "", ""))("evm-2"), ErrShardDutyUnknown, "a rotated key needs its own")
			require.ErrorIs(t, vrShardDuty(ctx, down, pop, shardReplayedOf(conf, hash, "", ""))(""), ErrShardDutyUnknown)
			require.ErrorIs(t, vrShardDuty(ctx, down, pop, shardReplayedOf(&other, otherHash, "", ""))("evm-1"), ErrShardDutyUnknown)

			// a certified base in a new home, next to the same authority: a refused pin changes nothing, an accepted one withdraws the note first
			base := filepath.Join(t.TempDir(), "base.db")
			uc := &types.UnicityCertificate{Version: 1, InputRecord: &types.InputRecord{Version: 1}, UnicitySeal: &types.UnicitySeal{Version: 1, Epoch: 2}}
			request := func(check error) error {
				_, err := requestCertifiedBase(ctx, base, client, baseJournalContext(t), uc, &certification.TechnicalRecord{Round: 1}, [32]byte{1}, func(context.Context) error { return check })
				return err
			}
			require.Error(t, request(errors.New("a wrong pin")))
			require.NoError(t, duty(down))
			stuck := filepath.Join(dir, popDir, shardReplayedFile) // a note that cannot be withdrawn
			require.NoError(t, os.Remove(stuck))
			require.NoError(t, os.MkdirAll(filepath.Join(stuck, "x"), 0o700))
			require.ErrorContains(t, request(nil), "withdrawing the note")
			require.NoFileExists(t, base, "no request while the note could still speak")
			require.NoError(t, os.RemoveAll(stuck))
			start("journal-1")
			require.NoError(t, request(nil))
			require.FileExists(t, base)
			require.ErrorIs(t, duty(down), ErrShardDutyUnknown, "the earlier answers of the full node count no more")

			// a note that comes back with a backup goes at the next start, of whatever kind
			start("journal-1")
			require.NoError(t, duty(down))
			require.NoError(t, withdrawShardReplayed(client))
			require.ErrorIs(t, duty(down), ErrShardDutyUnknown)
			require.NoError(t, withdrawShardReplayed(client), "repeated")

			// a start that does not succeed leaves none
			stopped, stop := context.WithCancel(ctx)
			polls := 0
			publishShardReplayed(stopped, client, note("journal-2"), func() bool {
				if polls++; polls == 3 {
					stop()
				}
				return polls > 3 // ready only after the node has stopped
			}, complete, time.Millisecond, log)
			require.GreaterOrEqual(t, polls, 3)
			require.ErrorIs(t, duty(down), ErrShardDutyUnknown, "interrupted before the node was ready")
			// the stop lands in the same moment as the success: just before the last answers, whatever select took
			for name, stopAt := range map[string]string{"with the ready answer": "ready", "while the journal is checked": "complete"} {
				stopped, stop := context.WithCancel(ctx)
				publishShardReplayed(stopped, client, note("journal-2"), func() bool {
					if stopAt == "ready" {
						stop()
					}
					return true
				}, func() error { stop(); return nil }, time.Millisecond, log)
				require.Error(t, stopped.Err())
				require.ErrorIs(t, duty(down), ErrShardDutyUnknown, name)
			}
			publishShardReplayed(ctx, client, note("journal-2"), started, func() error { return errors.New("the restore is unfinished") }, time.Millisecond, log)
			require.ErrorIs(t, duty(down), ErrShardDutyUnknown, "the journal holds an unfinished restore")
			start("journal-2")
			require.NoError(t, duty(down))
			raw, err := os.ReadFile(filepath.Join(dir, popDir, shardReplayedFile))
			require.NoError(t, err)
			require.Contains(t, string(raw), "journal-2")
		})
	}
	publishShardReplayed(ctx, "", note("journal"), func() bool { panic("a node with the local key has no note") }, complete, time.Millisecond, log)
	require.NoError(t, withdrawShardReplayed(""))
	gone := filepath.Join(t.TempDir(), "gone", "client.sock")
	require.NoError(t, withdrawShardReplayed(gone))
	publishShardReplayed(ctx, gone, note("journal"), started, complete, time.Millisecond, log) // a full node runs without one
}

// Manual readiness: the entity's shard node must have the candidate staged. A node that started from a base takes no candidate that makes it
// a validator, and still takes a root-only one, which gives it nothing.
func TestAFollowOnlyShardNodeStagesNoCoupledCandidate(t *testing.T) {
	x := newStageFixture(t)
	x.st.followOnly = true
	err := x.st.Stage(x.good)
	require.ErrorIs(t, err, ErrShardFollowOnly)
	require.ErrorContains(t, err, "validator readiness check")
	require.Empty(t, *x.called, "nothing is announced")
	status, err := x.st.status()
	require.NoError(t, err)
	require.Nil(t, status.Staged, "so the readiness command finds nothing staged to attest")

	x.st.followOnly = false
	x.st.checkDuty = func() error { return errCheckpointDuty }
	require.ErrorIs(t, x.st.Stage(x.good), errCheckpointDuty, "checkpoint provenance does not grant eligibility")
	require.Empty(t, *x.called)
	x.st.checkDuty = func() error { return nil }
	require.NoError(t, x.st.Stage(x.good), "an admitted unseated node stages the same candidate")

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

// With separate accounts the shard node may only pass through the socket's directory: it can neither write a note there nor have written one, and
// it starts.
func TestAShardNodeWithoutAccessToTheAuthoritysDirectoryStarts(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root passes every permission check")
	}
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0o100))
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	require.NoError(t, withdrawShardReplayed(filepath.Join(dir, "client.sock")))

	require.NoError(t, os.Chmod(dir, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(dir, shardReplayedFile), []byte("{}"), 0o600))
	require.NoError(t, os.Chmod(dir, 0o100))
	require.ErrorContains(t, withdrawShardReplayed(filepath.Join(dir, "client.sock")), "withdrawing the note", "a note that stays would speak for this start")
}
