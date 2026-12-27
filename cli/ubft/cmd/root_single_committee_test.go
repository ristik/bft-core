package cmd

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	testobserve "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	tbutil "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
)

// A root without the handoff profile that is refused for the trust base of a later epoch has stored nothing: the corrected start on the same
// home runs. A home in which an earlier version stored that trust base is told what to do, and doing it works.
func TestARootRefusedForALaterTrustBaseStartsOnceCorrected(t *testing.T) {
	home := t.TempDir()
	keys := testKeys(t)
	require.NoError(t, util.WriteJsonFile(filepath.Join(home, keyConfFileName), keys))
	signer, err := keys.Signer()
	require.NoError(t, err)
	verifier, err := signer.Verifier()
	require.NoError(t, err)
	id, err := keys.NodeID()
	require.NoError(t, err)
	trustBase := func(epoch, start uint64, previous []byte) (*types.RootTrustBaseV1, string) {
		opts := []types.Option{types.WithEpoch(epoch), types.WithEpochStart(start)}
		if previous != nil {
			opts = append(opts, types.WithPreviousTrustBaseHash(previous))
		}
		tb, err := types.NewTrustBase(5, []*types.NodeInfo{tbutil.NewNodeInfoFromVerifier(t, id.String(), verifier)}, opts...)
		require.NoError(t, err)
		require.NoError(t, tb.Sign(id.String(), signer))
		file := filepath.Join(home, fmt.Sprintf("trust-base-%d.json", epoch))
		require.NoError(t, util.WriteJsonFile(file, tb))
		return tb, file
	}
	first, firstFile := trustBase(1, 1, nil)
	hash, err := first.Hash(crypto.SHA256)
	require.NoError(t, err)
	second, secondFile := trustBase(2, 1000, hash)

	run := func(ctx context.Context, rpc string, files ...string) error {
		cmd := rootNodeRunCmd(&baseFlags{HomeDir: home, observe: testobserve.Default(t)})
		args := []string{"--address", "/ip4/127.0.0.1/tcp/0", "--rpc-server-address", rpc}
		for _, file := range files {
			args = append(args, "--trust-base", file)
		}
		cmd.SilenceUsage = true
		cmd.SetArgs(args)
		return cmd.ExecuteContext(ctx)
	}
	refused := func(files ...string) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		err := run(ctx, "", files...)
		require.ErrorIs(t, err, consensus.ErrScheduledTrustBase)
		return err
	}
	// runs is a start that comes up and serves its trust bases, then stops
	runs := func(files ...string) {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		free, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		rpc := free.Addr().String()
		require.NoError(t, free.Close())
		done := make(chan error, 1)
		go func() { done <- run(ctx, rpc, files...) }()
		deadline := time.After(60 * time.Second)
		for {
			resp, err := http.Get("http://" + rpc + "/api/v1/trustbases?epoch1=1")
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					break
				}
			}
			select {
			case err := <-done:
				require.FailNow(t, "the root stopped", "%v", err)
			case <-deadline:
				require.FailNow(t, "the root did not come up")
			case <-time.After(50 * time.Millisecond):
			}
		}
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			require.NoError(t, err)
		}
	}
	dbPath := filepath.Join(home, trustBaseDBFileName)
	withStore := func(use func(*trustbase.TrustBaseStore)) {
		t.Helper()
		db, err := boltdb.New(dbPath)
		require.NoError(t, err)
		defer func() { require.NoError(t, db.Close()) }()
		store, err := trustbase.NewTrustBaseStore(db, logger.New(t))
		require.NoError(t, err)
		use(store)
	}

	// a new home: neither trust base is stored
	require.ErrorContains(t, refused(firstFile, secondFile), "nothing was stored")
	withStore(func(store *trustbase.TrustBaseStore) {
		for epoch := uint64(1); epoch <= 2; epoch++ {
			_, err := store.GetByEpoch(epoch)
			require.ErrorIs(t, err, trustbase.ErrNotFound, "epoch %d", epoch)
		}
	})
	runs(firstFile)

	// a home that has run: only the later one is given
	refused(secondFile)
	runs(firstFile)
	runs()

	// a home in which a start of an earlier version left the later trust base
	withStore(func(store *trustbase.TrustBaseStore) { require.NoError(t, store.Store(second)) })
	err = refused(firstFile)
	require.ErrorContains(t, err, dbPath)
	require.ErrorContains(t, err, "delete this file")
	require.NoError(t, os.Remove(dbPath))
	runs(firstFile)
}
