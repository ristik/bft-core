package cmd

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCheckpointEnrollmentNeedsLiveEligibilityWithoutDemandingAVote(t *testing.T) {
	binding := shardnode.Binding{NodeID: "node", ShardEpoch: 2, ShardConfHash: "conf",
		History: []shardnode.HistoryEntry{{Epoch: 3}}}
	report := checkpointDutyReport{
		NodeID: binding.NodeID, RootEpoch: 3, ShardEpoch: binding.ShardEpoch,
		ShardConfHash: binding.ShardConfHash, AuthorityFingerprint: "first-use-authority",
	}
	available := false
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(shardnode.Snapshot{Voting: false, CertifiedBase: true, Binding: &binding})
	})
	mux.HandleFunc("GET /api/v1/checkpoint-duty", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if !available {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(report)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()

	require.ErrorIs(t, checkShardDuty(ctx, srv.URL), errCheckpointDuty)
	mu.Lock()
	available = true
	mu.Unlock()
	require.NoError(t, checkShardDutyFor(ctx, srv.URL, "node", true), "a pending joiner has no voting session yet")
	require.ErrorIs(t, checkShardDutyFor(ctx, srv.URL, "other-node", true), errCheckpointDuty)
	mu.Lock()
	report.ShardConfHash = "old-configuration"
	mu.Unlock()
	require.ErrorIs(t, checkShardDuty(ctx, srv.URL), errCheckpointDuty)
	mu.Lock()
	report.ShardConfHash = binding.ShardConfHash
	binding.Member, report.Member = true, true
	binding.SigKey = "0102"
	mu.Unlock()
	require.ErrorIs(t, checkShardDuty(ctx, srv.URL), errCheckpointDuty)
	mu.Lock()
	report.SessionIssued, report.AuthorityGeneration = true, 1
	mu.Unlock()
	require.ErrorIs(t, checkShardDuty(ctx, srv.URL), errCheckpointDuty, "the authority must own the installed key")
	mu.Lock()
	report.AuthorityFingerprint = fmt.Sprintf("%x", sha256.Sum256([]byte{1, 2}))
	mu.Unlock()
	require.NoError(t, checkShardDuty(ctx, srv.URL))
}

func TestCheckpointEnrollmentCanReadTheFirstInstalledAssignmentAfterLaterActivations(t *testing.T) {
	first := &types.PartitionDescriptionRecord{Version: 1, PartitionID: 8, NetworkID: 3, Epoch: 2}
	later := &types.PartitionDescriptionRecord{Version: 1, PartitionID: 8, NetworkID: 3, Epoch: 3}
	history := map[uint64]*types.PartitionDescriptionRecord{4: first, 5: later, 6: first}
	srv := httptest.NewServer(checkpointInstalledConfiguration(func() uint64 { return 5 },
		func(epoch uint64) *types.PartitionDescriptionRecord { return history[epoch] },
		func(epoch uint64) ([]byte, bool) {
			if epoch != first.Epoch {
				return []byte("not the installed hash"), true
			}
			hash, err := first.Hash(crypto.SHA256)
			return hash, err == nil
		}))
	defer srv.Close()
	var conf types.PartitionDescriptionRecord
	post := func(epoch uint64) error {
		return firstPost(t.Context(), []string{srv.URL}, "", q3EpochRequest{Epoch: epoch}, &conf)
	}
	require.NoError(t, post(4))
	require.Equal(t, first.Epoch, conf.Epoch)
	require.Error(t, post(5), "a mismatched configuration digest cannot be served")
	require.Error(t, post(6), "a configuration cannot be served before its activation")
}

func TestCheckpointEnrollmentCanReadInstalledTrustWhileItsRootLags(t *testing.T) {
	srv := httptest.NewServer(checkpointInstalledTrust(func() uint64 { return 3 },
		func(_ context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
			return &types.RootTrustBaseV1{Epoch: 3}, nil
		}))
	defer srv.Close()
	var trust types.RootTrustBaseV1
	post := func(epoch uint64) error {
		return firstPost(t.Context(), []string{srv.URL}, "", q3EpochRequest{Epoch: epoch}, &trust)
	}
	require.NoError(t, post(3))
	require.Equal(t, uint64(3), trust.Epoch)
	require.Error(t, post(2), "refuse a trust base for a different epoch")
	require.Error(t, post(4), "refuse an activation the shard has not installed")
}
