package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/shardnode"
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
