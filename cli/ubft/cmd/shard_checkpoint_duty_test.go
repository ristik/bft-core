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
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	q3shard "github.com/unicitynetwork/bft-core/core/epoch/shard"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCheckpointEnrollmentAtCertifiedGenesis(t *testing.T) {
	ctx := t.Context()
	pin, _ := realPin(t)
	require.NoError(t, pin.UC.Verify(pin.Genesis, crypto.SHA256, pin.Shard.Partition, pin.Shard.Shard, pin.Shard.ConfHash))
	require.NoError(t, pin.TR.HashMatches(pin.UC.TRHash))
	rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: pin.Genesis, Protocol: pin.Protocol})
	require.NoError(t, err)
	history, err := shardnode.NewHistoricalTrustBaseStore(ctx, memorydb.New(), pin.Genesis, [32]byte{1}, true)
	require.NoError(t, err)
	trust := q3shard.NewQ3TrustStore(ctx, history, rt)
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(pin.Genesis))
	require.NoError(t, err)
	id, err := genesis.EntryID()
	require.NoError(t, err)
	entries, err := utbstore.Open(memorydb.New(), genesis, id)
	require.NoError(t, err)
	held := func() (*types.UnicityCertificate, *certification.TechnicalRecord) { return pin.UC, pin.TR }
	require.Zero(t, rt.ActiveEpoch(), "no handover has happened")
	active := func() uint64 { return checkpointInstalledEpoch(rt, trust, entries, held) }
	binding := shardnode.Binding{NodeID: "joiner", ShardConfHash: "genesis", History: []shardnode.HistoryEntry{{Epoch: 1}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(checkpointDutyReport{NodeID: binding.NodeID, RootEpoch: 1,
			ShardConfHash: binding.ShardConfHash, AuthorityFingerprint: "first-use-authority"})
	}))
	defer srv.Close()
	duty := func() error {
		_, err := readCheckpointDuty(ctx, srv.URL, func() shardnode.Binding { return binding }, active)
		return err
	}
	require.NoError(t, duty())
	installed := httptest.NewServer(checkpointInstalledTrust(active, trust.Verified().GetByEpoch))
	defer installed.Close()
	var base types.RootTrustBaseV1
	require.NoError(t, firstPost(ctx, []string{installed.URL}, "", q3EpochRequest{Epoch: 1}, &base))
	require.EqualValues(t, 1, base.Epoch)
	require.Error(t, firstPost(ctx, []string{installed.URL}, "", q3EpochRequest{Epoch: 2}, &base))
	conf := loadPinGeneration(t).shardConf(t)
	config := httptest.NewServer(checkpointInstalledConfiguration(active,
		func(uint64) *types.PartitionDescriptionRecord { return conf },
		func(uint64) ([]byte, bool) { return pin.Shard.ConfHash, true }))
	defer config.Close()
	var got types.PartitionDescriptionRecord
	require.NoError(t, firstPost(ctx, []string{config.URL}, "", q3EpochRequest{Epoch: 1}, &got))
	require.Equal(t, conf.Epoch, got.Epoch)
	bundle := httptest.NewServer(installedCheckpointBundle(rt))
	defer bundle.Close()
	require.Error(t, firstPost(ctx, []string{bundle.URL}, "", q3EpochRequest{Epoch: 1}, &q3BundleResponse{}))

	uc := pin.UC
	pin.UC = nil
	require.ErrorIs(t, duty(), errCheckpointDuty, "no admitted certificate")
	require.Error(t, firstPost(ctx, []string{installed.URL}, "", q3EpochRequest{Epoch: 1}, &base))
	pin.UC = uc
	require.Zero(t, checkpointInstalledEpoch(rt, nil, entries, held), "no verified root trust")
	require.Zero(t, checkpointInstalledEpoch(rt, trust, nil, held), "no verified UTB genesis")
	id[0] ^= 1
	entries, err = utbstore.Open(memorydb.New(), genesis, id)
	require.ErrorIs(t, err, utbstore.ErrGenesis)
	require.ErrorIs(t, duty(), errCheckpointDuty, "wrong genesis pin")
	require.Error(t, firstPost(ctx, []string{config.URL}, "", q3EpochRequest{Epoch: 1}, &got))
}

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
