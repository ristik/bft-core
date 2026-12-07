package cmd

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// leaveWorld is the root with key 0, and the committees of the epochs from 1 on by key number.
func leaveWorld(t *testing.T, committees ...[]int) (leaveCheck, func(key int) peer.ID) {
	id := func(key int) peer.ID {
		p, err := peer.Decode(utbchain.Committee(t, key)[0].ID)
		require.NoError(t, err)
		return p
	}
	return leaveCheck{self: id(0), genesisEpoch: 1, installed: func() uint64 { return uint64(len(committees)) },
		trust: func(epoch uint64) (*types.RootTrustBaseV1, error) {
			tb := &types.RootTrustBaseV1{Epoch: epoch}
			for _, key := range committees[epoch-1] {
				tb.RootNodes = append(tb.RootNodes, &types.NodeInfo{NodeID: id(key).String()})
			}
			return tb, nil
		},
		verify: func(b q3active.Bundle) error {
			if string(b.Candidate) != "complete" {
				return errors.New("not endorsed")
			}
			return nil
		}}, id
}

func TestARootMayStopOnceASuccessorServesItsPackage(t *testing.T) {
	ctx := context.Background()
	complete, bare := q3active.Bundle{Candidate: []byte("complete")}, q3active.Bundle{Candidate: []byte("bare")}

	member, _ := leaveWorld(t, []int{0, 1}, []int{0, 2})
	_, err := member.run(ctx)
	require.ErrorIs(t, err, errNotLeft, "it is a member of the installed epoch")
	never, _ := leaveWorld(t, []int{1, 2}, []int{2, 3})
	_, err = never.run(ctx)
	require.ErrorContains(t, err, "not a member of any epoch")

	c, id := leaveWorld(t, []int{0, 1, 2}, []int{2, 3}, []int{3, 4}) // it left in epoch 2
	serves := map[peer.ID]q3active.Bundle{id(0): complete, id(1): complete}
	var mu sync.Mutex
	var asked []peer.ID
	c.fetch = func(_ context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error) {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, from)
		if epoch != 2 {
			return q3active.Bundle{}, errors.New("another epoch")
		}
		b, ok := serves[from]
		if !ok {
			return b, errors.New("not served")
		}
		return b, nil
	}
	_, err = c.run(ctx)
	require.ErrorIs(t, err, errNotLeft, "its own copy and that of another old root do not count")
	require.ElementsMatch(t, []peer.ID{id(2), id(3), id(4)}, asked, "the successors, each once")
	serves[id(2)] = bare
	_, err = c.run(ctx)
	require.ErrorIs(t, err, errNotLeft)
	require.ErrorContains(t, err, "not endorsed", "the package is verified")
	serves[id(4)] = complete
	got, err := c.run(ctx)
	require.NoError(t, err)
	require.Equal(t, leaveResponse{NodeID: id(0).String(), Epoch: 2, Server: id(4).String()}, got)
}

// Successors that take a request and never answer do not hide the one that has the package.
func TestSlowSuccessorsDoNotHideTheOneThatServes(t *testing.T) {
	world := func(successors int) (c leaveCheck, holder peer.ID, running, most *atomic.Int32) {
		committee := make([]int, successors)
		for i := range committee {
			committee[i] = i + 1
		}
		c, id := leaveWorld(t, []int{0, 1}, committee)
		for _, key := range committee {
			holder = max(holder, id(key)) // the last one of every fixed order
		}
		running, most = new(atomic.Int32), new(atomic.Int32)
		c.fetch = func(ctx context.Context, from peer.ID, _ uint64) (q3active.Bundle, error) {
			n := running.Add(1)
			defer running.Add(-1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			if from == holder {
				return q3active.Bundle{Candidate: []byte("complete")}, nil
			}
			<-ctx.Done()
			return q3active.Bundle{}, ctx.Err()
		}
		return c, holder, running, most
	}
	// one after the other, the first four would use up the whole time
	few, fewHolder, running, most := world(16)
	synctest.Test(t, func(t *testing.T) {
		for range 20 {
			start := time.Now()
			got, err := few.run(t.Context())
			require.NoError(t, err)
			require.Equal(t, fewHolder.String(), got.Server)
			require.LessOrEqual(t, time.Since(start), leavePeerTimeout, "the second group at the latest")
			synctest.Wait()
			require.Zero(t, running.Load(), "no request outlives the check")
		}
		require.LessOrEqual(t, most.Load(), int32(leaveParallel))
	})
	// more silent ones than one check has time for: another check begins elsewhere
	many, manyHolder, _, _ := world(64)
	synctest.Test(t, func(t *testing.T) {
		for range 100 { // each finds it with a probability of one half
			start := time.Now()
			got, err := many.run(t.Context())
			require.LessOrEqual(t, time.Since(start), leaveCheckTimeout)
			if err == nil {
				require.Equal(t, manyHolder.String(), got.Server)
				return
			}
			require.ErrorIs(t, err, errNotLeft)
		}
		t.Fatal("the successor that serves the package is never asked")
	})
}

// The operator server ends a request after a few seconds, and the fetch of a package may take longer.
func TestTheLeaveCheckOutlastsTheServersDeadlines(t *testing.T) {
	c, _ := leaveWorld(t, []int{0, 1}, []int{1, 2})
	c.fetch = func(ctx context.Context, _ peer.ID, _ uint64) (q3active.Bundle, error) {
		select {
		case <-time.After(time.Second):
			return q3active.Bundle{Candidate: []byte("complete")}, nil
		case <-ctx.Done():
			return q3active.Bundle{}, ctx.Err()
		}
	}
	mux := http.NewServeMux()
	c.register(mux)
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.ReadTimeout, srv.Config.WriteTimeout = 200*time.Millisecond, 300*time.Millisecond
	srv.Start()
	defer srv.Close()
	var got leaveResponse
	require.NoError(t, handoffPost(t.Context(), &http.Client{Timeout: 10 * time.Second}, srv.URL+leavePath, []byte("{}"), &got))
	require.EqualValues(t, 2, got.Epoch)
}

// The exit command answers only when the root left, its successor epoch is certified, the certified shard configuration no longer lists
// the shard node, and the successor shard certified a round under it (#1505).
func TestExitChecksThatTheNodesMayStop(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	tb := testtrustbase.NewTrustBase(t, signer).(*types.RootTrustBaseV1)
	trust, err := types.Cbor.Marshal(TrustBasesResponse{TrustBases: []*types.RootTrustBaseV1{tb}})
	require.NoError(t, err)
	// the certificate is of root epoch 1; the shard serves epoch 2
	makeUC := func(conf *types.PartitionDescriptionRecord) (*types.UnicityCertificate, []byte) {
		zero, state, block := make([]byte, 32), [32]byte{0x55}, common.Hash{1}
		uc := testcertificates.CreateUnicityCertificate(t, signer, &types.InputRecord{Version: 1, RoundNumber: 9, Epoch: 2, Hash: state[:], BlockHash: block[:], PreviousHash: zero,
			SummaryValue: []byte{}, Timestamp: types.GenesisTime}, conf, 100, zero, zero)
		return uc, block[:]
	}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: tb.NetworkID, PartitionID: 8, T2Timeout: 2500 * time.Millisecond, Epoch: 2}
	uc, block := makeUC(conf)
	confHash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, uc.Verify(tb, crypto.SHA256, conf.PartitionID, conf.ShardID, confHash))
	raw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	// the same epoch, with this validator's shard node still in its committee
	listing := *conf
	listing.Validators = []*types.NodeInfo{{NodeID: "me", SigKey: make([]byte, 33)}}
	listingUC, listingBlock := makeUC(&listing)
	listingRaw, err := types.Cbor.Marshal(listingUC)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		left    uint64 // the epoch without this root
		refused string
		blocks  bool
		conf    *types.PartitionDescriptionRecord
		raw     []byte
		block   []byte
		noShard bool
		fails   string
	}{
		"left, successor certified, out of the shard committee": {left: uc.UnicitySeal.Epoch, blocks: true, conf: conf, raw: raw, block: block},
		"the certificate is of the old epoch":                   {left: uc.UnicitySeal.Epoch + 1, blocks: true, conf: conf, raw: raw, block: block, fails: "a certified root round of root epoch 2 or later"},
		"no certificate":                                        {left: uc.UnicitySeal.Epoch, fails: "a certified root round of root epoch 1 or later"},
		"no successor serves the package":                       {left: uc.UnicitySeal.Epoch, blocks: true, refused: errNotLeft.Error(), fails: errNotLeft.Error()},
		"the certified shard configuration still lists the node": {left: uc.UnicitySeal.Epoch, blocks: true, conf: &listing, raw: listingRaw, block: listingBlock,
			fails: "still lists this validator's shard node me"},
		"the shard node id is unknown": {left: uc.UnicitySeal.Epoch, blocks: true, conf: conf, raw: raw, block: block, noShard: true, fails: "shard node id"},
		"the configuration is not the certified one": {left: uc.UnicitySeal.Epoch, blocks: true, conf: &listing, raw: raw, block: block,
			fails: "verified certificate could not be read"},
	} {
		t.Run(name, func(t *testing.T) {
			root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case leavePath:
					if tc.refused != "" {
						http.Error(w, tc.refused, http.StatusUnprocessableEntity)
						return
					}
					_ = json.NewEncoder(w).Encode(leaveResponse{NodeID: "me", Epoch: tc.left, Server: "successor"})
				case "/api/v1/trustbases":
					_, _ = w.Write(trust)
				case "/api/v1/q3/shard-conf":
					_ = json.NewEncoder(w).Encode(tc.conf)
				default:
					http.NotFound(w, r)
				}
			}))
			defer root.Close()
			execution := rpcServer(t, map[string]func(json.RawMessage) rpcResult{
				"eth_getBlockByNumber": func(json.RawMessage) rpcResult {
					if !tc.blocks {
						return rpcResult{result: signedUCBlock{}}
					}
					return rpcResult{result: signedUCBlock{Hash: common.Hash{2}, Parent: common.BytesToHash(tc.block), Number: 18}}
				},
				"unicity_getSealCompanionV1": func(json.RawMessage) rpcResult {
					return rpcResult{result: map[string]any{"companion": map[string]any{"witnesses": []hexutil.Bytes{tc.raw}}}}
				},
			})
			args := []string{"validator", "exit", "--check-stop", "--root-rpc", root.URL, "--execution", execution.URL}
			if !tc.noShard {
				args = append(args, "--shard-node", "me")
			}
			out, err := runCLI(t, args...)
			if tc.fails != "" {
				require.ErrorContains(t, err, tc.fails)
				require.ErrorContains(t, err, "do not stop the nodes")
				require.NotContains(t, out, "can be stopped")
				return
			}
			require.NoError(t, err)
			require.Contains(t, out, "can be stopped")
		})
	}
	_, err = runCLI(t, "validator", "exit", "--check-stop")
	require.ErrorContains(t, err, "--root-rpc")
}
