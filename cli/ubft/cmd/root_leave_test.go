package cmd

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-core/evm/registry/client/vrfake"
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

// The exit command answers only when the root left, its successor epoch is certified, the certified shard configuration no longer lists the
// shard node while the validator's own join record names it, and the successor shard certified a round under it (#1505, #1550). Every trust
// base comes from the installed file and is verified rung by rung, and both node ids come from this validator's own keys.
func TestExitChecksThatTheNodesMayStop(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "root"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "evm"), 0o755))
	rootKeys, _, err := ensureKeyConf(filepath.Join(dir, "root", "keys.json"))
	require.NoError(t, err)
	evmKeys, _, err := ensureKeyConf(filepath.Join(dir, "evm", "keys.json"))
	require.NoError(t, err)
	rootID, err := rootKeys.NodeID()
	require.NoError(t, err)
	shardID, err := evmKeys.NodeID()
	require.NoError(t, err)
	rootSigner, err := rootKeys.Signer()
	require.NoError(t, err)

	successor, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	successorKey, err := successor.Verifier()
	require.NoError(t, err)
	successorPub, err := successorKey.MarshalPublicKey()
	require.NoError(t, err)
	successorID := testtrustbase.NewTrustBase(t, successor).GetRootNodes()[0].NodeID
	rootPub, err := rootSigner.Verifier()
	require.NoError(t, err)
	rootPubBytes, err := rootPub.MarshalPublicKey()
	require.NoError(t, err)
	evmSigner, err := evmKeys.Signer()
	require.NoError(t, err)
	evmPub, err := evmSigner.Verifier()
	require.NoError(t, err)
	evmPubBytes, err := evmPub.MarshalPublicKey()
	require.NoError(t, err)

	// the root committee of epoch 1 holds this root and the successor; epoch 2 drops this root
	tb1, err := types.NewTrustBase(types.NetworkLocal, []*types.NodeInfo{
		{NodeID: rootID.String(), SigKey: rootPubBytes, Stake: 1}, {NodeID: successorID, SigKey: successorPub, Stake: 1},
	}, types.WithEpoch(1), types.WithEpochStart(1), types.WithQuorumThreshold(2))
	require.NoError(t, err)
	require.NoError(t, tb1.Sign(rootID.String(), rootSigner))
	require.NoError(t, tb1.Sign(successorID, successor))
	prev, err := tb1.Hash(crypto.SHA256)
	require.NoError(t, err)
	tb2, err := types.NewTrustBase(types.NetworkLocal, []*types.NodeInfo{{NodeID: successorID, SigKey: successorPub, Stake: 1}},
		types.WithEpoch(2), types.WithEpochStart(200), types.WithQuorumThreshold(1), types.WithPreviousTrustBaseHash(prev))
	require.NoError(t, err)
	require.NoError(t, tb2.Sign(rootID.String(), rootSigner))
	require.NoError(t, tb2.Sign(successorID, successor))
	// The UTB fixture keeps the departing root through epoch 2, drops it at epoch 3 and certifies the UC with a different committee at epoch 4.
	// Only the departing committee of each transition signs its UTB entry.
	later := utbchain.Committee(t, 4)[0]
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(tb1))
	require.NoError(t, err)
	chain := utbchain.Chain{Genesis: genesis}
	last := genesis
	for i, facts := range []utb.SuccessorFacts{utb.FromProjection(tb1), utb.FromProjection(tb2), {
		Network: uint64(tb1.NetworkID), Members: []utb.Member{{NodeID: later.ID, Key: later.Key, Weight: 1}}, Threshold: 1,
	}} {
		facts.Epoch, facts.EpochStart = uint64(i+2), uint64(i+2)*100
		entry, err := utb.BuildUnsigned(last, facts)
		require.NoError(t, err)
		require.NoError(t, entry.Sign(successorID, successor))
		if facts.Epoch < 4 {
			require.NoError(t, entry.Sign(rootID.String(), rootSigner))
		}
		entryBytes, err := entry.MarshalCBOR()
		require.NoError(t, err)
		chain.Entries = append(chain.Entries, entryBytes)
		last = entry
	}
	// Force a page boundary before the departure and serve the same bytes as the root's peer protocol.
	utbServer, err := gettrustbase.NewServer(chain.Store(t, 4), gettrustbase.Config{MaxEntries: 1})
	require.NoError(t, err)
	serveUTB := rootUTBHistoryHandler(utbServer)
	var pagesBeforeMissing atomic.Int32
	serveUTBThenMissing := func(w http.ResponseWriter, r *http.Request) {
		if pagesBeforeMissing.Add(1) != 1 {
			http.NotFound(w, r)
			return
		}
		serveUTB(w, r)
	}
	serveUnderweight := func(w http.ResponseWriter, r *http.Request) {
		original := httptest.NewRecorder()
		serveUTB(original, r)
		page, entries, err := types.DecodeTrustBaseResponse(original.Body.Bytes(), types.TrustBasePageLimits)
		if !assert.NoError(t, err) || !assert.Len(t, entries, 1) {
			return
		}
		delete(entries[0].Signatures, rootID.String()) // the EntryID is unchanged, but only one of the two votes remains
		page.Entries[0], err = entries[0].MarshalCBOR()
		if !assert.NoError(t, err) {
			return
		}
		body, err := page.Encode()
		if assert.NoError(t, err) {
			_, _ = w.Write(body)
		}
	}
	pin, err := json.Marshal(tb1)
	require.NoError(t, err)
	pinPath := filepath.Join(dir, "trust-base.json")
	require.NoError(t, os.WriteFile(pinPath, pin, 0o644))
	wrongGenesis := *tb1
	wrongGenesis.StateHash = make([]byte, 32)
	wrongPin, err := json.Marshal(&wrongGenesis)
	require.NoError(t, err)
	wrongPinPath := filepath.Join(dir, "wrong-trust-base.json")
	require.NoError(t, os.WriteFile(wrongPinPath, wrongPin, 0o644))

	makeUC := func(network types.NetworkID, epoch, round uint64, conf *types.PartitionDescriptionRecord) (*types.UnicityCertificate, []byte) {
		zero, state, block := make([]byte, 32), [32]byte{0x55}, common.Hash{1}
		uc := testcertificates.CreateUnicityCertificate(t, successor, &types.InputRecord{Version: 1, RoundNumber: 9, Epoch: 2, Hash: state[:],
			BlockHash: block[:], PreviousHash: zero, SummaryValue: []byte{}, Timestamp: types.GenesisTime}, conf, round, zero, zero)
		seal := uc.UnicitySeal
		seal.NetworkID, seal.Epoch, seal.Signatures = network, epoch, nil
		if epoch == 4 {
			require.NoError(t, seal.Sign(later.ID, later.Signer))
		} else {
			require.NoError(t, seal.Sign(successorID, successor))
			if epoch == 1 {
				require.NoError(t, seal.Sign(rootID.String(), rootSigner))
			}
		}
		return uc, block[:]
	}
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: tb1.NetworkID, PartitionID: 8, T2Timeout: 2500 * time.Millisecond, Epoch: 2}
	uc, block := makeUC(tb1.NetworkID, 2, 200, conf)
	oldUC, oldBlock := makeUC(tb1.NetworkID, 1, 100, conf)
	encodeUC := func(network types.NetworkID, epoch, round uint64) []byte {
		uc, _ := makeUC(network, epoch, round, conf)
		raw, err := types.Cbor.Marshal(uc)
		require.NoError(t, err)
		return raw
	}
	latestRaw := encodeUC(tb1.NetworkID, 4, 400)
	confHash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, uc.Verify(tb2, crypto.SHA256, conf.PartitionID, conf.ShardID, confHash))
	raw, err := types.Cbor.Marshal(uc)
	require.NoError(t, err)
	oldRaw, err := types.Cbor.Marshal(oldUC)
	require.NoError(t, err)
	// epoch 1's configuration listed this validator's shard node: what the check may no longer take as the reason to say "it left".
	wasMember := &types.PartitionDescriptionRecord{Version: 1, NetworkID: tb1.NetworkID, PartitionID: 8, T2Timeout: 2500 * time.Millisecond, Epoch: 1,
		Validators: []*types.NodeInfo{{NodeID: shardID.String(), SigKey: make([]byte, 33)}}}
	// the certified epoch, with the shard node still in its committee
	listing := *conf
	listing.Validators = []*types.NodeInfo{{NodeID: shardID.String(), SigKey: make([]byte, 33)}}
	listingUC, listingBlock := makeUC(tb1.NetworkID, 2, 200, &listing)
	listingRaw, err := types.Cbor.Marshal(listingUC)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		left    uint64 // the epoch without this root
		refused string
		blocks  bool
		raw     []byte
		block   []byte
		cert    *types.PartitionDescriptionRecord // the configuration the certificate commits
		earlier *types.PartitionDescriptionRecord // the configuration of epoch 1
		foreign bool                              // the join record names another EVM node than this validator's
		utb     http.HandlerFunc                  // a root with finalized signed history and V1 runtime projections
		pin     string
		fails   string
	}{
		"left, successor certified, out of the shard committee": {left: 2, blocks: true, raw: raw, block: block},
		"the certificate is of the old epoch":                   {left: 2, blocks: true, raw: oldRaw, block: oldBlock, fails: "a certified root round of root epoch 2 or later"},
		"no certificate":                                        {left: 2, fails: "a certified root round of root epoch 2 or later"},
		"no successor serves the package":                       {left: 2, blocks: true, refused: errNotLeft.Error(), fails: errNotLeft.Error()},
		"the leave check names an epoch the chain still lists the root in": {left: 1, blocks: true, raw: raw, block: block,
			fails: "still lists this root"},
		"the certified shard configuration still lists the node": {left: 2, blocks: true, raw: listingRaw, block: listingBlock, cert: &listing,
			fails: "still lists this validator's shard node"},
		"an earlier configuration lists the shard node, the join record does not": {left: 2, blocks: true, raw: raw, block: block, earlier: wasMember, foreign: true,
			fails: "the id is not this validator's own"},
		"the configuration is not the certified one": {left: 2, blocks: true, raw: raw, block: block, cert: &listing,
			fails: "verified certificate could not be read"},
		"signed history supplies the departure and a later committee": {left: 3, blocks: true, raw: latestRaw, block: block, utb: serveUTB},
		"signed history is for a different genesis": {left: 3, blocks: true, raw: latestRaw, block: block, utb: serveUTB, pin: wrongPinPath,
			fails: "previous entry id does not match"},
		"signed history lacks the predecessor quorum": {left: 3, blocks: true, raw: latestRaw, block: block, utb: serveUnderweight,
			fails: "quorum not reached, signed weight 1, threshold 2"},
		"signed history cannot switch to V1 after the first page": {left: 4, blocks: true, raw: latestRaw, block: block, utb: serveUTBThenMissing,
			fails: "the root does not serve the UTB history route"},
		"seal at the first round of a completed epoch": {left: 3, blocks: true, raw: encodeUC(tb1.NetworkID, 3, 300), block: block, utb: serveUTB},
		"seal one round before its epoch": {left: 3, blocks: true, raw: encodeUC(tb1.NetworkID, 4, 399), block: block, utb: serveUTB,
			fails: "round 399 is outside root epoch 4"},
		"seal at the next epoch's first round": {left: 3, blocks: true, raw: encodeUC(tb1.NetworkID, 3, 400), block: block, utb: serveUTB,
			fails: "round 400 is outside root epoch 3"},
		"seal from a different network": {left: 3, blocks: true, raw: encodeUC(0, 4, 400), block: block, utb: serveUTB,
			fails: "seal network 0 round 400 is outside root epoch 4"},
	} {
		t.Run(name, func(t *testing.T) {
			localPin := pinPath
			if tc.pin != "" {
				localPin = tc.pin
			}
			certified, earlier := tc.cert, tc.earlier
			if certified == nil {
				certified = conf
			}
			if earlier == nil {
				earlier = wasMember
			}
			root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case rootUTBHistoryPath:
					if tc.utb == nil {
						http.NotFound(w, r)
						return
					}
					tc.utb(w, r)
				case leavePath:
					if tc.refused != "" {
						http.Error(w, tc.refused, http.StatusUnprocessableEntity)
						return
					}
					_ = json.NewEncoder(w).Encode(leaveResponse{NodeID: rootID.String(), Epoch: tc.left, Server: "successor"})
				case "/api/v1/trustbases":
					from, _ := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
					to, _ := strconv.ParseUint(r.URL.Query().Get("to"), 10, 64)
					var rungs []*types.RootTrustBaseV1
					served := []*types.RootTrustBaseV1{tb1, tb2}
					if tc.utb != nil {
						unsigned := *tb2
						unsigned.Signatures = nil
						served[1] = &unsigned
					}
					for _, tb := range served {
						if tb.Epoch >= from && tb.Epoch <= to {
							rungs = append(rungs, tb)
						}
					}
					body, err := types.Cbor.Marshal(TrustBasesResponse{TrustBases: rungs})
					require.NoError(t, err)
					_, _ = w.Write(body)
				case "/api/v1/q3/shard-conf":
					var req q3ShardConfRequest
					_ = json.NewDecoder(r.Body).Decode(&req)
					served := certified
					if req.Epoch == 1 {
						served = earlier
					}
					_ = json.NewEncoder(w).Encode(served)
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
			// this validator's own join record: VR names its root and EVM node id for its identity
			shard := shardID.String()
			if tc.foreign {
				shard = "12D3KooWNotThisValidator"
			}
			vr := vrfake.New()
			memberID := vr.AddMember(common.Address{0x0a}, vrclient.Registration{RootNodeID: rootID.String(), RootKey: rootPubBytes,
				EvmNodeID: shard, EvmKey: evmPubBytes, Payee: common.Address{0x0b}})
			vrSrv := vr.Serve()
			defer vrSrv.Close()
			config := validatorConfig{Format: validatorConfigFormat, RootKeys: "root/keys.json", EVMKeys: "evm/keys.json", RPC: vrSrv.URL, ID: memberID}
			cb, err := configBytes(config)
			require.NoError(t, err)
			configPath := filepath.Join(dir, "validator.json")
			require.NoError(t, os.WriteFile(configPath, cb, 0o600))
			out, err := runCLI(t, "validator", "exit", "--check-stop", "--validator-config", configPath, "--root-rpc", root.URL,
				"--execution", execution.URL, "--trust-base", localPin)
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
	t.Run("cold history walk across three pages", func(t *testing.T) {
		root := httptest.NewServer(serveUTB)
		defer root.Close()
		tb, err := stopTrustFrom(tb1, root.URL).Get(t.Context(), 4)
		require.NoError(t, err)
		require.Equal(t, uint64(4), tb.Epoch)
		require.Equal(t, later.ID, tb.RootNodes[0].NodeID)
	})
	_, err = runCLI(t, "validator", "exit", "--check-stop")
	require.ErrorContains(t, err, "--root-rpc")
}
