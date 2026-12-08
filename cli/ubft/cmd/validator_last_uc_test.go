package cmd

import (
	"crypto"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestLastSignedUCForAnExactBlockAfterLaterCertification(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	tb := testtrustbase.NewTrustBase(t, signer).(*types.RootTrustBaseV1)
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: tb.NetworkID, PartitionID: 8, T2Timeout: 2500 * time.Millisecond, Epoch: 2}
	trust, err := types.Cbor.Marshal(TrustBasesResponse{TrustBases: []*types.RootTrustBaseV1{tb}})
	require.NoError(t, err)
	root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/trustbases":
			_, _ = w.Write(trust)
		case "/api/v1/q3/shard-conf":
			_ = json.NewEncoder(w).Encode(conf)
		default:
			http.NotFound(w, r)
		}
	}))
	defer root.Close()

	ack, carrier := common.Hash{1}, common.Hash{2}
	later, tip := common.Hash{3}, common.Hash{4}
	confHash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	witness := func(block common.Hash, round uint64) any {
		zero := make([]byte, 32)
		state := [32]byte{0x55}
		uc := testcertificates.CreateUnicityCertificate(t, signer,
			&types.InputRecord{Version: 1, RoundNumber: round, Epoch: 2, Hash: state[:], BlockHash: block[:], PreviousHash: zero,
				SummaryValue: []byte{}, Timestamp: types.GenesisTime},
			conf, 100+round, zero, zero)
		require.NoError(t, uc.Verify(tb, crypto.SHA256, conf.PartitionID, conf.ShardID, confHash))
		raw, err := types.Cbor.Marshal(uc)
		require.NoError(t, err)
		return map[string]any{"companion": map[string]any{"witnesses": []hexutil.Bytes{raw}}}
	}
	ackWitness, laterWitness := witness(ack, 9), witness(later, 29)
	srv := rpcServer(t, map[string]func(json.RawMessage) rpcResult{
		"eth_getBlockByHash": func(params json.RawMessage) rpcResult {
			if string(params) != `["`+ack.Hex()+`",false]` {
				return rpcResult{err: "unexpected block hash"}
			}
			return rpcResult{result: signedUCBlock{Hash: ack, Number: 17}}
		},
		"eth_getBlockByNumber": func(params json.RawMessage) rpcResult {
			switch string(params) {
			case `["0x12",false]`:
				return rpcResult{result: signedUCBlock{Hash: carrier, Parent: ack, Number: 18}}
			case `["latest",false]`, `["0x26",false]`:
				return rpcResult{result: signedUCBlock{Hash: tip, Parent: later, Number: 38}}
			}
			return rpcResult{err: "unexpected block number"}
		},
		"unicity_getSealCompanionV1": func(params json.RawMessage) rpcResult {
			switch string(params) {
			case `["` + carrier.Hex() + `"]`:
				return rpcResult{result: ackWitness}
			case `["` + tip.Hex() + `"]`:
				return rpcResult{result: laterWitness}
			}
			return rpcResult{err: "unexpected witness request"}
		},
	})
	args := []string{"validator", "last-signed-uc", "--execution", srv.URL, "--root-rpc", root.URL, "--epoch", "1"}
	out, err := runCLI(t, args...)
	require.NoError(t, err)
	var newest signedUCView
	require.NoError(t, json.Unmarshal([]byte(out), &newest))
	require.Equal(t, later, newest.Block)

	out, err = runCLI(t, append(args, "--block-hash", ack.Hex())...)
	require.NoError(t, err)
	var exact signedUCView
	require.NoError(t, json.Unmarshal([]byte(out), &exact))
	require.Equal(t, ack, exact.Block)
	require.EqualValues(t, 2, exact.ShardEpoch)
	require.EqualValues(t, 9, exact.ShardRound)
}

func TestLastSignedUCRequiresNamedValidatorsSignature(t *testing.T) {
	seal := types.NewUnicitySeal()
	seal.Epoch = 1
	seal.RootChainRoundNumber = 2
	seal.Timestamp = types.GenesisTime
	seal.Hash = make([]byte, 32)
	var members []*types.NodeInfo
	for _, id := range []string{"one", "two", "three", "named"} {
		signer, err := abcrypto.NewInMemorySecp256K1Signer()
		require.NoError(t, err)
		verifier, err := signer.Verifier()
		require.NoError(t, err)
		key, err := verifier.MarshalPublicKey()
		require.NoError(t, err)
		members = append(members, &types.NodeInfo{NodeID: id, SigKey: key, Stake: 1})
		require.NoError(t, seal.Sign(id, signer))
	}
	trust, err := types.NewTrustBase(3, members)
	require.NoError(t, err)
	require.NoError(t, seal.Verify(trust))
	require.True(t, sealSignedBy(seal, trust, "named"))
	seal.Signatures["named"] = seal.Signatures["one"]
	require.NoError(t, seal.Verify(trust), "the other three roots still form quorum")
	require.False(t, sealSignedBy(seal, trust, "named"))
	require.True(t, sealSignedBy(seal, trust, "one"))
	require.True(t, sealSignedBy(seal, trust, ""))
	require.False(t, sealSignedBy(seal, trust, "absent"))
}

// The companion certificate of a handoff block is sealed in the new root epoch and commits the successor shard epoch's configuration.
func TestLastSignedUCOnAHandoffBlockUsesTheCommittedSuccessorConf(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	tb := testtrustbase.NewTrustBase(t, signer).(*types.RootTrustBaseV1)
	confAt := func(epoch uint64) *types.PartitionDescriptionRecord {
		return &types.PartitionDescriptionRecord{Version: 1, NetworkID: tb.NetworkID, PartitionID: 8, T2Timeout: 2500 * time.Millisecond, Epoch: epoch}
	}
	trust, err := types.Cbor.Marshal(TrustBasesResponse{TrustBases: []*types.RootTrustBaseV1{tb}})
	require.NoError(t, err)
	var served atomic.Pointer[func(uint64) *types.PartitionDescriptionRecord]
	root := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/trustbases":
			_, _ = w.Write(trust)
		case "/api/v1/q3/shard-conf":
			var req q3ShardConfRequest
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Epoch > 4 {
				http.Error(w, "no such configuration", http.StatusUnprocessableEntity)
				return
			}
			_ = json.NewEncoder(w).Encode((*served.Load())(req.Epoch))
		default:
			http.NotFound(w, r)
		}
	}))
	defer root.Close()

	frozen, carrier := common.Hash{1}, common.Hash{2}
	// confEpoch is the configuration epoch the certificate commits, carried by the companion's technical record; the input record is of
	// shard epoch 2 in every case. serve alters the root's reply for a requested epoch.
	run := func(confEpoch uint64, serve func(uint64) *types.PartitionDescriptionRecord) (string, error) {
		zero := make([]byte, 32)
		state := [32]byte{0x55}
		tr := certification.TechnicalRecord{Round: 10, Epoch: confEpoch, Leader: "n"}
		trHash, err := tr.Hash()
		require.NoError(t, err)
		uc := testcertificates.CreateUnicityCertificate(t, signer,
			&types.InputRecord{Version: 1, RoundNumber: 9, Epoch: 2, Hash: state[:], BlockHash: frozen[:], PreviousHash: zero,
				SummaryValue: []byte{}, Timestamp: types.GenesisTime},
			confAt(confEpoch), 100, zero, trHash)
		raw, err := types.Cbor.Marshal(uc)
		require.NoError(t, err)
		rawTR, err := types.Cbor.Marshal(tr)
		require.NoError(t, err)
		served.Store(&serve)
		srv := rpcServer(t, map[string]func(json.RawMessage) rpcResult{
			"eth_getBlockByHash": func(json.RawMessage) rpcResult { return rpcResult{result: signedUCBlock{Hash: frozen, Number: 17}} },
			"eth_getBlockByNumber": func(json.RawMessage) rpcResult {
				return rpcResult{result: signedUCBlock{Hash: carrier, Parent: frozen, Number: 18}}
			},
			"unicity_getSealCompanionV1": func(json.RawMessage) rpcResult {
				return rpcResult{result: map[string]any{"companion": map[string]any{"witnesses": []hexutil.Bytes{raw, rawTR}}}}
			},
		})
		return runCLI(t, "validator", "last-signed-uc", "--execution", srv.URL, "--root-rpc", root.URL, "--block-hash", frozen.Hex())
	}
	honest := func(epoch uint64) *types.PartitionDescriptionRecord { return confAt(epoch) }

	out, err := run(3, honest)
	require.NoError(t, err)
	var view signedUCView
	require.NoError(t, json.Unmarshal([]byte(out), &view))
	want, err := confAt(3).Hash(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, frozen, view.Block)
	require.EqualValues(t, 2, view.ShardEpoch, "the input record's epoch is reported, distinct from the configuration epoch")
	require.Equal(t, want, view.ShardConfHash)

	// Recovery keeps the frozen parent's input record and installs the second successor configuration.
	out, err = run(4, honest)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal([]byte(out), &view))
	require.EqualValues(t, 2, view.ShardEpoch)

	// An ordinary block commits its own epoch's configuration.
	_, err = run(2, honest)
	require.NoError(t, err)

	// A reply for another epoch, partition or shard is refused even though the certificate commits to the bytes it returned.
	wrongEpoch := func(uint64) *types.PartitionDescriptionRecord { return confAt(2) }
	_, err = run(3, wrongEpoch)
	require.ErrorContains(t, err, "served")
	wrongPartition := func(epoch uint64) *types.PartitionDescriptionRecord {
		c := confAt(epoch)
		c.PartitionID = 9
		return c
	}
	_, err = run(3, wrongPartition)
	require.ErrorContains(t, err, "served")
	shardID, _ := types.ShardID{}.Split()
	wrongShard := func(epoch uint64) *types.PartitionDescriptionRecord {
		c := confAt(epoch)
		c.ShardID = shardID
		return c
	}
	_, err = run(3, wrongShard)
	require.ErrorContains(t, err, "served")
}
