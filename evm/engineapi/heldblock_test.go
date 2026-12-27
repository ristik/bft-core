package engineapi

import (
	"context"
	"encoding/json"
	"math/big"
	"sync/atomic"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// bft-core#1502 (astra, #1526 round 2): a block that recovery does not import because the client holds it is judged by the companion the client
// retains under its exact hash. The registry proof and the archive envelope are valid in every case here; the local seal evidence is withheld or
// changed.
func TestCheckHeldBlockReadsTheCompanionTheClientRetains(t *testing.T) {
	verifier, params, want := bootstrapAdapterFixture(t)
	genesis := [32]byte(verifier.GenesisOrigin.BlockHash())
	cfg := pairTestConfig(genesis)
	engine, eth := newMockReth(t, Secret{}), newMockReth(t, Secret{})
	engine.on("engine_sealConfigV1", pairSealConfigHandler(3, cfg.Pins.RootGenesisID))
	parent := blockHeaderJSON{Number: 0, Hash: data32(genesis), Timestamp: 0}
	eth.on("eth_getBlockByHash", func(json.RawMessage) (any, *rpcError) { return parent, nil })
	a, closeFn := newTestAdapterWithVerifier(t, engine, eth, verifier)
	defer closeFn()
	a.pair = cfg

	attrs := DeriveAttributesV2(want.Input, ParentHeader{}, a.feeCollector)
	payload := samplePayload()
	payload.ParentHash = data32(genesis)
	payload.BlockNumber = 1
	payload.Timestamp = attrs.Timestamp
	payload.PrevRandao = attrs.PrevRandao
	payload.FeeRecipient = attrs.SuggestedFeeRecipient
	payload.ExtraData = want.Commitment[:]
	payload.Withdrawals = attrs.Withdrawals
	payload.LogsBloom = make(data, 256)
	payload.Transactions = []data{}
	withdrawalsRoot := gethtypes.DeriveSha(gethtypes.Withdrawals{}, trie.NewStackTrie(nil))
	blobGas, excessBlobGas := uint64(payload.BlobGasUsed), uint64(payload.ExcessBlobGas)
	beaconRoot := common.Hash(attrs.ParentBeaconBlockRoot)
	header := &gethtypes.Header{ParentHash: common.Hash(payload.ParentHash), UncleHash: gethtypes.EmptyUncleHash, Coinbase: common.Address(payload.FeeRecipient), Root: common.Hash(payload.StateRoot), TxHash: gethtypes.DeriveSha(gethtypes.Transactions{}, trie.NewStackTrie(nil)), ReceiptHash: common.Hash(payload.ReceiptsRoot), Bloom: gethtypes.BytesToBloom(payload.LogsBloom), Difficulty: new(big.Int), Number: big.NewInt(1), GasLimit: uint64(payload.GasLimit), GasUsed: uint64(payload.GasUsed), Time: uint64(payload.Timestamp), Extra: payload.ExtraData, MixDigest: common.Hash(payload.PrevRandao), BaseFee: new(big.Int).SetUint64(uint64(payload.BaseFeePerGas)), WithdrawalsHash: &withdrawalsRoot, BlobGasUsed: &blobGas, ExcessBlobGas: &excessBlobGas, ParentBeaconRoot: &beaconRoot}
	payload.BlockHash = data32(header.Hash())
	witnesses, err := encodeSealCompanionWitnesses(params.AuthorizingCertificate, params.AuthorizingTechnicalRecord)
	require.NoError(t, err)
	block, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: want.Encoded, Witnesses: witnesses, Provenance: "build"})
	require.NoError(t, err)
	require.NoError(t, a.CheckBlockBinding(context.Background(), block, params), "the archive envelope is valid")

	derived, err := a.deriveV2(a.HistoricalContext(context.Background()), params, params.AuthorizingCertificate, params.AuthorizingTechnicalRecord)
	require.NoError(t, err)
	importBinding, err := a.encodePair(derived, parent, PairImport, [32]byte(payload.BlockHash))
	require.NoError(t, err)
	digest, err := AttributesDigest(uint64(payload.Timestamp), [32]byte(payload.PrevRandao), [20]byte(payload.FeeRecipient), attrs.ParentBeaconBlockRoot)
	require.NoError(t, err)
	buildBinding, err := a.encodePair(derived, parent, PairBuild, digest)
	require.NoError(t, err)

	hexed := func(ws []data) []string {
		out := make([]string, len(ws))
		for i, w := range ws {
			out[i] = "0x" + hexString(w)
		}
		return out
	}
	flip := func(b []byte) []byte { c := append([]byte(nil), b...); c[len(c)-1] ^= 1; return c }
	var lookups atomic.Int32
	serve := func(status string, rootInput, binding []byte, ws []string) {
		eth.on("unicity_getSealCompanionV1", func(raw json.RawMessage) (any, *rpcError) {
			var args []string
			require.NoError(t, json.Unmarshal(raw, &args))
			require.Equal(t, []string{"0x" + hexString(block.Hash)}, args, "the lookup names the skipped block's exact hash")
			lookups.Add(1)
			return map[string]any{"status": status, "companion": map[string]any{"b1Update": "0x", "records": "0x", "rootInput": "0x" + hexString(rootInput), "pairBinding": "0x" + hexString(binding), "witnesses": ws, "provenance": "build"}}, nil
		})
	}
	check := func() error {
		lookups.Store(0)
		err := a.CheckHeldBlock(context.Background(), block, params)
		require.EqualValues(t, 1, lookups.Load(), "exactly one lookup of the skipped hash")
		return err
	}

	serve("found", want.Encoded, importBinding, hexed(witnesses))
	require.NoError(t, check(), "an imported block's companion")
	serve("found", want.Encoded, buildBinding, hexed(witnesses))
	require.NoError(t, check(), "a local build's companion: the subject is the attributes digest")

	for name, c := range map[string]func(){
		"the local seal witness is withheld": func() { serve("found", want.Encoded, importBinding, nil) },
		"the client retains no companion":    func() { serve("missing", want.Encoded, importBinding, hexed(witnesses)) },
		"the stored root input is changed":   func() { serve("found", flip(want.Encoded), importBinding, hexed(witnesses)) },
		"the stored binding is changed":      func() { serve("found", want.Encoded, flip(importBinding), hexed(witnesses)) },
		"a build binding names another job": func() {
			b, err := DecodePairBinding(buildBinding)
			require.NoError(t, err)
			b.SubjectID[0] ^= 1
			raw, err := b.Encode()
			require.NoError(t, err)
			serve("found", want.Encoded, raw, hexed(witnesses))
		},
		"an import binding names another block": func() {
			b, err := DecodePairBinding(importBinding)
			require.NoError(t, err)
			b.SubjectID[0] ^= 1
			raw, err := b.Encode()
			require.NoError(t, err)
			serve("found", want.Encoded, raw, hexed(witnesses))
		},
	} {
		c()
		err := check()
		require.Error(t, err, name)
		require.ErrorIs(t, err, shardnode.ErrBlockBindingUnavailable, name+": recovery waits, the block is not passed")
	}
}
