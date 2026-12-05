package engineapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// bft-core#1502 (astra, #1526): the binding check a skipped block gets compares the committed timestamp, randomness, fee recipient and
// withdrawals with the local derivation, as the import does.
func TestBlockBindingComparesThePayloadFieldsWithTheLocalDerivation(t *testing.T) {
	verifier, params, want := bootstrapAdapterFixture(t)
	eth := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&request)
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": request.ID, "result": blockHeaderJSON{Hash: data32(verifier.GenesisOrigin.BlockHash())}})
	}))
	defer eth.Close()
	a, closeFn := newTestAdapterWithVerifier(t, newMockReth(t, Secret{}), newMockReth(t, Secret{}), verifier)
	defer closeFn()
	a.eth = NewEthClient(eth.URL)
	a.feeCollector = [20]byte{19: 0xad}
	attrs := DeriveAttributesV2(want.Input, ParentHeader{}, a.feeCollector)
	witnesses, err := encodeSealCompanionWitnesses(params.AuthorizingCertificate, params.AuthorizingTechnicalRecord)
	require.NoError(t, err)
	build := func(mutate func(*ExecutionPayloadV3)) shardnode.Block {
		payload := samplePayload()
		payload.ParentHash = data32(verifier.GenesisOrigin.BlockHash())
		payload.BlockNumber = 1
		payload.Timestamp = attrs.Timestamp
		payload.PrevRandao = attrs.PrevRandao
		payload.FeeRecipient = attrs.SuggestedFeeRecipient
		payload.ExtraData = want.Commitment[:]
		payload.Withdrawals = attrs.Withdrawals
		mutate(&payload)
		block, err := EncodeBlockWithSealCompanion(payload, &SealCompanion{RootInput: want.Encoded, Witnesses: witnesses, Provenance: "build"})
		require.NoError(t, err)
		return block
	}
	var ctx context.Context = t.Context()
	good := a.CheckBlockBinding(ctx, build(func(*ExecutionPayloadV3) {}), params)
	if good != nil {
		require.NotContains(t, good.Error(), "diverges", "the derived fields are accepted")
	}
	for name, mutate := range map[string]func(*ExecutionPayloadV3){
		"prevRandao": func(p *ExecutionPayloadV3) { p.PrevRandao[0] ^= 1 },
		"timestamp":  func(p *ExecutionPayloadV3) { p.Timestamp++ },
		"recipient":  func(p *ExecutionPayloadV3) { p.FeeRecipient[0] ^= 1 },
	} {
		err := a.CheckBlockBinding(ctx, build(mutate), params)
		require.ErrorIs(t, err, ErrCompanionBinding, name)
		require.ErrorContains(t, err, "diverges", name)
	}
}
