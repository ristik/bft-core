package engineapi

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"github.com/unicitynetwork/bft-core/evm/registry/proof"
	"github.com/unicitynetwork/bft-core/internal/testutils/certifiedchain"
	"github.com/unicitynetwork/bft-go-base/types"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// engineDouble is the smallest Engine API + eth JSON-RPC double that the real Adapter can build against. It is a
// test double, not an execution client: it answers forkchoiceUpdated (with payload attributes it returns a payloadId and
// remembers the parent the build was started on), holds getPayload on a channel barrier for the FIRST payload so a build stays
// open for as long as the test wants, and records every forkchoice the adapter moves (Commit). It never executes a payload;
// payload contents are canned, so nothing here proves the execution client's own semantics.
type engineDouble struct {
	t   *testing.T
	srv *httptest.Server

	genesis, genesisRoot []byte

	getPayloadEntered chan string   // the payloadId of the first getPayload, sent when the call arrives
	releaseFirst      chan struct{} // closed by the test to let the first getPayload return

	mu         sync.Mutex
	builds     []buildStart // forkchoiceUpdated with attributes, in arrival order
	commits    []string     // hex head of every forkchoiceUpdated without attributes
	payloadSeq int
	blockOf    map[string]string // payloadId -> block hash it returns
	served     int
}

type buildStart struct {
	parent    string
	payloadID string
}

func newEngineDouble(t *testing.T, genesis, genesisRoot []byte) *engineDouble {
	e := &engineDouble{t: t, genesis: genesis, genesisRoot: genesisRoot, getPayloadEntered: make(chan string, 4),
		releaseFirst: make(chan struct{}), blockOf: map[string]string{}}
	e.srv = httptest.NewServer(http.HandlerFunc(e.serve))
	t.Cleanup(e.srv.Close)
	return e
}

func engineHex(b []byte) string { return "0x" + hex.EncodeToString(b) }

func (e *engineDouble) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     json.RawMessage   `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var result any
	switch req.Method {
	case "eth_getBlockByHash", "eth_getBlockByNumber":
		// Only the genesis block exists on this chain: an abandoned payload is never imported, so it never has a header.
		result = map[string]any{"number": "0x0", "hash": engineHex(e.genesis), "parentHash": engineHex(make([]byte, 32)), "stateRoot": engineHex(e.genesisRoot), "timestamp": "0x0"}
	case "engine_forkchoiceUpdatedWithSealV1":
		var st struct {
			Head string `json:"headBlockHash"`
		}
		require.NoError(e.t, json.Unmarshal(req.Params[0], &st))
		require.NotEqual(e.t, "null", string(req.Params[1]), "a build carries payload attributes")
		e.mu.Lock()
		e.payloadSeq++
		id := fmt.Sprintf("0x%016x", e.payloadSeq)
		e.builds = append(e.builds, buildStart{parent: st.Head, payloadID: id})
		e.blockOf[id] = engineHex(bytes.Repeat([]byte{byte(0xc0 + e.payloadSeq)}, 32))
		e.mu.Unlock()
		result = map[string]any{"payloadStatus": map[string]any{"status": "VALID"}, "payloadId": id}
	case "engine_forkchoiceUpdatedV3":
		var st struct {
			Head string `json:"headBlockHash"`
		}
		require.NoError(e.t, json.Unmarshal(req.Params[0], &st))
		e.mu.Lock()
		e.commits = append(e.commits, st.Head)
		e.mu.Unlock()
		result = map[string]any{"payloadStatus": map[string]any{"status": "VALID"}}
	case "engine_getPayloadWithSealV1":
		var id string
		require.NoError(e.t, json.Unmarshal(req.Params[0], &id))
		e.mu.Lock()
		e.served++
		first := e.served == 1
		blockHash := e.blockOf[id]
		parent := ""
		for _, b := range e.builds {
			if b.payloadID == id {
				parent = b.parent
			}
		}
		e.mu.Unlock()
		if first {
			e.getPayloadEntered <- id
			select {
			case <-e.releaseFirst:
			case <-r.Context().Done():
				return
			}
		}
		result = map[string]any{
			"executionPayload": map[string]any{
				"parentHash": parent, "feeRecipient": engineHex(make([]byte, 20)), "stateRoot": engineHex(bytes.Repeat([]byte{0x33}, 32)),
				"receiptsRoot": engineHex(bytes.Repeat([]byte{0x44}, 32)), "logsBloom": "0x00", "prevRandao": engineHex(bytes.Repeat([]byte{0x55}, 32)),
				"blockNumber": "0x1", "gasLimit": "0x1c9c380", "gasUsed": "0x0", "timestamp": "0x1", "extraData": "0x00",
				"baseFeePerGas": "0x1", "blockHash": blockHash, "transactions": []string{}, "withdrawals": []any{},
				"blobGasUsed": "0x0", "excessBlobGas": "0x0",
			},
			"blockValue":    "0x0",
			"sealCompanion": map[string]any{"b1Update": "0x", "records": "0x", "rootInput": "0x01", "witnesses": []string{}, "provenance": "build"},
		}
	default:
		e.t.Errorf("engineDouble: unexpected method %s", req.Method)
		http.Error(w, "unexpected", http.StatusBadRequest)
		return
	}
	raw, err := json.Marshal(result)
	require.NoError(e.t, err)
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, req.ID, raw)
}

func (e *engineDouble) buildStarts() []buildStart {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]buildStart(nil), e.builds...)
}

func (e *engineDouble) commitHeads() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.commits...)
}

type fixedTrustBases struct{ tb *types.RootTrustBaseV1 }

func (s fixedTrustBases) GetByEpoch(context.Context, uint64) (*types.RootTrustBaseV1, error) {
	return s.tb, nil
}

// bootstrapEngine builds the verifier context of a shard whose first block is under construction on the EVM genesis block,
// and the root certificates (genuinely signed by a root quorum) that authorize its first round in shard epochs 0 and 1.
func bootstrapEngine(t *testing.T, leader string) (v *VerifierContext, genesisHash, genesisRoot []byte, certFor func(epoch uint64, rootRound uint64) (*types.UnicityCertificate, *certification.TechnicalRecord)) {
	t.Helper()
	c := certifiedchain.New(t, 3, 0)
	var doc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(c.Genesis.GenesisJSON(), &doc))
	var alloc map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(doc["alloc"], &alloc))
	for k := range alloc {
		if strings.EqualFold(strings.TrimPrefix(k, "0x"), strings.TrimPrefix(registryproof.RegistryAddress.Hex(), "0x")) {
			delete(alloc, k)
		}
	}
	doc["alloc"], _ = json.Marshal(alloc)
	source, err := json.Marshal(doc)
	require.NoError(t, err)
	art, err := registrygenesis.PinnedArtifact()
	require.NoError(t, err)
	prepared, err := registrygenesis.PrepareGenesisJSON(certifiedchain.Config(3), c.Pins, art, source, registrygenesis.GenesisJSONLimits{})
	require.NoError(t, err)
	origin := prepared.Origin()
	snapshot, err := registryproof.Verify(origin.ProofContext(), origin.BlockHash(), origin.Evidence())
	require.NoError(t, err)
	verifier, err := c.Signer.Verifier()
	require.NoError(t, err)
	pk, err := verifier.MarshalPublicKey()
	require.NoError(t, err)
	id, err := network.NodeIDFromPublicKeyBytes(pk)
	require.NoError(t, err)
	certFor = func(epoch, rootRound uint64) (*types.UnicityCertificate, *certification.TechnicalRecord) {
		tr := certifiedchain.Technical(0)
		tr.Round, tr.Epoch, tr.Leader = 1, epoch, leader
		uc := c.Certify(c.Signer, &types.InputRecord{Version: 1}, tr, rootRound)
		uc.UnicitySeal.NetworkID = 3
		uc.UnicitySeal.Signatures = nil
		require.NoError(t, uc.UnicitySeal.Sign(id.String(), c.Signer))
		return uc, tr
	}
	v = &VerifierContext{NetworkID: 3, PartitionID: 8, ShardID: types.ShardID{}, ShardConfHash: origin.FullShardConfHash().Bytes(), RootEpoch: 1,
		TrustBases: fixedTrustBases{tb: c.TrustBase}, Cursor: CursorNotActivated(), GenesisOrigin: origin, BootstrapSnapshot: snapshot}
	return v, origin.BlockHash().Bytes(), origin.StateRoot().Bytes(), certFor
}

func TestAbandonedBuildLeavesTheNextBuildOnTheCertifiedParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	verifier, genesisHash, genesisRoot, certificate := bootstrapEngine(t, "leader")
	engine := newEngineDouble(t, genesisHash, genesisRoot)
	secret, err := ParseSecret(strings.Repeat("ab", 32))
	require.NoError(t, err)
	adapter := NewAdapter(Config{EngineURL: engine.srv.URL, EthURL: engine.srv.URL, Secret: secret, Verifier: verifier}, nil)
	params := func(rootRound uint64) shardnode.RoundParams {
		uc, tr := certificate(0, rootRound)
		return shardnode.RoundParams{Round: tr.Round, Parent: shardnode.BlockRef{Hash: genesisHash, StateRoot: genesisRoot},
			AuthorizingCertificate: uc, AuthorizingTechnicalRecord: tr}
	}
	first, err := adapter.Build(ctx, params(4))
	require.NoError(t, err)
	done := make(chan error, 1)
	go func() { _, err := adapter.Seal(ctx, first); done <- err }()
	select {
	case id := <-engine.getPayloadEntered:
		require.Equal(t, engine.buildStarts()[0].payloadID, id)
	case <-ctx.Done():
		t.Fatal("no getPayload call arrived")
	}
	close(engine.releaseFirst)
	require.NoError(t, <-done)
	second, err := adapter.Build(ctx, params(9))
	require.NoError(t, err)
	require.NotEqual(t, first, second)
	starts := engine.buildStarts()
	require.Len(t, starts, 2)
	require.Equal(t, engineHex(genesisHash), starts[0].parent)
	require.Equal(t, starts[0].parent, starts[1].parent)
	require.Empty(t, engine.commitHeads())
}
