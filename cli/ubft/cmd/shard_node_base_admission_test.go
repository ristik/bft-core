package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-go-base/types"
)

// importedClient answers the RPCs of an execution client that imported the block of realEpochTwoPin, and admits its head as ureth does: the
// presented binding must be the retained one. It starts with the genuine companion that the exporting node had retained.
type importedClient struct {
	*engineapi.Adapter
	header    map[string]any
	parent    map[string]any
	companion map[string]any
	network   uint64
	root      string
	admitted  int
}

func hex0x(b []byte) string { return "0x" + hex.EncodeToString(b) }

func newImportedClient(t *testing.T) *importedClient {
	t.Helper()
	const dir = "testdata/certified-base-pin/"
	raw, err := os.ReadFile(dir + "base-evidence.cbor")
	require.NoError(t, err)
	evidence, err := archive.DecodeBaseEvidence(raw)
	require.NoError(t, err)
	exported, err := os.ReadFile(dir + "exported-binding.cbor")
	require.NoError(t, err)
	binding, err := engineapi.DecodePairBinding(exported)
	require.NoError(t, err)
	uc, _, err := loadRestorePin(dir+"pin.uc.cbor", dir+"pin.tr.cbor")
	require.NoError(t, err)
	b, err := archivewiring.EvidenceBlock(evidence, [32]byte(uc.InputRecord.BlockHash))
	require.NoError(t, err)

	c := &importedClient{network: binding.NetworkID, root: hex0x(binding.RootGenesisID[:]),
		header: map[string]any{"number": "0x8c", "hash": hex0x(uc.InputRecord.BlockHash), "parentHash": hex0x(b.ParentHash[:]), "stateRoot": hex0x(uc.InputRecord.Hash),
			"timestamp": "0x1", "extraData": hex0x(b.Extra)},
		parent: map[string]any{"number": "0x8b", "hash": hex0x(b.ParentHash[:]), "parentHash": hex0x(make([]byte, 32)), "stateRoot": hex0x(b.Certificate.InputRecord.Hash), "timestamp": "0x0"},
		companion: map[string]any{"rootInput": hex0x(evidence.RootInput), "pairBinding": hex0x(exported), "b1Update": "0x", "records": "0x", "provenance": "newPayload",
			"witnesses": []string{hex0x(evidence.UC), hex0x(evidence.TR)}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			Params []any  `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		resp := map[string]any{"jsonrpc": "2.0", "id": 1}
		switch req.Method {
		case "eth_getBlockByNumber":
			resp["result"] = c.header // latest and finalized
		case "eth_getBlockByHash":
			if resp["result"] = c.header; req.Params[0] == c.parent["hash"] {
				resp["result"] = c.parent
			}
		case "unicity_getSealCompanionV1":
			resp["result"] = map[string]any{"status": "missing"}
			if c.companion != nil {
				resp["result"] = map[string]any{"status": "found", "companion": c.companion}
			}
		case "engine_sealConfigV1":
			resp["result"] = map[string]any{"networkId": c.network, "rootGenesisId": c.root}
		case "engine_admitParentV1":
			if req.Params[0] != c.companion["pairBinding"] {
				resp["error"] = map[string]any{"code": -39002, "message": "presented binding is not the retained one for block 140"}
				break
			}
			c.admitted++
			resp["result"] = nil
		default:
			t.Errorf("the check of a pin calls %s", req.Method)
		}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Error(err)
		}
	}))
	t.Cleanup(srv.Close)
	c.Adapter = engineapi.NewAdapter(engineapi.Config{EngineURL: srv.URL, EthURL: srv.URL}, nil)
	return c
}

// The two things that an import stores beside the block and that the block's hash doesn't cover are the binding's activation and the witnesses. A
// supplier who changes them gets an import with the right head and finality. The node finds it before its request takes the journal's place, and
// says what to do; the same command then works with a good import.
func TestAnImportWithAnotherCompanionLeavesNothingBehind(t *testing.T) {
	ctx := context.Background()
	check, _ := realEpochTwoPin(t)
	journalCtx, dir := baseJournalContext(t), t.TempDir()
	journal := filepath.Join(dir, "journal.db")
	request := func(client *importedClient) error {
		c := check()
		c.Client = client
		_, err := requestCertifiedBase(ctx, journal, "", journalCtx, c.UC, c.TR, [32]byte{7}, func(ctx context.Context) error { return checkCertifiedBasePin(ctx, c) })
		return err
	}
	// a genuine pair of the same network, shard and epoch that did not authorize the block: the pin's own
	ownUC, err := os.ReadFile("testdata/certified-base-pin/pin.uc.cbor")
	require.NoError(t, err)
	ownTR, err := os.ReadFile("testdata/certified-base-pin/pin.tr.cbor")
	require.NoError(t, err)
	witnesses := func(c *importedClient, w ...string) { c.companion["witnesses"] = append([]string{}, w...) }
	genuine := func(c *importedClient) (uc, tr string) {
		w := c.companion["witnesses"].([]string)
		return w[0], w[1]
	}
	const again = "import the block again into a new data directory"
	for name, tt := range map[string]struct {
		change func(*importedClient)
		says   string
	}{
		"another activation": {func(c *importedClient) {
			raw, err := hex.DecodeString(strings.TrimPrefix(c.companion["pairBinding"].(string), "0x"))
			require.NoError(t, err)
			b, err := engineapi.DecodePairBinding(raw)
			require.NoError(t, err)
			b.ActivationID[0] ^= 1
			raw, err = b.Encode()
			require.NoError(t, err)
			c.companion["pairBinding"] = hex0x(raw)
		}, again},
		"no witnesses":      {func(c *importedClient) { witnesses(c) }, again},
		"garbage witnesses": {func(c *importedClient) { witnesses(c, "0x01", "0x02") }, again},
		"three witnesses":   {func(c *importedClient) { uc, tr := genuine(c); witnesses(c, uc, tr, tr) }, again},
		"another genuine pair": {func(c *importedClient) {
			witnesses(c, hex0x(ownUC), hex0x(ownTR))
		}, again},
		"a technical record of another certificate": {func(c *importedClient) { uc, _ := genuine(c); witnesses(c, uc, hex0x(ownTR)) }, again},
		"a certificate without a quorum": {func(c *importedClient) {
			ucHex, tr := genuine(c)
			raw, err := hex.DecodeString(strings.TrimPrefix(ucHex, "0x"))
			require.NoError(t, err)
			uc := &types.UnicityCertificate{}
			require.NoError(t, types.Cbor.Unmarshal(raw, uc))
			for id := range uc.UnicitySeal.Signatures {
				if len(uc.UnicitySeal.Signatures) > 1 {
					delete(uc.UnicitySeal.Signatures, id)
				}
			}
			raw, err = types.Cbor.Marshal(uc)
			require.NoError(t, err)
			witnesses(c, hex0x(raw), tr)
		}, again},
		"another root input":          {func(c *importedClient) { c.companion["rootInput"] = hex0x([]byte{1}) }, again},
		"no companion":                {func(c *importedClient) { c.companion = nil }, again},
		"a client of another network": {func(c *importedClient) { c.network++ }, "execution client is pinned to another network"},
	} {
		t.Run(name, func(t *testing.T) {
			client := newImportedClient(t)
			tt.change(client)
			err := request(client)
			require.ErrorContains(t, err, tt.says)
			require.Equal(t, tt.says == again, strings.Contains(err.Error(), again), "only another import is advised where it helps")
			require.Zero(t, client.admitted)
			left, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Empty(t, left, "nothing was written")
		})
	}
	client := newImportedClient(t)
	require.NoError(t, request(client))
	require.Equal(t, 1, client.admitted)
}

// What `seed restore-pin` writes for the import is, byte for byte, what the node that executed the block had retained for it. That node had followed
// the chain from genesis, and this one knows the activations only: the history that a binding depends on is the same for both.
func TestTheImportsAdmissionIsTheExportersOwn(t *testing.T) {
	ctx := context.Background()
	check, _ := realEpochTwoPin(t)
	c := check()
	history, err := archivewiring.NewPinHistory(c.Genesis, c.Protocol, c.Shard, archivewiring.PinLimits{})
	require.NoError(t, err)
	activation, err := c.Fetch(ctx, "", 2)
	require.NoError(t, err)
	require.NoError(t, history.Activate(ctx, activation))

	raw, err := os.ReadFile("testdata/certified-base-pin/base-evidence.cbor")
	require.NoError(t, err)
	evidence, err := archive.DecodeBaseEvidence(raw)
	require.NoError(t, err)
	hash := [32]byte(c.UC.InputRecord.BlockHash)
	b, err := archivewiring.EvidenceBlock(evidence, hash)
	require.NoError(t, err)
	ordinary := archivewiring.NewRootIntervals(history.Verified()).Ordinary
	file, err := baseAdmissionFile(ctx, history, evidence, &seed.RestorePin{RootEpoch: 2}, c.UC, c.Origin)
	require.NoError(t, err)

	exported, err := os.ReadFile("testdata/certified-base-pin/exported-binding.cbor")
	require.NoError(t, err)
	require.JSONEq(t, `{"pairBinding":"`+hex0x(exported)+`","witnesses":["`+hex0x(evidence.UC)+`","`+hex0x(evidence.TR)+`"]}`, string(file))
	binding, err := engineapi.DecodePairBinding(exported)
	require.NoError(t, err)
	require.EqualValues(t, 2, binding.OriginRootEpoch)
	entry, ok := history.Activated(2)
	require.True(t, ok)
	require.Equal(t, entry.ActivationCommitID(), binding.ActivationID)

	_, err = archivewiring.EvidenceBlock(evidence, [32]byte{1})
	require.ErrorIs(t, err, archivewiring.ErrBaseAdmission, "the header of another block")
	for name, change := range map[string]func(*engineapi.RetainedBlock){
		"another parent":     func(b *engineapi.RetainedBlock) { b.ParentHash[0] ^= 1 },
		"another root input": func(b *engineapi.RetainedBlock) { b.RootInput = append(bytes.Clone(b.RootInput), 0) },
		// its last bytes are the hash of the record import, which the pair doesn't decide: only the block's commitment does
		"a root input with other records": func(b *engineapi.RetainedBlock) {
			b.RootInput = bytes.Clone(b.RootInput)
			b.RootInput[len(b.RootInput)-1] ^= 1
		},
		"the pin's own pair": func(b *engineapi.RetainedBlock) { b.Certificate, b.TechnicalRecord = c.UC, c.TR },
	} {
		changed := b
		change(&changed)
		_, err := history.BaseAdmission(ctx, hash, changed, c.Origin, ordinary)
		require.ErrorIs(t, err, archivewiring.ErrBaseAdmission, name)
	}
	_, err = history.BaseAdmission(ctx, hash, b, c.Origin, func(uint64, uint64) error { return context.Canceled })
	require.ErrorIs(t, err, archivewiring.ErrBaseAdmission, "a round outside its epoch's interval")
}
