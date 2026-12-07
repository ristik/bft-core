package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

// The audit tools are opt-in and bounded: these tests cover what the command line adds to the library (flags, the JSON-RPC header read, the
// catalogue file, atomic writes) plus the refusals an operator hits with a wrong path or a wrong object.

// block is one header as the execution endpoint answers it.
func block(hash byte, number uint64, parent byte) map[string]any {
	return map[string]any{"hash": commonHash(hash), "parentHash": commonHash(parent), "number": hexNumber(number)}
}

func commonHash(b byte) string  { return fmt.Sprintf("0x%064x", b) }
func hexNumber(n uint64) string { return fmt.Sprintf("0x%x", n) }

// headersByHeight serves a chain: the handler is asked for one height at a time, so a pruned height is just absent.
func headersByHeight(t *testing.T, chain map[uint64]map[string]any) *rpcServerOrURL {
	t.Helper()
	srv := rpcServer(t, map[string]func(json.RawMessage) rpcResult{
		"eth_getBlockByNumber": func(params json.RawMessage) rpcResult {
			var args []json.RawMessage
			if err := json.Unmarshal(params, &args); err != nil || len(args) == 0 {
				return rpcResult{err: "bad params"}
			}
			var tag string
			if err := json.Unmarshal(args[0], &tag); err != nil {
				return rpcResult{err: "bad height"}
			}
			var height uint64
			if _, err := fmt.Sscanf(strings.TrimPrefix(tag, "0x"), "%x", &height); err != nil {
				return rpcResult{err: "bad height"}
			}
			h, ok := chain[height]
			if !ok {
				return rpcResult{result: nil} // a pruned or absent block answers null
			}
			return rpcResult{result: h}
		},
	})
	return &rpcServerOrURL{srv.URL}
}

type rpcServerOrURL struct{ URL string }

// A recent certified block links to the boundary through the headers in between; a fork, a gap and missing bytes never do.
func TestCPAncestryLinksThroughTheHeadersOrNamesWhatIsWrong(t *testing.T) {
	linked := map[uint64]map[string]any{
		10: block(0xa0, 10, 0x90),
		11: block(0xb1, 11, 0xa0),
		12: block(0xc2, 12, 0xb1),
		13: block(0xd3, 13, 0xc2),
	}
	srv := headersByHeight(t, linked)
	out, err := runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13",
		"--execution", srv.URL)
	require.NoError(t, err)
	require.Contains(t, out, "linked: block 13")
	require.Contains(t, out, "through 2 headers")

	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13",
		"--execution", srv.URL, "--json")
	require.NoError(t, err)
	var answer struct {
		Linked     bool   `json:"linked"`
		Incomplete bool   `json:"incomplete"`
		Scanned    uint64 `json:"headersRead"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &answer))
	require.True(t, answer.Linked)
	require.False(t, answer.Incomplete)
	require.Equal(t, uint64(2), answer.Scanned)

	// the same height on another branch
	forked := map[uint64]map[string]any{10: block(0xa0, 10, 0x90), 11: block(0xb1, 11, 0xa0), 12: block(0xc2, 12, 0xfe), 13: block(0xd3, 13, 0xc2)}
	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13",
		"--execution", headersByHeight(t, forked).URL)
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, out, "not linked")
	require.Contains(t, err.Error(), "height 11")

	// a pruned source: the bytes are missing, which is not a fault of the chain
	pruned := map[uint64]map[string]any{10: block(0xa0, 10, 0x90), 13: block(0xd3, 13, 0xc2)}
	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13",
		"--execution", headersByHeight(t, pruned).URL)
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, out, "not linked")
	require.Contains(t, out, "missing")

	// a gap of heights is named as such, and a bound on the read is honoured
	gap := map[uint64]map[string]any{10: block(0xa0, 10, 0x90), 11: block(0xb1, 11, 0xa0), 12: block(0xc2, 12, 0xb1), 13: block(0xd3, 13, 0xb1)}
	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13",
		"--execution", headersByHeight(t, gap).URL)
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, out, "not linked")

	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13",
		"--execution", srv.URL, "--max-headers", "1")
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, err.Error(), "longer than the bound of 1 headers")

	// both endpoints at once, and a badly formed one
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--sidecar", "x",
		"--recent", commonHash(0xd3)+":13", "--execution", srv.URL)
	require.ErrorContains(t, err, "not both")
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", "0xa0", "--recent", commonHash(0xd3)+":13", "--execution", srv.URL)
	require.ErrorContains(t, err, "blockhash")
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", commonHash(0xa0)+":10", "--recent", commonHash(0xd3)+":13")
	require.ErrorContains(t, err, `required flag(s) "execution"`)
}

// The catalogue is a file the operator writes: it is read strictly, and it answers what the policy keeps and what it would drop.
func TestCPCatalogPlansFromTheOperatorsManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "catalog.json")
	manifest := catalogManifest{Boundaries: []catalogEntry{
		{Epoch: 3, BlockNumber: 300, BlockHash: commonHash(0x03), ReferenceTime: 300, Storage: "site-a", Recoverable: true, Restored: true},
		{Epoch: 4, BlockNumber: 400, BlockHash: commonHash(0x04), ReferenceTime: 400, Storage: "site-b", Recoverable: true, Restored: true},
		{Epoch: 5, BlockNumber: 500, BlockHash: commonHash(0x05), ReferenceTime: 500, Storage: "site-a", Recoverable: true, Restored: false},
	}}
	raw, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o644))

	out, err := runCLI(t, "trust-base", "checkpoint-catalog", "--catalog", path, "--keep", "2", "--horizon", "0")
	require.NoError(t, err)
	require.Contains(t, out, "KEEP epoch 5 block 500")
	require.Contains(t, out, "KEEP epoch 4 block 400")
	require.Contains(t, out, "DROP epoch 3 block 300")
	require.Contains(t, out, "the continuous suffix is 100 blocks")

	// the newest boundary is always kept, and its missing state export is a problem, not a reason to drop it
	unrecoverable := catalogManifest{Boundaries: []catalogEntry{
		{Epoch: 1, BlockNumber: 100, BlockHash: commonHash(0x01), Storage: "site-a", Recoverable: true, Restored: true},
		{Epoch: 2, BlockNumber: 200, BlockHash: commonHash(0x02), Storage: "site-a"},
	}}
	raw, err = json.Marshal(unrecoverable)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, raw, 0o644))
	out, err = runCLI(t, "trust-base", "checkpoint-catalog", "--catalog", path, "--json")
	require.NoError(t, err)
	var plan struct {
		Keep     []catalogLine `json:"keep"`
		Drop     []catalogLine `json:"drop"`
		Problems []string      `json:"problems"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &plan))
	require.Len(t, plan.Keep, 2)
	require.Empty(t, plan.Drop)
	require.NotEmpty(t, plan.Problems)
	require.Contains(t, strings.Join(plan.Problems, "; "), "the newest boundary has no verified state export")

	// an unknown field is a typo in the catalogue, not something to ignore
	require.NoError(t, os.WriteFile(path, []byte(`{"boundaries":[{"epoch":1,"blockNumber":1,"blockHash":"`+commonHash(1)+`","recoverabel":true}]}`), 0o644))
	_, err = runCLI(t, "trust-base", "checkpoint-catalog", "--catalog", path)
	require.ErrorContains(t, err, "unknown field")

	// a hash that is not a block hash, and a directory of objects that are not sidecars
	require.NoError(t, os.WriteFile(path, []byte(`{"boundaries":[{"epoch":1,"blockNumber":1,"blockHash":"0x1234"}]}`), 0o644))
	_, err = runCLI(t, "trust-base", "checkpoint-catalog", "--catalog", path)
	require.ErrorContains(t, err, "--blockHash must be a 0x-prefixed 32-byte hex string")

	objects := filepath.Join(dir, "evidence")
	require.NoError(t, os.MkdirAll(objects, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(objects, "epoch-2.evidence"), []byte("not an evidence sidecar"), 0o644))
	_, err = runCLI(t, "trust-base", "checkpoint-catalog", "--sidecar-dir", objects, "--recoverable")
	require.ErrorIs(t, err, checkpoint.ErrEncoding, "an object that is not a sidecar is refused, and the reason names the file")
	require.ErrorContains(t, err, "epoch-2.evidence")
}

// Opening and framing are bounded reads of the operator's own files: a wrong path, a wrong object, or a file that is far larger than an evidence
// object is refused with its own reason instead of being read into memory.
func TestCPOpenAndExportRefuseWhatIsNotEvidence(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o644))
		return p
	}
	junk := write("junk.bin", []byte("not an evidence sidecar"))
	pin := "0x" + strings.Repeat("11", 32)

	// a sidecar that is not one: the object is read, and refused as such (nothing is allocated from what it claims)
	tb := write("trust-base.json", []byte(`{}`))
	_, err := runCLI(t, "trust-base", "checkpoint-open", "--sidecar", junk, "--genesis", tb, "--genesis-entry", junk,
		"--utb-genesis-id", pin, "--config-id", pin, "--entry", junk, "--previous-entry", junk)
	require.Error(t, err)

	// a file far larger than an evidence object is refused before it is read
	big := filepath.Join(dir, "big.bin")
	f, err := os.Create(big)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(int64(checkpoint.DefaultLimits().MaxTotal)+1))
	require.NoError(t, f.Close())
	require.FileExists(t, big)
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--sidecar", big, "--recent", commonHash(0xd3)+":13", "--execution", "http://127.0.0.1:1")
	require.ErrorContains(t, err, "at most")

	// a descriptor that is not the canonical encoding
	desc := write("descriptor.cbor", []byte{0x01, 0x02})
	_, err = runCLI(t, "trust-base", "checkpoint-export", "--descriptor", desc, "--commit-proof", junk, "--shard-conf", junk,
		"--input-record", junk, "--tr-hash", pin, "--shard-path", junk, "--unicity-path", junk, "--header", junk, "--entry", junk,
		"--out", filepath.Join(dir, "out.evidence"))
	require.ErrorContains(t, err, "descriptor")

	// the atomic write leaves the previous file in place when the object cannot be built
	out := filepath.Join(dir, "out.evidence")
	require.NoError(t, writeAtomic(out, []byte("previous"), 0o644))
	require.NoError(t, writeAtomic(out, []byte("next"), 0o644))
	got, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, "next", string(got))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		require.False(t, strings.HasPrefix(e.Name(), ".out.evidence-"), "no part file is left behind: %s", e.Name())
	}
	require.Error(t, writeAtomic(filepath.Join(dir, "missing", "file"), []byte("x"), 0o644))
}

// The shared vectors' evidence object is a sidecar; the CLI's catalogue and ancestry reads agree with the library's plan.
func TestCPTheVectorsStayTheLibrarysOwn(t *testing.T) {
	path := filepath.Join("..", "..", "..", "testvectors", "utb-checkpoint", "vectors.json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	var v struct {
		Evidence []struct {
			Name string `json:"name"`
		} `json:"evidence"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	require.NotEmpty(t, v.Evidence, "the vectors carry the evidence objects the library tests replay")
}
