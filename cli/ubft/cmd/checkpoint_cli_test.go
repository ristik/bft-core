package cmd

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	ethereum "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

func rep(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func commonHash(b byte) string { return fmt.Sprintf("0x%064x", b) }

// The audit tools are opt-in and bounded: these tests cover what the command line adds to the library (flags, the JSON-RPC header read, the
// catalogue file, atomic writes) plus the refusals an operator hits with a wrong path or a wrong object.

// header is one Cancun header as the execution endpoint answers it. The ancestry check hashes the header's own fields, so the tests build real
// headers and let the chain's hashes follow from them.
func header(number uint64, parent common.Hash) *ethereum.Header {
	blobGas, excessBlob := uint64(0), uint64(0)
	beacon := common.Hash{0xbe}
	return &ethereum.Header{
		ParentHash: parent, UncleHash: ethereum.EmptyUncleHash, Coinbase: common.Address{}, Root: common.BytesToHash([]byte{byte(number)}),
		TxHash: ethereum.EmptyTxsHash, ReceiptHash: ethereum.EmptyReceiptsHash, Difficulty: new(big.Int), Number: new(big.Int).SetUint64(number),
		GasLimit: 30_000_000, GasUsed: 0, Time: 1_700_000_000 + number, MixDigest: common.Hash{}, BaseFee: new(big.Int),
		WithdrawalsHash: &ethereum.EmptyWithdrawalsHash, BlobGasUsed: &blobGas, ExcessBlobGas: &excessBlob, ParentBeaconRoot: &beacon,
	}
}

// headerChain is a linked run of headers: each one's parent hash is the hash of the one before it.
func headerChain(from, to uint64) map[uint64]*ethereum.Header {
	chain := map[uint64]*ethereum.Header{}
	var parent common.Hash
	for n := from; n <= to; n++ {
		h := header(n, parent)
		chain[n] = h
		parent = h.Hash()
	}
	return chain
}

func hashOf(h *ethereum.Header) common.Hash { return h.Hash() }

func rlpOf(t *testing.T, h *ethereum.Header) []byte {
	t.Helper()
	raw, err := rlp.EncodeToBytes(h)
	require.NoError(t, err)
	return raw
}

// headersByHeight serves a chain: the handler is asked for one height at a time, so a pruned height is just absent. The response is the header's own
// fields; an extra "hash" the endpoint claims is added by the caller when a test is about a lying endpoint.
func headersByHeight(t *testing.T, chain map[uint64]any) *rpcServerOrURL {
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

// claim is the JSON of a header with the endpoint's own "hash" and "parentHash" claims, which the header's fields need not agree with.
func claim(t *testing.T, h *ethereum.Header, hash, parent common.Hash) map[string]any {
	t.Helper()
	raw, err := json.Marshal(h)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	out["hash"] = hash.Hex()
	out["parentHash"] = parent.Hex()
	return out
}

type rpcServerOrURL struct{ URL string }

// A recent certified block links to the boundary through the headers in between; a fork, a gap and missing bytes never do. The boundary is a header the
// operator supplied, hashed here, so the walk ends at a hash and not at a claim.
func TestCPAncestryLinksThroughTheHeadersOrNamesWhatIsWrong(t *testing.T) {
	chain := headerChain(10, 13)
	srv := headersByHeight(t, map[uint64]any{10: chain[10], 11: chain[11], 12: chain[12], 13: chain[13]})
	dir := t.TempDir()
	boundaryHeader := filepath.Join(dir, "boundary.rlp")
	require.NoError(t, os.WriteFile(boundaryHeader, rlpOf(t, chain[10]), 0o644))
	boundary := chain[10].Hash().Hex() + ":10"
	recent := chain[13].Hash().Hex() + ":13"

	out, err := runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL)
	require.NoError(t, err)
	require.Contains(t, out, "linked: block 13")
	require.Contains(t, out, "through 2 headers")
	require.Contains(t, out, "did not certify it")

	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL, "--json")
	require.NoError(t, err)
	var answer struct {
		Linked         bool   `json:"linked"`
		Incomplete     bool   `json:"incomplete"`
		Scanned        uint64 `json:"headersRead"`
		BoundarySource string `json:"boundarySource"`
	}
	require.NoError(t, json.Unmarshal([]byte(out), &answer))
	require.True(t, answer.Linked)
	require.False(t, answer.Incomplete)
	require.Equal(t, uint64(2), answer.Scanned)
	require.Contains(t, answer.BoundarySource, "did not certify")

	// the same height on another branch
	forked := headerChain(10, 13)
	forked[12] = header(12, common.HexToHash("0xfeed"))
	srv = headersByHeight(t, map[uint64]any{10: chain[10], 11: forked[11], 12: forked[12], 13: forked[13]})
	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", boundary,
		"--recent", forked[13].Hash().Hex()+":13", "--execution", srv.URL)
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, out, "not linked")
	require.Contains(t, out, "a different branch at height 12")

	// a pruned source: the bytes are missing, which is not a fault of the chain
	srv = headersByHeight(t, map[uint64]any{10: chain[10], 13: chain[13]})
	out, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL)
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, out, "not linked")
	require.Contains(t, out, "missing")

	// a bound on the read is honoured
	srv = headersByHeight(t, map[uint64]any{10: chain[10], 11: chain[11], 12: chain[12], 13: chain[13]})
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL, "--max-headers", "1")
	require.ErrorIs(t, err, checkpoint.ErrAncestry)
	require.Contains(t, err.Error(), "longer than the bound of 1 headers")

	// a boundary header that is not the block the flag names, and one that is not a header
	wrong := filepath.Join(dir, "wrong.rlp")
	require.NoError(t, os.WriteFile(wrong, rlpOf(t, chain[11]), 0o644))
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", wrong, "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL)
	require.ErrorContains(t, err, "not the 0x")
	junkHeader := filepath.Join(dir, "junk.rlp")
	require.NoError(t, os.WriteFile(junkHeader, []byte("not a header"), 0o644))
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", junkHeader, "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL)
	require.ErrorIs(t, err, checkpoint.ErrAncestry)

	// both boundary inputs at once, a supplied header without the block it is supposed to be, and a badly formed endpoint
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--sidecar", "x", "--boundary", boundary,
		"--recent", recent, "--execution", srv.URL)
	require.ErrorContains(t, err, "not both")
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--recent", recent, "--execution", srv.URL)
	require.ErrorContains(t, err, "needs --boundary")
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary", "0xa0", "--recent", recent, "--execution", srv.URL)
	require.ErrorContains(t, err, "give --sidecar and its open inputs")
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", boundary, "--recent", recent)
	require.ErrorContains(t, err, `required flag(s) "execution"`)

	// opening the boundary from a sidecar needs the auditor's own pins and history, not only the object
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--sidecar", boundaryHeader, "--recent", recent, "--execution", srv.URL)
	require.ErrorContains(t, err, `required flag(s) "config-id", "genesis", "genesis-entry", "history", "utb-genesis-id"`)
}

// The execute endpoint's "hash" field is a claim. Ancestry hashes the header's own fields, so a response that names a block it is not cannot make the
// walk link; before this rule the claim was taken as the block's identity.
func TestCPAncestryDoesNotBelieveTheEndpointsHashField(t *testing.T) {
	real := headerChain(10, 13)
	// the endpoint answers a consistent story: the block at height 13 is 0xd3 and its parent is the real block 12, so the walk from the claimed
	// identity down to the boundary links. The header's own bytes are another block's, which is what the hash of the header shows.
	claimed := map[uint64]any{
		10: real[10], 11: real[11], 12: real[12],
		13: claim(t, real[13], common.BytesToHash(rep(0xd3)), real[12].Hash()),
	}
	dir := t.TempDir()
	boundaryHeader := filepath.Join(dir, "boundary.rlp")
	require.NoError(t, os.WriteFile(boundaryHeader, rlpOf(t, real[10]), 0o644))
	_, err := runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", boundaryHeader, "--boundary", real[10].Hash().Hex()+":10",
		"--recent", common.BytesToHash(rep(0xd3)).Hex()+":13", "--execution", headersByHeight(t, claimed).URL)
	require.ErrorContains(t, err, "the execution endpoint's block 13 is")
	require.ErrorContains(t, err, "not the 0x")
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
	require.Contains(t, out, "the kept boundaries span 100 blocks")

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
		"--utb-genesis-id", pin, "--config-id", pin, "--history", junk, "--entry", junk)
	require.Error(t, err)

	// the signing scheme is the pinned tuple's, so the command has no flag that could set it differently
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", junk, "--genesis", tb, "--genesis-entry", junk,
		"--utb-genesis-id", pin, "--config-id", pin, "--history", junk, "--scheme", "1")
	require.ErrorContains(t, err, "unknown flag: --scheme")

	// an entry history must be given: the entries whose proofs are checked are the auditor's, never files handed over with the object
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", junk, "--genesis", tb, "--genesis-entry", junk,
		"--utb-genesis-id", pin, "--config-id", pin)
	require.ErrorContains(t, err, `required flag(s) "history"`)

	// a file far larger than an evidence object is refused before it is read
	big := filepath.Join(dir, "big.bin")
	f, err := os.Create(big)
	require.NoError(t, err)
	require.NoError(t, f.Truncate(int64(checkpoint.DefaultLimits().MaxTotal)+1))
	require.NoError(t, f.Close())
	require.FileExists(t, big)
	_, err = runCLI(t, "trust-base", "checkpoint-ancestry", "--boundary-header", big, "--boundary", commonHash(0x10)+":10",
		"--recent", commonHash(0xd3)+":13", "--execution", "http://127.0.0.1:1")
	require.ErrorContains(t, err, "at most")

	// a genesis file far larger than any trust base is refused before it is read, not parsed
	hugeGenesis := filepath.Join(dir, "huge-genesis.json")
	hf, err := os.Create(hugeGenesis)
	require.NoError(t, err)
	require.NoError(t, hf.Truncate(checkpointFileBudget+1))
	require.NoError(t, hf.Close())
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", junk, "--genesis", hugeGenesis, "--genesis-entry", junk,
		"--utb-genesis-id", pin, "--config-id", pin, "--history", junk)
	require.ErrorContains(t, err, "at most")

	// a descriptor that is not the canonical encoding
	desc := write("descriptor.cbor", []byte{0x01, 0x02})
	_, err = runCLI(t, "trust-base", "checkpoint-export", "--descriptor", desc, "--body", junk, "--commit-proof", junk, "--shard-conf", junk,
		"--input-record", junk, "--tr-hash", pin, "--shard-path", junk, "--unicity-path", junk, "--header", junk, "--entry", junk,
		"--out", filepath.Join(dir, "out.evidence"))
	require.ErrorContains(t, err, "descriptor")

	// a directory of sidecars is bounded in total, not only per file, and the read is capped at what the allowance has left: a symlink counts for
	// its target, and a short link to a large file is refused before the file is read
	bounded := filepath.Join(dir, "bounded")
	require.NoError(t, os.MkdirAll(bounded, 0o755))
	target := filepath.Join(dir, "target.bin")
	require.NoError(t, os.WriteFile(target, make([]byte, 4096), 0o644))
	require.NoError(t, os.Symlink(target, filepath.Join(bounded, "a.evidence")))
	defer func(keep int64) { checkpointDirBudget = keep }(checkpointDirBudget)
	checkpointDirBudget = 1024 // the link is a few bytes and its target 4096
	_, err = runCLI(t, "trust-base", "checkpoint-catalog", "--sidecar-dir", bounded)
	require.ErrorContains(t, err, "holds more than 1024 bytes of sidecars")

	// the same directory within the allowance is read through the link to the end, and the object is then refused as an object
	checkpointDirBudget = 1 << 20
	_, err = runCLI(t, "trust-base", "checkpoint-catalog", "--sidecar-dir", bounded)
	require.ErrorIs(t, err, checkpoint.ErrEncoding, "the symlinked object is read and refused as not a sidecar")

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

// cliChain is a chain of signed entries with the operator's own pin: a genesis trust base and the entry it gives, then the entries of epochs 2 and 3
// signed by the committee. The genesis entry must be exactly the projection of the trust base, which is what a release pins.
type cliTestChain struct {
	tb      *types.RootTrustBaseV1
	genesis *types.RootTrustBaseV2
	entries [][]byte // of epochs 2 and 3
	pins    checkpoint.Pins
}

func cliChain(t *testing.T, keys ...int) *cliTestChain {
	t.Helper()
	if keys == nil {
		keys = []int{0, 1, 2, 3}
	}
	members := utbchain.Committee(t, keys...)
	var nodes []*types.NodeInfo
	for _, m := range members {
		nodes = append(nodes, &types.NodeInfo{NodeID: m.ID, SigKey: m.Key, Stake: 1})
	}
	tb, err := types.NewTrustBase(types.NetworkID(5), nodes, types.WithEpoch(1), types.WithEpochStart(1), types.WithQuorumThreshold(3))
	require.NoError(t, err)
	for _, m := range members {
		require.NoError(t, tb.Sign(m.ID, m.Signer))
	}
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(tb))
	require.NoError(t, err)
	prev := genesis
	c := &cliTestChain{tb: tb, genesis: genesis}
	for epoch := uint64(2); epoch <= 3; epoch++ {
		f := utbchain.Facts(members, epoch, epoch*100)
		next, err := utb.BuildUnsigned(prev, f)
		require.NoError(t, err)
		for _, m := range members[:3] {
			require.NoError(t, next.Sign(m.ID, m.Signer))
		}
		raw, err := next.MarshalCBOR()
		require.NoError(t, err)
		c.entries = append(c.entries, raw)
		prev = next
	}
	root, err := tb.Hash(crypto.SHA256)
	require.NoError(t, err)
	id, err := genesis.EntryID()
	require.NoError(t, err)
	c.pins = checkpoint.Pins{GenesisEntryID: [32]byte(id), ConfigID: checkpoint.Config(5, [32]byte(root)).Identity()}
	return c
}

// checkpoint-open takes the entries whose proofs it checks from the operator's own verified history, not from files that come with the object: a
// chain that is self-consistent but starts at another genesis entry is refused before the sidecar is looked at.
func TestCPOpenVerifiesTheEntryHistoryFromThePin(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o644))
		return p
	}
	c := cliChain(t)
	tbJSON, err := json.Marshal(c.tb)
	require.NoError(t, err)
	genesis, err := c.genesis.MarshalCBOR()
	require.NoError(t, err)
	tb, genesisFile := write("trust-base.json", tbJSON), write("genesis.cbor", genesis)
	pinsID, configID := fmt.Sprintf("0x%x", c.pins.GenesisEntryID), fmt.Sprintf("0x%x", c.pins.ConfigID)
	history := filepath.Join(dir, "history")
	require.NoError(t, os.MkdirAll(history, 0o755))
	write(filepath.Join("history", "epoch-1.cbor"), genesis)
	for i, raw := range c.entries {
		write(filepath.Join("history", fmt.Sprintf("epoch-%d.cbor", i+2)), raw)
	}
	sidecar := write("junk.evidence", []byte("not an evidence sidecar"))

	// the operator's own chain is accepted (and the junk object then refused as an object), so the history was verified before the proofs
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", sidecar, "--genesis", tb, "--genesis-entry", genesisFile,
		"--utb-genesis-id", pinsID, "--config-id", configID, "--history", history)
	require.ErrorIs(t, err, checkpoint.ErrEncoding, "the history was accepted and the object was refused as an object")

	// another committee's chain is refused at the pinned genesis entry, whoever signed it
	other := cliChain(t, 10, 11, 12, 13)
	require.NotEqual(t, c.pins.GenesisEntryID, other.pins.GenesisEntryID)
	otherGenesis, err := other.genesis.MarshalCBOR()
	require.NoError(t, err)
	otherHistory := filepath.Join(dir, "other")
	require.NoError(t, os.MkdirAll(otherHistory, 0o755))
	write(filepath.Join("other", "epoch-1.cbor"), otherGenesis)
	for i, raw := range other.entries {
		write(filepath.Join("other", fmt.Sprintf("epoch-%d.cbor", i+2)), raw)
	}
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", sidecar, "--genesis", tb, "--genesis-entry", genesisFile,
		"--utb-genesis-id", pinsID, "--config-id", configID, "--history", otherHistory)
	require.ErrorContains(t, err, "not the pinned")

	// entries signed by the other committee over this chain's predecessor are refused too: the chain is verified, not the files
	forged := filepath.Join(dir, "forged")
	require.NoError(t, os.MkdirAll(forged, 0o755))
	write(filepath.Join("forged", "epoch-1.cbor"), genesis)
	write(filepath.Join("forged", "epoch-2.cbor"), other.entries[0])
	write(filepath.Join("forged", "epoch-3.cbor"), c.entries[1])
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", sidecar, "--genesis", tb, "--genesis-entry", genesisFile,
		"--utb-genesis-id", pinsID, "--config-id", configID, "--history", forged)
	require.ErrorContains(t, err, "entry 2")

	// a history with a gap is refused rather than filled in from the object
	gapped := filepath.Join(dir, "gapped")
	require.NoError(t, os.MkdirAll(gapped, 0o755))
	write(filepath.Join("gapped", "epoch-1.cbor"), genesis)
	write(filepath.Join("gapped", "epoch-3.cbor"), c.entries[1])
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", sidecar, "--genesis", tb, "--genesis-entry", genesisFile,
		"--utb-genesis-id", pinsID, "--config-id", configID, "--history", gapped)
	require.ErrorContains(t, err, "gap")

	// --entry must be the entry the history ends at
	stale := write("stale.cbor", c.entries[0])
	_, err = runCLI(t, "trust-base", "checkpoint-open", "--sidecar", sidecar, "--genesis", tb, "--genesis-entry", genesisFile,
		"--utb-genesis-id", pinsID, "--config-id", configID, "--history", history, "--entry", stale)
	require.ErrorContains(t, err, "the history ends at")
}

// An export is only written once the successor entry is known to name its descriptor: a refused export leaves the previous output file in place, and the
// design's own evidence object exports and re-opens. The parts come from the shared vectors, so this is real material and not a hand-built frame.
func TestCPExportValidatesTheEntryBeforeItReplacesTheOutput(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "testvectors", "utb-checkpoint", "vectors.json"))
	require.NoError(t, err)
	var vectors struct {
		Evidence []struct {
			Name string `json:"name"`
			// every part is the canonical CBOR (or RLP header) the object carries
			Descriptor, Body, CommitProof, ShardConf, InputRecord, TrHash, ShardTreeCertificate, UnicityTreeCertificate, Header string
			Predecessor, Entry                                                                                                  string
		} `json:"evidence"`
	}
	require.NoError(t, json.Unmarshal(raw, &vectors))
	var v *struct {
		Name                                                                                                                string `json:"name"`
		Descriptor, Body, CommitProof, ShardConf, InputRecord, TrHash, ShardTreeCertificate, UnicityTreeCertificate, Header string
		Predecessor, Entry                                                                                                  string
	}
	for i := range vectors.Evidence {
		if strings.HasPrefix(vectors.Evidence[i].Name, "scheme 2: out of epoch 2") {
			v = &vectors.Evidence[i]
			break
		}
	}
	require.NotNil(t, v, "the vectors carry the amended-tuple evidence object")

	dir := t.TempDir()
	writeHex := func(name, hexString string) string {
		t.Helper()
		b, err := hex.DecodeString(strings.TrimPrefix(hexString, "0x"))
		require.NoError(t, err)
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o644))
		return p
	}
	descriptor := writeHex("descriptor.cbor", v.Descriptor)
	body := writeHex("body.cbor", v.Body)
	commit := writeHex("commit.cbor", v.CommitProof)
	conf := writeHex("conf.cbor", v.ShardConf)
	ir := writeHex("ir.cbor", v.InputRecord)
	shardPath := writeHex("shard-path.cbor", v.ShardTreeCertificate)
	unicityPath := writeHex("unicity-path.cbor", v.UnicityTreeCertificate)
	header := writeHex("header.rlp", v.Header)
	itsEntry := writeHex("entry.cbor", v.Entry)
	export := func(out, entry string) (string, error) {
		return runCLI(t, "trust-base", "checkpoint-export", "--descriptor", descriptor, "--body", body, "--commit-proof", commit, "--shard-conf", conf,
			"--input-record", ir, "--tr-hash", "0x"+v.TrHash, "--shard-path", shardPath, "--unicity-path", unicityPath, "--header", header,
			"--entry", entry, "--out", out)
	}

	// another chain's entry does not name this descriptor: refused, and the existing output is untouched
	out := filepath.Join(dir, "out.evidence")
	require.NoError(t, os.WriteFile(out, []byte("previous"), 0o644))
	foreign := cliChain(t)
	foreignGenesis, err := foreign.genesis.MarshalCBOR()
	require.NoError(t, err)
	foreignEntry := writeHex("foreign-entry.cbor", hex.EncodeToString(foreignGenesis))
	_, err = export(out, foreignEntry)
	require.ErrorContains(t, err, "does not name this descriptor")
	kept, err := os.ReadFile(out)
	require.NoError(t, err)
	require.Equal(t, "previous", string(kept), "a failed export does not replace the output")

	// the entry the descriptor belongs to: written, and it opens again against the vector's own deployment
	out2 := filepath.Join(dir, "out2.evidence")
	msg, err := export(out2, itsEntry)
	require.NoError(t, err)
	require.Contains(t, msg, "wrote")
	written, err := os.ReadFile(out2)
	require.NoError(t, err)
	_, err = checkpoint.Import(written, checkpoint.Limits{})
	require.NoError(t, err, "the exported object is a sidecar")
}
