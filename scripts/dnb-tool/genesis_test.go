package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/internal/testutils/b1fixture"
)

// The execution genesis hash is derived from the local finalized genesis, validated as the B1 origin of its configuration; another genesis is
// refused or derives another hash (bft-core#1355: the deployer requires local, manifest and live block 0 to agree).
func TestExecutionGenesisDerivesTheBlockHashFromTheLocalFile(t *testing.T) {
	f := b1fixture.New(t)
	dir := t.TempDir()
	write := func(name string, v any) string {
		path := filepath.Join(dir, name)
		raw, ok := v.([]byte)
		if !ok {
			var err error
			raw, err = json.Marshal(v)
			require.NoError(t, err)
		}
		require.NoError(t, os.WriteFile(path, raw, 0o600))
		return path
	}
	full, err := f.Genesis.FullConfig()
	require.NoError(t, err)
	args := []string{"--genesis", write("genesis.json", f.Genesis.GenesisJSON()), "--full-shard-conf", write("full.json", full),
		"--b1-profile", write("profile.json", f.Pair.Profile), "--trust-base", write("trust-base.json", f.Chain.TrustBase)}
	var out bytes.Buffer
	require.NoError(t, executionGenesis(args, &out))
	require.Equal(t, f.Origin.BlockHash().Hex(), strings.TrimSpace(out.String()))

	// a genesis of another allocation is not this configuration's origin
	var doc map[string]any
	require.NoError(t, json.Unmarshal(f.Genesis.GenesisJSON(), &doc))
	doc["alloc"].(map[string]any)["0x00000000000000000000000000000000000000aa"] = map[string]any{"balance": "0x1"}
	args[1] = write("other.json", doc)
	out.Reset()
	require.NoError(t, executionGenesis(args, &out), "an extra funded account is still a valid origin")
	require.NotEqual(t, f.Origin.BlockHash().Hex(), strings.TrimSpace(out.String()), "but of another block 0")
	// a genesis whose registry account differs is refused
	reg := doc["alloc"].(map[string]any)
	for k, v := range reg {
		if strings.EqualFold(k, "0xff00000000000000000000000000000000000002") || strings.EqualFold(k, "ff00000000000000000000000000000000000002") {
			v.(map[string]any)["balance"] = "0x5"
		}
	}
	args[1] = write("bad.json", doc)
	require.Error(t, executionGenesis(args, &out))
}
