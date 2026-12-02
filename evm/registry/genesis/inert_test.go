package registrygenesis_test

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const importPath = "github.com/unicitynetwork/bft-core/evm/registry/genesis"

// TestNoProductionPackageImportsTheGenerator is the reachability guard for the CHECKED origin: the
// v2 derivation API and configured admission consume a checked GenesisOrigin. The CLI genesis command is an allowed
// generator (U5a): it produces the finalized artifact an operator provisions. The shard node is the one
// place that configures a checked origin (U5b) — it validates the finalized artifact against its own full
// shard configuration and holds the origin for derivation and admission.
func TestNoProductionPackageImportsTheGenerator(t *testing.T) {
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)

	scanned := map[string]bool{}
	var importers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (strings.HasPrefix(name, ".") || name == "test-nodes" || name == "build" ||
				name == "evidence-runs" || name == "node_modules" || name == "vendor") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		// recordwiring is reached only through the shard-node command's opt-in record store, which its own
		// guard enforces, and internal/testutils/certifiedchain is test fixture code.
		if strings.HasPrefix(rel, filepath.Join("scripts", "b1genesis")+string(filepath.Separator)) || strings.HasPrefix(rel, filepath.Join("internal", "testutils", "b1fixture")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "registry", "genesis")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "certifiedrecords", "wiring")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("internal", "testutils", "certifiedchain")+string(filepath.Separator)) {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		scanned[filepath.ToSlash(rel)] = true
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == importPath {
				importers = append(importers, rel)
			}
		}
		return nil
	})
	require.NoError(t, err)

	for _, want := range []string{"cli/ubft/cmd/engine_api_genesis.go", "cli/ubft/cmd/shard_node_run.go", "core/shardnode/round.go", "evm/engineapi/adapter.go"} {
		require.True(t, scanned[want], "expected to scan %s", want)
	}
	require.Equal(t, []string{filepath.Join("cli", "ubft", "cmd", "b1_activation.go"), filepath.Join("cli", "ubft", "cmd", "engine_api_genesis.go"), filepath.Join("cli", "ubft", "cmd", "shard_node_run.go"), filepath.Join("evm", "admission", "configured", "adapter.go"), filepath.Join("evm", "admission", "configured", "journal.go"), filepath.Join("evm", "admission", "progress", "codec.go"), filepath.Join("evm", "admission", "progress", "store.go"), filepath.Join("evm", "engineapi", "adapter.go"), filepath.Join("evm", "rootinput", "v2.go"), filepath.Join("scripts", "dnb-tool", "genesis.go")}, importers,
		"only the genesis command, the shard node's configured origin, the B1 activation file (the same two roles under a B1 profile: B1 genesis identities and origin validation), the bridge deployer's offline origin check (dnb-tool execution-genesis, B1Origin only, bft-core#1355), and the listed v2 derivation/admission packages may import %s", importPath)
}
