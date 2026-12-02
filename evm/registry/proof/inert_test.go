package registryproof_test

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

const importPath = "github.com/unicitynetwork/bft-core/evm/registry/proof"

// TestOnlyReviewedPackagesImportTheReader is the narrow importer guard. The adapter's local parent
// witness source is an active, reviewed reader; the other listed consumers retain their own bounds.
func TestOnlyReviewedPackagesImportTheReader(t *testing.T) {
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
		// registrygenesis, registrywitness and certifiedstore each have their own guard naming who may import
		// them. recordwiring is reached only through the shard-node command's opt-in record store, which its
		// own guard enforces, and internal/testutils/certifiedchain is test fixture code.
		if strings.HasPrefix(rel, filepath.Join("internal", "testutils", "b1fixture")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "registry", "proof")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "registry", "genesis")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "registry", "witness")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "certifiedrecords", "store")+string(filepath.Separator)) ||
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

	for _, want := range []string{"evm/rootinput/rootinput.go", "core/shardnode/round.go", "cli/ubft/cmd/shard_node_run.go", "evm/engineapi/adapter.go"} {
		require.True(t, scanned[want], "expected to scan %s", want)
	}
	require.Equal(t, []string{
		filepath.Join("cli", "ubft", "cmd", "b1_activation.go"),
		filepath.Join("cli", "ubft", "cmd", "engine_api_genesis.go"),
		filepath.Join("cli", "ubft", "cmd", "shard_node_run.go"),
		filepath.Join("evm", "admission", "progress", "codec.go"),
		filepath.Join("evm", "admission", "progress", "hash_index.go"),
		filepath.Join("evm", "engineapi", "adapter.go"),
		filepath.Join("evm", "engineapi", "parent_witness_source.go"),
		filepath.Join("evm", "registry", "parentwitness", "provider.go"),
		filepath.Join("evm", "registry", "parentwitness", "verify.go"),
		filepath.Join("evm", "registry", "parentwitness", "wire.go"),
		filepath.Join("evm", "rootinput", "b1.go"),
		filepath.Join("evm", "rootinput", "v2.go"),
	}, importers, "only reviewed proof consumers may import %s (cli/ubft/cmd/b1_activation.go holds the B1 origin validation and the pair's Update-admission proof source, the roles shard_node_run.go and engine_api_genesis.go hold for the other layouts)", importPath)
}
