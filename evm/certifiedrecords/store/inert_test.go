package certifiedstore_test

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

const importPath = "github.com/unicitynetwork/bft-core/evm/certifiedrecords/store"

// TestNoProductionPackageImportsTheStore is the reach guard: no non-test Go file outside this package imports
// it except recordwiring, which the shard-node command reaches only when a record store is configured (its
// own guard enforces that).
func TestNoProductionPackageImportsTheStore(t *testing.T) {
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
		if strings.HasPrefix(rel, filepath.Join("evm", "certifiedrecords", "store")+string(filepath.Separator)) ||
			strings.HasPrefix(rel, filepath.Join("evm", "certifiedrecords", "wiring")+string(filepath.Separator)) {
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

	for _, want := range []string{"core/shardnode/node.go", "core/shardnode/store.go", "cli/ubft/cmd/shard_node_run.go", "evm/engineapi/adapter.go"} {
		require.True(t, scanned[want], "expected to scan %s", want)
	}
	require.Equal(t, []string{
		filepath.Join("cli", "ubft", "cmd", "shard_node_run.go"),
		filepath.Join("evm", "admission", "configured", "adapter.go"),
		filepath.Join("evm", "admission", "configured", "journal.go"),
		filepath.Join("evm", "admission", "progress", "hash_index.go"),
		filepath.Join("evm", "admission", "progress", "record.go"),
		filepath.Join("evm", "admission", "progress", "store.go"),
	}, importers,
		"only inactive configured-progress composition may import %s", importPath)
}
