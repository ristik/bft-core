package configuredprogress_test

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

func TestOnlyJournalWiringImportsConfiguredProgress(t *testing.T) {
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)
	const importPath = "github.com/unicitynetwork/bft-core/evm/admission/progress"
	var importers []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if path != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "build" || d.Name() == "vendor" || d.Name() == "node_modules" || d.Name() == "test-nodes" || d.Name() == "evidence-runs") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if strings.HasPrefix(rel, filepath.Join("evm", "admission", "progress")+string(filepath.Separator)) || rel == filepath.Join("evm", "admission", "configured", "adapter.go") || rel == filepath.Join("core", "rootchain", "consensus", "frontierrequester", "requester.go") {
			return nil
		}
		f, e := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if e != nil {
			return e
		}
		for _, imp := range f.Imports {
			if p, _ := strconv.Unquote(imp.Path.Value); p == importPath {
				importers = append(importers, rel)
			}
		}
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []string{
		filepath.Join("cli", "ubft", "cmd", "shard_node_base.go"),
		filepath.Join("cli", "ubft", "cmd", "shard_node_run.go"),
		filepath.Join("evm", "admission", "configured", "freshness.go"),
		filepath.Join("evm", "admission", "configured", "journal.go"),
		filepath.Join("evm", "admission", "configured", "journal_provider.go"),
		filepath.Join("evm", "admission", "configured", "recovery.go"),
		filepath.Join("evm", "archive", "wiring", "adoption.go"),
		filepath.Join("evm", "archive", "wiring", "archive_audit.go"),
		filepath.Join("evm", "archive", "wiring", "base_serving.go"),
		filepath.Join("evm", "archive", "wiring", "follow.go"),
		filepath.Join("evm", "archive", "wiring", "frontier.go"),
		filepath.Join("evm", "archive", "wiring", "frontier_worker.go"),
		filepath.Join("evm", "archive", "wiring", "operator_status.go"),
		filepath.Join("evm", "archive", "wiring", "policy_migration.go"),
		filepath.Join("evm", "archive", "wiring", "publisher.go"),
		filepath.Join("evm", "archive", "wiring", "record.go"),
		filepath.Join("evm", "archive", "wiring", "recovery.go"),
		filepath.Join("evm", "archive", "wiring", "replica_policy.go"),
		filepath.Join("evm", "archive", "wiring", "restore.go"),
		filepath.Join("evm", "archive", "wiring", "restore_base.go"),
	}, importers,
		"configured progress is activated only through explicit journal wiring")
}
