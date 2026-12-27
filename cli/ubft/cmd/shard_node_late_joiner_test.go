package cmd

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"testing"

	"github.com/stretchr/testify/require"
)

// A follower that starts empty after a committee change needs three things from shardNodeRun: the archive follower looks up a missing
// quality record, a handoff waits until the journal has its first certificate, and startup recovers that certificate before it repairs
// saved handoffs. The helpers are tested in evm/archive/wiring; this checks that the start code uses them.
func TestShardNodeRunWiresLateFollowerRecovery(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "shard_node_run.go", nil, 0)
	require.NoError(t, err)

	var lookups []string
	var handoffGuards, repairGuards []string
	var repairAt, terminalsAt []token.Pos
	var stack []ast.Node
	// guards returns the conditions of the if statements whose body holds the node on top of the stack.
	guards := func() (conds string) {
		for i, n := range stack[:len(stack)-1] {
			if stmt, ok := n.(*ast.IfStmt); ok && stack[i+1] == ast.Node(stmt.Body) {
				conds += "[" + types.ExprString(stmt.Cond) + "]"
			}
		}
		return conds
	}
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, n)
		switch v := n.(type) {
		case *ast.CompositeLit:
			if types.ExprString(v.Type) == "archivewiring.HeadFollower" {
				for _, elt := range v.Elts {
					if kv, ok := elt.(*ast.KeyValueExpr); ok && types.ExprString(kv.Key) == "QualityLookup" {
						lookups = append(lookups, types.ExprString(kv.Value))
					}
				}
			}
		case *ast.CallExpr:
			switch types.ExprString(v.Fun) {
			case "headFollower.CheckHandoff":
				handoffGuards = append(handoffGuards, guards())
			case "headFollower.RepairBootstrap":
				repairGuards = append(repairGuards, guards())
				repairAt = append(repairAt, v.Pos())
			case "repairUndischargedHandoffTerminals":
				terminalsAt = append(terminalsAt, v.Pos())
			}
		}
		return true
	})

	require.Equal(t, []string{"qualityLookup"}, lookups, "the archive follower gets the quality record lookup")
	require.Len(t, handoffGuards, 1, "a handoff waits for the first certificate")
	require.Contains(t, handoffGuards[0], "[!restoringHandoffHistory && headFollower != nil]")
	require.Len(t, repairGuards, 1, "startup recovers the first certificate")
	require.Contains(t, repairGuards[0], "[!flags.Restore][len(restoredHandoffTerminals) > 0 && headFollower != nil]")
	require.NotEmpty(t, terminalsAt)
	require.Less(t, repairAt[0], terminalsAt[0], "the first certificate is recovered before the saved handoffs are repaired")
}
