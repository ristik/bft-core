//go:build !no_test_rule

package vrrules

import "github.com/unicitynetwork/bft-core/evm/registry/schema"

func known() Set {
	return Set{vrschema.RuleID(TestRuleName): TestRuleName, vrschema.RuleID(BridgeReceiptRuleName): BridgeReceiptRuleName,
		vrschema.RuleID(FreezeCommitExpiryRule): FreezeCommitExpiryRule}
}
