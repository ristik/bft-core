//go:build !no_test_rule

package vrrules

import epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"

func known() Set {
	return Set{epochrules.RuleID(TestRuleName): TestRuleName, epochrules.RuleID(BridgeReceiptRuleName): BridgeReceiptRuleName,
		epochrules.RuleID(FreezeCommitExpiryRule): FreezeCommitExpiryRule}
}
