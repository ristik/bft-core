//go:build no_test_rule

package vrrules

import "github.com/unicitynetwork/bft-core/evm/registry/schema"

// A binary built with -tags no_test_rule lacks the test rule: it is the "old release" of the live acceptance. It still knows the production
// rules: the bridge-receipt limit and the root's Freeze/Commit expiry.
func known() Set {
	return Set{vrschema.RuleID(BridgeReceiptRuleName): BridgeReceiptRuleName, vrschema.RuleID(FreezeCommitExpiryRule): FreezeCommitExpiryRule}
}
