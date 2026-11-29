//go:build no_test_rule

package vrrules

import "github.com/unicitynetwork/bft-core/vrschema"

// A binary built with -tags no_test_rule lacks the test rule: it is the "old release" of the live acceptance. It still knows the production
// bridge-receipt rule.
func known() Set { return Set{vrschema.RuleID(BridgeReceiptRuleName): BridgeReceiptRuleName} }
