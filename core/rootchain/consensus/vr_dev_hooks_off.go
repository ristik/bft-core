//go:build !vrdev

package consensus

import (
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

// devStagedExtras is the development staging hook of the vrdev build; a production build has none.
func devStagedExtras(ids []assignment.Identity, roots []trust.Member) ([]assignment.Identity, []trust.Member) {
	return ids, roots
}

// devShardExtras is the development hook of the vrdev build; a production build has none.
func devShardExtras(ids []string) []string { return ids }
