//go:build vrdev

package vrroot

import (
	"os"
	"strings"
)

const maxDevExtras = 4

// devShardExtras adds the extra EVM nodes (UBFT_VR_DEV_STAGE_EXTRA_EVM) to the staged set the paired shard node is told, bounded.
func devShardExtras(ids []string) []string {
	for i, id := range strings.Split(os.Getenv("UBFT_VR_DEV_STAGE_EXTRA_EVM"), ",") {
		if id != "" && i < maxDevExtras {
			ids = append(ids[:len(ids):len(ids)], id)
		}
	}
	return ids
}
