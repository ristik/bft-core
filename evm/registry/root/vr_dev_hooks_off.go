//go:build !vrdev

package vrroot

// devShardExtras is the development hook of the vrdev build; a production build has none.
func devShardExtras(ids []string) []string { return ids }
