//go:build !h6hooks

package consensus

const h6HooksEnabled = false

func h6CommitGate(_ [][]byte) (bool, error) { return false, nil }
