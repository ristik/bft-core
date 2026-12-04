package storage

import (
	"os"
	"testing"
)

// The fixtures of this package run compressed timelines (a handoff activates a few rounds after its Prepare), so the exact activation
// rounds are off for them; the tests of that rule turn it on (exactActivationRounds).
func TestMain(m *testing.M) {
	compressedTimelines = true
	os.Exit(m.Run())
}

func exactActivationRounds(t *testing.T) {
	compressedTimelines = false
	t.Cleanup(func() { compressedTimelines = true })
}
