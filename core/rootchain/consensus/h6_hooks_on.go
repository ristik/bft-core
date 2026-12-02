//go:build h6hooks

package consensus

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

const h6HooksEnabled = true

const h6CommitGateEnv = "UBFT_H6_COMMIT_GATE"

var errH6CommitRefused = errors.New("h6 expiry lane: injected Commit trial refusal")

// The lane initially holds the chosen attempt so the old roots can finalize Freeze on an ordinary child. After independently
// verifying Freeze, it atomically replaces the file with a refusal naming that Freeze's exact FrozenID. Voter validation and
// Abort (including mandatory expiry Abort) are untouched. A missing file or any other record or selector leaves the proposal alone.
func h6CommitGate(records [][]byte) (hold bool, refusal error) {
	path := os.Getenv(h6CommitGateEnv)
	if path == "" || len(records) == 0 {
		return false, nil
	}
	record, err := storage.DecodeOrderedHandoffRecord(records[0])
	if err != nil || record.Kind != "commit" {
		return false, nil
	}
	selector, err := os.ReadFile(path)
	if err != nil {
		return false, nil
	}
	attempt := fmt.Sprintf("%d %d %d", record.Network, record.Epoch, record.Attempt)
	switch string(bytes.TrimSpace(selector)) {
	case "hold " + attempt:
		return true, nil
	case fmt.Sprintf("refuse %s %x", attempt, record.FrozenID):
		return false, errH6CommitRefused
	default:
		return false, nil
	}
}
