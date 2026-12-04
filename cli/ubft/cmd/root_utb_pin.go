package cmd

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

// maxPinFileBytes bounds the pinned entry read from disk (the largest valid entry is 95,365 bytes).
const maxPinFileBytes = 256 << 10

// utbPinFlags start the signed trust-base history from a recent entry the operator pins instead of from the genesis entry. Nothing here is set by
// default: without a pin the start is the unchanged genesis-rooted one. The age of the pin is not checked (an entry carries no authenticated time); the
// approved checkpoint profile will bring one, and with it the operator's limit and the default warning.
type utbPinFlags struct {
	ID        string
	EntryFile string
}

func (f *utbPinFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.ID, "utb-pin-id", "", "start the signed trust-base history from the entry with this EntryID (0x-prefixed SHA-256) instead of from the genesis entry. "+
		"Obtain it independently of the entry's source (see: trust-base utb-compare). The pin is operator trust, it can neither move nor lower once the database holds it, "+
		"and its age is NOT checked: take a recent entry")
	cmd.Flags().StringVar(&f.EntryFile, "utb-pin-entry", "", "the canonical bytes of the pinned entry (trust-base utb-compare --entry-out); needed when the database is new, checked against --utb-pin-id")
}

func (f *utbPinFlags) set() bool { return f != nil && (f.ID != "" || f.EntryFile != "") }

// pin builds the store pin, reading the entry file when one is given. The epoch is the entry's own (or the stored base's).
func (f *utbPinFlags) pin() (*utbstore.Pin, error) {
	if !f.set() {
		return nil, nil
	}
	if f.ID == "" {
		return nil, errors.New("--utb-pin-entry needs --utb-pin-id: the EntryID is the pin, the file only carries the bytes")
	}
	idBytes, err := hex.DecodeString(strings.TrimPrefix(f.ID, "0x"))
	if err != nil || len(idBytes) != types.TrustBaseV2IDLen {
		return nil, fmt.Errorf("--utb-pin-id must be a 0x-prefixed %d-byte hex string", types.TrustBaseV2IDLen)
	}
	p := &utbstore.Pin{}
	copy(p.EntryID[:], idBytes)
	if f.EntryFile != "" {
		if p.Entry, err = readBounded(f.EntryFile, maxPinFileBytes); err != nil {
			return nil, fmt.Errorf("reading the pinned entry: %w", err)
		}
	}
	return p, nil
}

func readBounded(path string, max int64) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > max {
		return nil, fmt.Errorf("%s is %d bytes, over the %d byte limit", path, info.Size(), max)
	}
	return os.ReadFile(path)
}
