package cmd

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/trustbase/pinage"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

// maxPinFileBytes bounds the pinned entry and the pin seal read from disk (the largest valid entry is 95,365 bytes).
const maxPinFileBytes = 256 << 10

// utbPinFlags start the signed trust-base history from a recent entry the operator pins instead of from the genesis entry. Nothing here is set by
// default: without a pin the start is the unchanged genesis-rooted one.
type utbPinFlags struct {
	Epoch     uint64
	ID        string
	EntryFile string
	SealFile  string
	MaxAge    time.Duration
	WarnAge   time.Duration
}

func (f *utbPinFlags) add(cmd *cobra.Command) {
	cmd.Flags().Uint64Var(&f.Epoch, "utb-pin-epoch", 0, "start the signed trust-base history from the entry of this epoch instead of from the genesis entry (needs --utb-pin-id); the pin is operator trust: it can neither move nor lower once the database holds it")
	cmd.Flags().StringVar(&f.ID, "utb-pin-id", "", "the EntryID of the pinned entry (0x-prefixed SHA-256), obtained independently of the source of the entry (see: trust-base utb-compare)")
	cmd.Flags().StringVar(&f.EntryFile, "utb-pin-entry", "", "the canonical bytes of the pinned entry (trust-base utb-compare --entry-out); needed when the database is new, checked against --utb-pin-id")
	cmd.Flags().StringVar(&f.SealFile, "utb-pin-seal", "", "optional: a committee-signed unicity seal (tagged CBOR) of the pinned epoch; its authenticated timestamp is how the pin's age is measured (an entry itself carries no time)")
	cmd.Flags().DurationVar(&f.MaxAge, "utb-max-pin-age", 0, "refuse to start when the pin is at least this old (needs --utb-pin-seal); 0, the default, only warns about an old pin")
	cmd.Flags().DurationVar(&f.WarnAge, "utb-pin-warn-age", 0, fmt.Sprintf("warn when the pin is at least this old (default %s)", pinage.DefaultWarnAge))
}

func (f *utbPinFlags) set() bool {
	return f != nil && (f.Epoch != 0 || f.ID != "" || f.EntryFile != "" || f.SealFile != "" || f.MaxAge != 0 || f.WarnAge != 0)
}

// pin builds the store pin, reading the entry file when one is given.
func (f *utbPinFlags) pin() (*utbstore.Pin, error) {
	if !f.set() {
		return nil, nil
	}
	if f.Epoch == 0 || f.ID == "" {
		return nil, errors.New("--utb-pin-epoch and --utb-pin-id go together, and every other --utb-pin-*/--utb-max-pin-age flag needs them")
	}
	idBytes, err := hex.DecodeString(strings.TrimPrefix(f.ID, "0x"))
	if err != nil || len(idBytes) != types.TrustBaseV2IDLen {
		return nil, fmt.Errorf("--utb-pin-id must be a 0x-prefixed %d-byte hex string", types.TrustBaseV2IDLen)
	}
	p := &utbstore.Pin{Epoch: f.Epoch}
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

// pinGate builds the age gate of a pinned store: the pin seal (when given) is verified under the pinned entry. A seal that does not verify is a
// start-up error: it is evidence the operator supplied, and a forged one must never lower an age.
func (f *utbPinFlags) pinGate(store *utbstore.Store, log *slog.Logger, refuse func(error)) (*pinage.Gate, error) {
	g := &pinage.Gate{Store: store, Policy: pinage.Policy{MaxAge: f.MaxAge, WarnAge: f.WarnAge}, Refuse: refuse,
		Warn: func(m string) { log.Warn("utb pin: " + m) }}
	if f.SealFile != "" {
		raw, err := readBounded(f.SealFile, maxPinFileBytes)
		if err != nil {
			return nil, fmt.Errorf("reading the pin seal: %w", err)
		}
		var seal types.UnicitySeal
		if err := types.Cbor.Unmarshal(raw, &seal); err != nil {
			return nil, fmt.Errorf("the pin seal is not a unicity seal: %w", err)
		}
		if g.PinTime, err = pinage.PinSeal(store, &seal); err != nil {
			return nil, fmt.Errorf("the pin seal does not verify under the pinned entry: %w", err)
		}
	}
	return g, nil
}

var errPinNotForRoot = errors.New("--utb-pin-* is not supported on a root: a root starts from the genesis round and its epoch handoffs read every entry from the genesis epoch; " +
	"start the root without a pin (a pinned history serves shard nodes and followers)")

// withPinRefusal runs f with a context that a refused pin cancels; the refusal is then the run's error.
func withPinRefusal(ctx context.Context, f func(ctx context.Context, refuse func(error)) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	err := f(ctx, func(e error) { cancel(e) })
	if cause := context.Cause(ctx); errors.Is(cause, pinage.ErrRefused) {
		return cause
	}
	return err
}

// utbPinSealObserver is the gate's seal hook, nil without a pin.
func utbPinSealObserver(g *pinage.Gate) func(*types.UnicitySeal) {
	if g == nil {
		return nil
	}
	return g.Observe
}
