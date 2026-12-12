package cmd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"log/slog"

	"github.com/spf13/cobra"
)

// A confirmed signing conflict is durable (#1611). It is written before anything is logged or retried, it is read before any signature can be
// released -- at every start, before the consensus manager or the signer exists, and before any installation -- and nothing automatic clears it:
// not a restart, not a bundle that a peer finally serves, and not a later epoch switch. Only `root-node signing-fault clear` does, with a reason,
// and the file keeps both records.
const signingFaultFileName = "q3-signing-conflicts.jsonl"

var (
	// ErrNoSigningFault is a clear request for a root that has nothing recorded to clear.
	ErrNoSigningFault = errors.New("this root has no signing conflict recorded")
	// errNoFaultYet is a clear record written before any fault: it is kept for the audit trail and clears nothing.
	errNoFaultYet = errors.New("clear record without a fault")
)

// rootSigningFault is one confirmed conflict: what was compared, what each side said, and what the operator has to do about it.
type rootSigningFault struct {
	At    time.Time `json:"at"`
	Kind  string    `json:"kind"`
	Key   string    `json:"key,omitempty"`
	Epoch uint64    `json:"epoch"`
	Round uint64    `json:"round"`
	// HighestSignedRound is the mark this root's own store held when the conflict was found: everything above it is signing this root has no
	// record of.
	HighestSignedRound uint64 `json:"highestSignedRound"`
	// Evidence is what the conflicting side said and where it came from.
	Evidence string `json:"evidence"`
	// Action is the operator instruction that was logged with it.
	Action string `json:"action"`
	// Cleared and ClearedReason are set on the record that ends a fault.
	Cleared       *time.Time `json:"cleared,omitempty"`
	ClearedReason string     `json:"clearedReason,omitempty"`
}

// active is a fault an operator has not cleared yet.
func (f *rootSigningFault) active() bool { return f != nil && f.Cleared == nil }

// signingFaultLog is the append-only record of a root's confirmed signing conflicts. One JSON object per line, written and synced before the line
// that uses it, so a conflict survives a restart in the middle of writing it too.
type signingFaultLog struct {
	path string

	mu sync.Mutex
}

// openSigningFaultLog binds the record to the root's home. It does not create the file: a root that never conflicts leaves none.
func openSigningFaultLog(dir string) *signingFaultLog {
	return &signingFaultLog{path: filepath.Join(dir, signingFaultFileName)}
}

// Path is the file the records are in.
func (l *signingFaultLog) Path() string { return l.path }

// Active is the uncleared conflict, nil when there is none. An unreadable record is an error and never "no conflict": a root that cannot tell
// must not sign.
func (l *signingFaultLog) Active() (*rootSigningFault, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.activeLocked()
}

func (l *signingFaultLog) activeLocked() (*rootSigningFault, error) {
	f, err := l.readLocked()
	if err != nil || !f.active() {
		return nil, err
	}
	return f, nil
}

// readLocked returns the newest record.
func (l *signingFaultLog) readLocked() (*rootSigningFault, error) {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the signing conflict record %s: %w", l.path, err)
	}
	defer f.Close()
	var last *rootSigningFault
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 0, 1<<16), 1<<22)
	for s.Scan() {
		line := s.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec rootSigningFault
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, fmt.Errorf("the signing conflict record %s is corrupt: %w", l.path, err)
		}
		if rec.Cleared != nil && !last.active() {
			continue // a clear record before any fault: kept for the audit trail, clears nothing
		}
		last = &rec
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("reading the signing conflict record %s: %w", l.path, err)
	}
	return last, nil
}

// Record makes a conflict durable before anything acts on it.
func (l *signingFaultLog) Record(f rootSigningFault) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if f.At.IsZero() {
		f.At = time.Now().UTC()
	}
	f.Cleared, f.ClearedReason = nil, ""
	return l.appendLocked(f)
}

// Clear ends the active conflict, keeping both records. The reason is the operator's.
func (l *signingFaultLog) Clear(reason string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if reason == "" {
		return errors.New("clearing a signing conflict needs a reason")
	}
	active, err := l.activeLocked()
	if err != nil {
		return err
	}
	if active == nil {
		return fmt.Errorf("%w: %s", ErrNoSigningFault, l.path)
	}
	cleared := now.UTC()
	rec := *active
	rec.Cleared, rec.ClearedReason = &cleared, reason
	return l.appendLocked(rec)
}

func (l *signingFaultLog) appendLocked(rec rootSigningFault) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("opening the signing conflict record %s: %w", l.path, err)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return fmt.Errorf("writing the signing conflict record %s: %w", l.path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("syncing the signing conflict record %s: %w", l.path, err)
	}
	return f.Close()
}

// faultReportEvery bounds the heartbeat of a fenced root: the fault is reported once with its evidence and the operator action, then often enough
// that an operator watching the log of a root that has been fenced for hours sees it, and rarely enough that it is not a line per retry.
const faultReportEvery = time.Minute

// faultPollEvery is how often a fenced root looks for the operator's clear.
var faultPollEvery = time.Second

// awaitClear keeps a fenced root alive until an operator clears the conflict or the process stops. It never resumes signing on its own: the
// acquisition this root may still be doing in the background is not a reason to release a signature.
func (l *signingFaultLog) awaitClear(ctx context.Context, log *slog.Logger, f *rootSigningFault) error {
	reported := time.Now()
	ticker := time.NewTicker(faultPollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		active, err := l.Active()
		if err != nil {
			log.Error("the signing conflict record cannot be read: this root stays fenced", "path", l.path, "error", err)
			continue
		}
		if active == nil {
			log.Warn("the signing conflict was cleared by an operator: this root may install and sign again", "path", l.path)
			return nil
		}
		if time.Since(reported) >= faultReportEvery {
			reported = time.Now()
			log.Error("this root is fenced by an uncleared signing conflict: it signs nothing", "epoch", active.Epoch, "round", active.Round,
				"action", active.Action, "path", l.path)
		}
	}
}

// rootSigningFaultCmd is the operator's view of a root's confirmed signing conflicts and the only way to clear one. It reads and writes the root's
// home, so it works while the root is fenced -- which is exactly when it is needed -- and while it is stopped.
func rootSigningFaultCmd(baseFlags *baseFlags) *cobra.Command {
	var (
		dir    string
		clear  bool
		reason string
	)
	cmd := &cobra.Command{
		Use:   "signing-fault",
		Short: "Show or clear this root's confirmed signing conflict",
		Long: `Show or clear this root's confirmed signing conflict.

A root that found its retained signing state contradicted by a certificate keeps a durable record of it and signs nothing until an operator clears
it: not after a restart, and not when the activation it was waiting for arrives. Clearing lets it sign again, so clear it only when the retained
state is known to be the original one -- a restored copy of the home is not.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if clear && reason == "" {
				return errors.New("clearing a signing conflict needs --reason")
			}
			if !clear && reason != "" {
				return errors.New("--reason is only for --clear")
			}
			log := openSigningFaultLog(dir)
			if clear {
				if err := log.Clear(reason, time.Now()); err != nil {
					return err
				}
				fmt.Printf("cleared: %s\n", log.Path())
				return nil
			}
			fault, err := log.Active()
			if err != nil {
				return err
			}
			if fault == nil {
				fmt.Printf("no signing conflict recorded in %s\n", log.Path())
				return nil
			}
			out, err := json.MarshalIndent(fault, "", "  ")
			if err != nil {
				return err
			}
			fmt.Printf("%s\n%s\n", log.Path(), out)
			return nil
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "the root's home directory (default: $UBFT_HOME)")
	cmd.Flags().BoolVar(&clear, "clear", false, "clear the conflict, which lets the root sign again")
	cmd.Flags().StringVar(&reason, "reason", "", "why clearing is safe; kept in the record")
	cmd.PreRunE = func(*cobra.Command, []string) error {
		if dir == "" {
			dir = baseFlags.HomeDir
		}
		if dir == "" {
			return errors.New("--dir or --home is required")
		}
		return nil
	}
	return cmd
}
