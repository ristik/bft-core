package cmd

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"log/slog"

	"github.com/spf13/cobra"
)

// A confirmed signing conflict is durable (#1611). It is written before anything is logged or retried, it is read before any signature can be
// released -- at every start, before the consensus manager or the signer exists, before any installation, and before every signature -- and nothing
// automatic clears it: not a restart, not a bundle that a peer finally serves, and not a later epoch switch. Only `root-node signing-fault clear`
// does, with a reason, and the file keeps both records.
const signingFaultFileName = "q3-signing-conflicts.jsonl"

// signingFaultLockWait bounds the wait for the record's lock: writers are the root's own fence (one append per conflict) and the operator's clear.
var signingFaultLockWait = 5 * time.Second

// signingFaultWait is how long an operator's clear may take to become visible to a fenced root that is polling for it.
var signingFaultWait = time.Second

var (
	// ErrNoSigningFault is a clear request for a root that has nothing recorded to clear.
	ErrNoSigningFault = errors.New("this root has no signing conflict recorded")
)

// rootSigningFault is one confirmed conflict: whose fault it is, what was compared, what each side said, and what the operator has to do about it.
type rootSigningFault struct {
	At time.Time `json:"at"`
	// ID names this conflict. A clear releases this conflict and no other, and a root stays fenced until the clear that carries this ID is
	// durable: a record that has been emptied, deleted or replaced is not a clearance.
	ID string `json:"id"`
	// Key is the signing key this conflict was found for, as the node's peer identity names it: a record restored into another key's home fences
	// nothing silently, it says whose conflict it is.
	Key   string `json:"key"`
	Kind  string `json:"kind"`
	Epoch uint64 `json:"epoch"`
	Round uint64 `json:"round"`
	// HighestSignedRound is the mark this root's own store held when the conflict was found: everything above it is signing this root has no
	// record of.
	HighestSignedRound uint64 `json:"highestSignedRound"`
	// Ours is the statement this root retained for the slot, hex. Theirs is the statement of the certificate that contradicted it. Both are the
	// signed fields, never the signature bytes.
	Ours   string `json:"ours,omitempty"`
	Theirs string `json:"theirs,omitempty"`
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

// signingFaultLog is the append-only record of a root's confirmed signing conflicts. One JSON object per line, written and synced -- and its directory
// synced with it -- before the line that uses it, so a conflict survives a restart in the middle of writing it too. Writers are serialized across
// processes with a lock file beside it.
type signingFaultLog struct {
	path string

	mu sync.Mutex
	// active and its fingerprint are the record's memory of its last line: the fence is asked before every signature this process releases, so it
	// costs a stat rather than a read, and a line written by anyone else (the operator's clear, or a second process) makes the fingerprint differ and
	// is read again.
	known       bool
	active      *rootSigningFault
	fingerprint faultFingerprint
}

// faultFingerprint is what makes a record's memory stale: its size and modification time, or that it is not there.
type faultFingerprint struct {
	exists  bool
	size    int64
	modTime int64
}

func fingerprintOf(path string) faultFingerprint {
	info, err := os.Stat(path)
	if err != nil {
		return faultFingerprint{}
	}
	return faultFingerprint{exists: true, size: info.Size(), modTime: info.ModTime().UnixNano()}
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
	if l.known && fingerprintOf(l.path) == l.fingerprint {
		return l.active, nil
	}
	active, err := l.activeLocked()
	if err != nil {
		return nil, err // not remembered: a record that cannot be read is asked again
	}
	l.known, l.active = true, active
	return active, nil
}

// remember keeps the record's memory of its last line, so the signature fence does not read the file for every signature.
func (l *signingFaultLog) remember(active *rootSigningFault) {
	l.known, l.active, l.fingerprint = true, active, fingerprintOf(l.path)
}

// activeLocked is the newest record whose conflict no later record has cleared: a clear ends the conflict it names, and the conflicts before it,
// whichever order their records were appended in.
func (l *signingFaultLog) activeLocked() (*rootSigningFault, error) {
	records, err := l.readLocked()
	if err != nil {
		return nil, err
	}
	cleared := make(map[string]bool, len(records))
	for i := len(records) - 1; i >= 0; i-- {
		rec := records[i]
		if cleared[rec.ID] {
			continue // a clear of this conflict is already known: this record is what it ended
		}
		if rec.Cleared != nil {
			cleared[rec.ID] = true
			continue
		}
		return &rec, nil
	}
	return nil, nil
}

// readLocked returns every record, oldest first. A last line that does not decode is a write in flight from another process and is skipped; any
// other line that does not decode is a corrupt record.
func (l *signingFaultLog) readLocked() ([]rootSigningFault, error) {
	f, err := os.Open(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading the signing conflict record %s: %w", l.path, err)
	}
	defer f.Close()
	var lines [][]byte
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 0, 1<<16), 1<<22)
	for s.Scan() {
		if line := s.Bytes(); len(line) != 0 {
			lines = append(lines, append([]byte(nil), line...))
		}
	}
	if err := s.Err(); err != nil {
		return nil, fmt.Errorf("reading the signing conflict record %s: %w", l.path, err)
	}
	records := make([]rootSigningFault, 0, len(lines))
	for i, line := range lines {
		var rec rootSigningFault
		if err := json.Unmarshal(line, &rec); err != nil {
			if i == len(lines)-1 {
				break // a write in flight: the line is not yet complete
			}
			return nil, fmt.Errorf("the signing conflict record %s is corrupt: %w", l.path, err)
		}
		records = append(records, rec)
	}
	return records, nil
}

// Record makes a conflict durable before anything acts on it, and returns the record that is active afterwards: the one this call wrote, or the one
// an earlier call already wrote for this root.
func (l *signingFaultLog) Record(f rootSigningFault) (rootSigningFault, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.lock()
	if err != nil {
		return rootSigningFault{}, err
	}
	defer unlock()
	if active, err := l.activeLocked(); err != nil || active != nil {
		if err != nil {
			return rootSigningFault{}, err
		}
		l.remember(active)
		return *active, nil // the first conflict is the one the operator clears: a second one cannot supersede it
	}
	if f.Key == "" {
		return rootSigningFault{}, errors.New("a signing conflict record must name the signing key it was found for")
	}
	if f.At.IsZero() {
		f.At = time.Now().UTC()
	}
	f.Cleared, f.ClearedReason = nil, ""
	if f.ID == "" {
		f.ID, err = newSigningFaultID()
		if err != nil {
			return rootSigningFault{}, err
		}
	}
	if err := l.appendLocked(f); err != nil {
		return rootSigningFault{}, err
	}
	l.remember(&f)
	return f, nil
}

// Clear ends the active conflict named by id, keeping both records. The reason is the operator's.
func (l *signingFaultLog) Clear(id, reason string, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if reason == "" {
		return errors.New("clearing a signing conflict needs a reason")
	}
	unlock, err := l.lock()
	if err != nil {
		return err
	}
	defer unlock()
	active, err := l.activeLocked()
	if err != nil {
		return err
	}
	if active == nil {
		return fmt.Errorf("%w: %s", ErrNoSigningFault, l.path)
	}
	if id != "" && active.ID != id {
		return fmt.Errorf("the active signing conflict is %s, not %s: it is the one an operator has to look at", active.ID, id)
	}
	cleared := now.UTC()
	rec := *active
	rec.Cleared, rec.ClearedReason = &cleared, reason
	if err := l.appendLocked(rec); err != nil {
		return err
	}
	l.remember(nil)
	return nil
}

// Cleared reports whether the conflict id has a durable operator clearance. It is the only thing that releases a fenced root: a record that is gone,
// empty, or replaced by another one is not a clearance, and says so.
func (l *signingFaultLog) Cleared(id string) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	records, err := l.readLocked()
	if err != nil {
		return false, err
	}
	var last *rootSigningFault
	for i := range records {
		if records[i].ID == id {
			last = &records[i]
		}
	}
	if last == nil {
		return false, nil
	}
	return last.Cleared != nil, nil
}

// Decided reports whether an operator has already cleared this very conflict. A cleared record is a decision about that conflict and not about
// conflicts in general: the same one does not fence the root again (after a clear the retained state still contradicts the same certificate, and
// comparing again would fence the root for ever on a judgment the operator has made), while any other conflict fences it as usual.
func (l *signingFaultLog) Decided(f rootSigningFault) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	records, err := l.readLocked()
	if err != nil {
		return false, err
	}
	for i := range records {
		if records[i].Cleared != nil && sameConflict(records[i], f) {
			return true, nil
		}
	}
	return false, nil
}

// sameConflict is the identity a clearance is bound to: whose key, which kind, which slot, and the statements and evidence on both sides. A
// conflict whose evidence changed is a different conflict, and is not covered by an earlier clearance.
func sameConflict(a, b rootSigningFault) bool {
	return a.Key == b.Key && a.Kind == b.Kind && a.Epoch == b.Epoch && a.Round == b.Round && a.Ours == b.Ours && a.Theirs == b.Theirs &&
		a.Evidence == b.Evidence
}

// lock serializes writers across processes: the record is append-only but its readers order the writes, so two processes appending at once must not
// interleave.
func (l *signingFaultLog) lock() (func(), error) {
	f, err := os.OpenFile(l.path+".lock", os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the record's own lock file
	if err != nil {
		return nil, fmt.Errorf("opening the signing conflict lock of %s: %w", l.path, err)
	}
	deadline := time.Now().Add(signingFaultLockWait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("locking the signing conflict record %s: %w", l.path, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (l *signingFaultLog) appendLocked(rec rootSigningFault) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	dir := filepath.Dir(l.path)
	existed := true
	if _, err := os.Stat(l.path); errors.Is(err, os.ErrNotExist) {
		existed = false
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
	if err := f.Close(); err != nil {
		return fmt.Errorf("closing the signing conflict record %s: %w", l.path, err)
	}
	if !existed {
		// a synced file is not yet a durable name: without the directory's own sync a crash can lose the entry that makes the record reachable
		if err := syncDir(dir); err != nil {
			return fmt.Errorf("syncing the directory of the signing conflict record %s: %w", dir, err)
		}
	}
	return nil
}

func newSigningFaultID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("naming the signing conflict: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// faultReportEvery bounds the heartbeat of a fenced root: the fault is reported once with its evidence and the operator action, then often enough
// that an operator watching the log of a root that has been fenced for hours sees it, and rarely enough that it is not a line per retry.
const faultReportEvery = time.Minute

// awaitClear keeps a fenced root alive until an operator clears this conflict or the process stops. It never resumes signing on its own: the
// acquisition this root may still be doing in the background is not a reason to release a signature, and a record that is no longer there is not an
// operator's decision.
func (l *signingFaultLog) awaitClear(ctx context.Context, log *slog.Logger, f *rootSigningFault) error {
	reported := time.Now()
	ticker := time.NewTicker(signingFaultWait)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
		cleared, err := l.Cleared(f.ID)
		if err != nil {
			log.Error("the signing conflict record cannot be read: this root stays fenced", "path", l.path, "id", f.ID, "error", err)
			continue
		}
		if cleared {
			l.mu.Lock()
			l.remember(nil) // the fence reads this root's own waiver: the conflict this signature fence holds is over
			l.mu.Unlock()
			log.Warn("the signing conflict was cleared by an operator: this root may install and sign again", "path", l.path, "id", f.ID)
			return nil
		}
		if time.Since(reported) >= faultReportEvery {
			reported = time.Now()
			log.Error("this root is fenced by an uncleared signing conflict: it signs nothing", "id", f.ID, "epoch", f.Epoch, "round", f.Round,
				"ours", f.Ours, "theirs", f.Theirs, "action", f.Action, "path", l.path)
			if active, aerr := l.Active(); aerr == nil && (active == nil || active.ID != f.ID) {
				log.Error("the signing conflict record no longer carries this conflict: that is not a clearance, and this root stays fenced", "id", f.ID, "path", l.path)
			}
		}
	}
}

// rootSigningFaultCmd is the operator's view of a root's confirmed signing conflicts and the only way to clear one. It reads and writes the root's
// home, so it works while the root is fenced -- which is exactly when it is needed -- and while it is stopped.
func rootSigningFaultCmd(baseFlags *baseFlags) *cobra.Command {
	var (
		dir    string
		clear  bool
		id     string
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
			if !clear && id != "" {
				return errors.New("--id is only for --clear")
			}
			log := openSigningFaultLog(dir)
			if clear {
				if err := log.Clear(id, reason, time.Now()); err != nil {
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
	cmd.Flags().StringVar(&dir, "dir", "", "the root's home directory (default: --home, the directory the node runs in)")
	cmd.Flags().BoolVar(&clear, "clear", false, "clear the conflict, which lets the root sign again")
	cmd.Flags().StringVar(&id, "id", "", "the conflict to clear (default: the active one)")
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
