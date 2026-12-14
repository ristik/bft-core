package cmd

import (
	"bufio"
	"bytes"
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

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// A confirmed signing conflict is durable (#1611). It is published before anything is logged or retried, it is read before any signature can be
// released -- at every start before the signer or the consensus manager exists, before any installation, and before every signature -- and nothing
// automatic clears it: not a restart, not a bundle that a peer finally serves, and not a later epoch switch. Only `root-node signing-fault --clear
// --id`, with a reason, clears one conflict, and the record keeps both lines.
//
// The record follows the signing state: it is the file beside the root store's signing database (storage.SigningFaultsPath), and that database names
// the record it is bound to, so a record that is gone or replaced is read as an error and never as "no conflict".

// signingFaultLockWait bounds the wait for the record's lock: writers are the root's own fence and the operator's clear, readers wait out a write.
var signingFaultLockWait = 5 * time.Second

// signingFaultWait is how often a fenced root looks for an operator's clear.
var signingFaultWait = time.Second

// faultSyncDir makes a publication of the record durable: the writer's own sync, and every reader's before it acts on a changed record. A test
// replaces it to fail.
var faultSyncDir = syncDir

// signingFaultVersion is the record's format: a header line, then one line per fault and per clear.
const signingFaultVersion = 1

var (
	// ErrNoSigningFault is a clear request for a conflict that is not active.
	ErrNoSigningFault = errors.New("no active signing conflict with this id")
	// ErrSigningFaultRecord is a record that cannot be used: unreadable, malformed, not the one this signing state is bound to, or gone.
	ErrSigningFaultRecord = errors.New("the signing conflict record cannot be used")
)

// rootSigningFault is one line of the record: a confirmed conflict, or (Cleared set) the operator's clear of one. A clear repeats the conflict's
// binding -- its ID, key, kind, slot and both statements -- so it releases exactly that conflict.
type rootSigningFault struct {
	At time.Time `json:"at"`
	// ID names the conflict. A root stays fenced until the clear that carries this ID and this binding is durable.
	ID string `json:"id"`
	// Key is the consensus key the conflict was found for, hex (consensus.ConsensusManager.SigningKey).
	Key  string `json:"key"`
	Kind string `json:"kind"`
	// Epoch and Round are the slot the conflict is about: the certificate's own epoch and round, or the committed position for a retained state that
	// contradicts itself.
	Epoch uint64 `json:"epoch"`
	Round uint64 `json:"round"`
	// HighestSignedRound is the mark this root's own store held when the conflict was found.
	HighestSignedRound uint64 `json:"highestSignedRound"`
	// Ours is the complete statement this root retained for the slot, Theirs the complete statement the certificate authenticates for this key: both
	// hex, in the layout the signing path records them in, never the signature bytes.
	Ours   string `json:"ours,omitempty"`
	Theirs string `json:"theirs,omitempty"`
	// Evidence is what the comparison found and where the conflicting side came from.
	Evidence string `json:"evidence"`
	// Action is the operator instruction that was logged with it.
	Action string `json:"action"`
	// Cleared and ClearedReason are set on the line that clears a conflict.
	Cleared       *time.Time `json:"cleared,omitempty"`
	ClearedReason string     `json:"clearedReason,omitempty"`
}

// sameConflict is the identity a clear and an operator's earlier decision are bound to: the key, the kind, the slot, both statements and the
// evidence. A conflict whose evidence changed is a different conflict.
func sameConflict(a, b rootSigningFault) bool {
	return a.Key == b.Key && a.Kind == b.Kind && a.Epoch == b.Epoch && a.Round == b.Round && a.Ours == b.Ours && a.Theirs == b.Theirs &&
		a.Evidence == b.Evidence
}

// signingFaultHeader is the record's first line: its format, the identity the signing database is bound to, and the signing database's own identity.
type signingFaultHeader struct {
	Version int    `json:"version"`
	Binding string `json:"binding"`
	Store   string `json:"signingStore,omitempty"`
}

// signingFaultBinding is the signing database's side of the binding (storage.BoltDB).
type signingFaultBinding interface {
	SigningStoreID() ([]byte, error)
	SigningFaultBinding() ([]byte, error)
	BindSigningFaults([]byte) error
}

// signingFaultLog is a root's record of confirmed signing conflicts. Every change publishes a complete new file -- written, synced, renamed over the
// old one and the directory synced -- under an exclusive lock, and every read takes the shared lock: a reader sees a change only once it is durable,
// and never a line in flight.
type signingFaultLog struct {
	path string
	// store is the signing database the record is bound to; nil for the operator's command, which cannot open the running root's database and
	// relies on the record's own header
	store signingFaultBinding
	// storeID and bound are the database's identity and binding, read at open; bound is set by this process's first record
	storeID, bound []byte

	mu sync.Mutex
	// active and stamp are the record's memory of its last read: the fence is asked before every signature, so it costs a stat, and any publication
	// (a new file) makes the stamp differ and is read again
	known  bool
	active []rootSigningFault
	stamp  fileStamp
}

// fileStamp is what makes the memory stale: the file's identity, size and modification time, or that it is not there.
type fileStamp struct {
	exists  bool
	ino     uint64
	size    int64
	modTime int64
}

func stampOf(path string) fileStamp {
	info, err := os.Stat(path)
	if err != nil {
		return fileStamp{}
	}
	s := fileStamp{exists: true, size: info.Size(), modTime: info.ModTime().UnixNano()}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		s.ino = uint64(st.Ino) // #nosec G115 -- an inode number, compared only
	}
	return s
}

// openSigningFaultLog binds the record at path to the signing database store. It creates nothing: a root that never conflicts leaves no file. A
// record that exists while the database names none is one whose binding a crash cut short, and the binding is completed here.
func openSigningFaultLog(path string, store signingFaultBinding) (*signingFaultLog, error) {
	l := &signingFaultLog{path: path, store: store}
	if store == nil {
		return l, nil
	}
	var err error
	if l.storeID, err = store.SigningStoreID(); err != nil {
		return nil, fmt.Errorf("%w: reading the signing database's identity: %w", ErrSigningFaultRecord, err)
	}
	if l.bound, err = store.SigningFaultBinding(); err != nil {
		return nil, fmt.Errorf("%w: reading the signing database's record binding: %w", ErrSigningFaultRecord, err)
	}
	if l.bound == nil {
		header, _, err := l.read()
		if err != nil {
			return l, nil // reported by every read: the fence stays up
		}
		if header != nil {
			if err := l.bindStore(header); err != nil {
				return nil, err
			}
		}
	}
	return l, nil
}

// Path is the file the record is in.
func (l *signingFaultLog) Path() string { return l.path }

// Active is the first uncleared conflict, nil when there is none. A record that cannot be used is an error and never "no conflict": a root that
// cannot tell must not sign.
func (l *signingFaultLog) Active() (*rootSigningFault, error) {
	all, err := l.ActiveAll()
	if err != nil || len(all) == 0 {
		return nil, err
	}
	f := all[0]
	return &f, nil
}

// ActiveAll is every uncleared conflict, oldest first.
func (l *signingFaultLog) ActiveAll() ([]rootSigningFault, error) {
	if l == nil {
		return nil, fmt.Errorf("%w: the record is not open", ErrSigningFaultRecord)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.known && stampOf(l.path) == l.stamp {
		return l.active, nil
	}
	stamp := stampOf(l.path)
	header, records, err := l.read()
	if err != nil {
		l.known = false
		return nil, err // not remembered: a record that cannot be read is asked again
	}
	active, err := l.activeOf(header, records)
	if err != nil {
		l.known = false
		return nil, err
	}
	l.known, l.active, l.stamp = true, active, stamp
	return active, nil
}

// activeOf checks a record against the signing database's binding and evaluates it: every fault line opens a conflict, and a clear line closes the
// conflict with its ID and binding -- only that one. A clear of a conflict that is not open, or that names another binding, is a malformed record.
func (l *signingFaultLog) activeOf(header *signingFaultHeader, records []rootSigningFault) ([]rootSigningFault, error) {
	if err := l.checkBinding(header); err != nil {
		return nil, err
	}
	var order []string
	open := map[string]rootSigningFault{}
	seen := map[string]bool{}
	for i, rec := range records {
		if rec.ID == "" {
			return nil, fmt.Errorf("%w: %s line %d names no conflict", ErrSigningFaultRecord, l.path, i+2)
		}
		if rec.Cleared == nil {
			if seen[rec.ID] {
				return nil, fmt.Errorf("%w: %s records conflict %s twice", ErrSigningFaultRecord, l.path, rec.ID)
			}
			seen[rec.ID] = true
			open[rec.ID] = rec
			order = append(order, rec.ID)
			continue
		}
		fault, ok := open[rec.ID]
		if !ok {
			return nil, fmt.Errorf("%w: %s line %d clears conflict %s, which is not open", ErrSigningFaultRecord, l.path, i+2, rec.ID)
		}
		if !sameConflict(fault, rec) {
			return nil, fmt.Errorf("%w: %s line %d clears conflict %s with another key, slot or statement", ErrSigningFaultRecord, l.path, i+2, rec.ID)
		}
		delete(open, rec.ID)
	}
	var active []rootSigningFault
	for _, id := range order {
		if f, ok := open[id]; ok {
			active = append(active, f)
		}
	}
	return active, nil
}

// checkBinding is the signing database's side of a read: a database that names a record finds exactly that record, and a record names the
// database it belongs to.
func (l *signingFaultLog) checkBinding(header *signingFaultHeader) error {
	if header == nil {
		if l.bound != nil {
			return fmt.Errorf("%w: the signing database is bound to the record %x, and %s is gone", ErrSigningFaultRecord, l.bound, l.path)
		}
		return nil
	}
	if l.bound != nil && header.Binding != hex.EncodeToString(l.bound) {
		return fmt.Errorf("%w: %s is the record %s, the signing database is bound to %x", ErrSigningFaultRecord, l.path, header.Binding, l.bound)
	}
	if l.store != nil && header.Store != hex.EncodeToString(l.storeID) {
		return fmt.Errorf("%w: %s belongs to the signing database %s, not to this one (%x)", ErrSigningFaultRecord, l.path, header.Store, l.storeID)
	}
	return nil
}

// read reads the record under the shared lock: the header (nil when there is no file) and every line after it. Any line that does not decode is a
// corrupt record: a publication is a whole file, so there is no line in flight to skip.
func (l *signingFaultLog) read() (*signingFaultHeader, []rootSigningFault, error) {
	unlock, err := l.lock(syscall.LOCK_SH)
	if err != nil {
		return nil, nil, err
	}
	defer unlock()
	return l.readLocked()
}

func (l *signingFaultLog) readLocked() (*signingFaultHeader, []rootSigningFault, error) {
	// a writer that stopped between its rename and its directory sync has released the lock with a publication that may not survive a crash: every
	// reader completes that sync under the lock before it acts on what it reads, and one that cannot reads nothing
	if err := faultSyncDir(filepath.Dir(l.path)); err != nil {
		return nil, nil, fmt.Errorf("%w: syncing the directory of %s before reading it: %w", ErrSigningFaultRecord, l.path, err)
	}
	raw, err := os.ReadFile(l.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, fmt.Errorf("%w: reading %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	s := bufio.NewScanner(bytes.NewReader(raw))
	s.Buffer(make([]byte, 0, 1<<16), 1<<22)
	var header *signingFaultHeader
	var records []rootSigningFault
	for line := 1; s.Scan(); line++ {
		text := s.Bytes()
		if header == nil {
			var h signingFaultHeader
			dec := json.NewDecoder(bytes.NewReader(text))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&h); err != nil || h.Version != signingFaultVersion || h.Binding == "" {
				return nil, nil, fmt.Errorf("%w: %s has no valid header", ErrSigningFaultRecord, l.path)
			}
			header = &h
			continue
		}
		var rec rootSigningFault
		if err := json.Unmarshal(text, &rec); err != nil {
			return nil, nil, fmt.Errorf("%w: %s line %d does not decode: %w", ErrSigningFaultRecord, l.path, line, err)
		}
		records = append(records, rec)
	}
	if err := s.Err(); err != nil {
		return nil, nil, fmt.Errorf("%w: reading %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	if header == nil {
		return nil, nil, fmt.Errorf("%w: %s is empty", ErrSigningFaultRecord, l.path)
	}
	return header, records, nil
}

// Record makes a conflict durable before anything acts on it, and returns the conflict that stands for it: the one this call published, or the same
// conflict an earlier call already published. A different conflict is published beside any other that is open: a second fault never hides the first.
func (l *signingFaultLog) Record(f rootSigningFault) (rootSigningFault, error) {
	if f.Key == "" {
		return rootSigningFault{}, errors.New("a signing conflict record must name the consensus key it was found for")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.lock(syscall.LOCK_EX)
	if err != nil {
		return rootSigningFault{}, err
	}
	defer unlock()
	header, records, err := l.readLocked()
	if err != nil {
		return rootSigningFault{}, err
	}
	active, err := l.activeOf(header, records)
	if err != nil {
		return rootSigningFault{}, err
	}
	for _, a := range active {
		if sameConflict(a, f) {
			// published by an earlier call whose binding may not have completed: it completes here
			return a, l.bindStore(header)
		}
	}
	if header == nil {
		header, err = l.newHeader()
		if err != nil {
			return rootSigningFault{}, err
		}
	}
	if f.At.IsZero() {
		f.At = time.Now().UTC()
	}
	f.Cleared, f.ClearedReason = nil, ""
	if f.ID, err = newSigningFaultID(); err != nil {
		return rootSigningFault{}, err
	}
	if err := l.publishLocked(header, append(records, f)); err != nil {
		return rootSigningFault{}, err
	}
	l.known = false
	// the record is durable; the database names it from now on, so that losing or replacing it is noticed
	if err := l.bindStore(header); err != nil {
		return rootSigningFault{}, err
	}
	return f, nil
}

func (l *signingFaultLog) newHeader() (*signingFaultHeader, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("naming the signing conflict record: %w", err)
	}
	return &signingFaultHeader{Version: signingFaultVersion, Binding: hex.EncodeToString(id), Store: hex.EncodeToString(l.storeID)}, nil
}

// initializeCheckpointFaults binds even an empty fault history before a first-use checkpoint identity enrolls.
func (l *signingFaultLog) initializeCheckpointFaults() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.lock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	header, _, err := l.readLocked()
	if err != nil {
		return err
	}
	if err := l.checkBinding(header); err != nil {
		return err
	}
	if header == nil {
		header, err = l.newHeader()
		if err != nil {
			return err
		}
		if err := l.publishLocked(header, nil); err != nil {
			return err
		}
	}
	return l.bindStore(header)
}

func (l *signingFaultLog) bindStore(header *signingFaultHeader) error {
	if l.store == nil || l.bound != nil {
		return nil
	}
	id, err := hex.DecodeString(header.Binding)
	if err != nil || len(id) == 0 {
		return fmt.Errorf("%w: %s has an invalid binding", ErrSigningFaultRecord, l.path)
	}
	if err := l.store.BindSigningFaults(id); err != nil {
		return fmt.Errorf("%w: binding the signing database to %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	l.bound = id
	return nil
}

// Clear ends the active conflict id, keeping both lines. The reason is the operator's. The clear is visible to a fenced root only once it is
// durable: the publication is complete before the lock that every reader takes is released.
func (l *signingFaultLog) Clear(id, reason string, now time.Time) error {
	if id == "" {
		return errors.New("clearing a signing conflict needs the id of the conflict that was reviewed")
	}
	if reason == "" {
		return errors.New("clearing a signing conflict needs a reason")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	unlock, err := l.lock(syscall.LOCK_EX)
	if err != nil {
		return err
	}
	defer unlock()
	header, records, err := l.readLocked()
	if err != nil {
		return err
	}
	active, err := l.activeOf(header, records)
	if err != nil {
		return err
	}
	for _, a := range active {
		if a.ID != id {
			continue
		}
		cleared := now.UTC()
		a.At, a.Cleared, a.ClearedReason = cleared, &cleared, reason
		if err := l.publishLocked(header, append(records, a)); err != nil {
			return err
		}
		l.known = false
		return nil
	}
	return fmt.Errorf("%w: %s in %s", ErrNoSigningFault, id, l.path)
}

// Decided reports whether an operator has already cleared this very conflict: the same key, slot, statements and evidence. That is a judgment about
// that conflict and no other: after a clear the retained state may still contradict the same certificate, and comparing again would fence the root
// for ever on a judgment the operator made; any other conflict fences it as usual.
func (l *signingFaultLog) Decided(f rootSigningFault) (bool, error) {
	header, records, err := l.read()
	if err != nil {
		return false, err
	}
	if err := l.checkBinding(header); err != nil {
		return false, err
	}
	for _, r := range records {
		if r.Cleared != nil && sameConflict(r, f) {
			return true, nil
		}
	}
	return false, nil
}

// lock takes the record's lock file, shared for a read and exclusive for a write, across processes: a reader never sees a publication that is not
// complete, and two writers never interleave.
func (l *signingFaultLog) lock(how int) (func(), error) {
	f, err := os.OpenFile(l.path+".lock", os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the record's own lock file
	if err != nil {
		return nil, fmt.Errorf("%w: opening the lock of %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	deadline := time.Now().Add(signingFaultLockWait)
	for {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB) // #nosec G115 -- a file descriptor
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: locking %s: %w", ErrSigningFaultRecord, l.path, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// publishLocked replaces the record with header and records: a new file is written and synced, renamed over the record and the directory synced.
// Nothing is visible before the rename, and the lock keeps readers out until the directory is synced. When the directory sync fails, the previous
// content is published again, so a clear that may not be durable is never left for a reader to act on.
func (l *signingFaultLog) publishLocked(header *signingFaultHeader, records []rootSigningFault) error {
	previous, err := os.ReadFile(l.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: reading %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	if err := enc.Encode(header); err != nil {
		return err
	}
	for _, r := range records {
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	if err := l.replace(buf.Bytes()); err != nil {
		var rerr error
		if previous != nil {
			rerr = l.replace(previous)
		} else if rerr = os.Remove(l.path); errors.Is(rerr, os.ErrNotExist) {
			rerr = nil
		} else if rerr == nil {
			rerr = faultSyncDir(filepath.Dir(l.path))
		}
		if rerr != nil {
			// neither the new nor the previous content is known to be durable: every reader syncs before it reads, and the caller fails closed
			return fmt.Errorf("%w; restoring the previous record failed as well: %v", err, rerr)
		}
		return err
	}
	return nil
}

func (l *signingFaultLog) replace(content []byte) error {
	dir := filepath.Dir(l.path)
	tmp, err := os.CreateTemp(dir, filepath.Base(l.path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("%w: writing %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	name := tmp.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: writing %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("%w: syncing %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("%w: closing %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	if err := os.Rename(name, l.path); err != nil {
		return fmt.Errorf("%w: publishing %s: %w", ErrSigningFaultRecord, l.path, err)
	}
	if err := faultSyncDir(dir); err != nil {
		return fmt.Errorf("%w: syncing the directory of %s: %w", ErrSigningFaultRecord, l.path, err)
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

// reportSigningFault writes the line that names a conflict an operator has to look at, and says so plainly when the record names another key than
// this root's: a restored home must not look like a conflict of the key that now runs here.
func reportSigningFault(log *slog.Logger, faults *signingFaultLog, f *rootSigningFault, key string) {
	log.Error("a signing conflict is recorded for this root: it signs nothing until an operator clears it", "id", f.ID, "key", f.Key,
		"kind", f.Kind, "epoch", f.Epoch, "round", f.Round, "highestSignedRound", f.HighestSignedRound, "ours", f.Ours, "theirs", f.Theirs,
		"evidence", f.Evidence, "action", f.Action, "path", faults.Path())
	if key != "" && f.Key != "" && f.Key != key {
		log.Error("the conflict was recorded for another consensus key than this root's: check which home this is. This root stays fenced",
			"recorded", f.Key, "thisRoot", key, "path", faults.Path())
	}
}

// rootSigningFaultCmd is the operator's view of a root's confirmed signing conflicts and the only way to clear one. It reads and writes the record
// beside the root store's signing database, so it works while the root is fenced -- which is exactly when it is needed -- and while it is stopped.
func rootSigningFaultCmd(baseFlags *baseFlags) *cobra.Command {
	var (
		rootDB string
		clear  bool
		id     string
		reason string
	)
	cmd := &cobra.Command{
		Use:   "signing-fault",
		Short: "Show or clear this root's confirmed signing conflicts",
		Long: `Show or clear this root's confirmed signing conflicts.

A root that found its retained signing state contradicted by a certificate keeps a durable record of it beside its signing database and signs
nothing until an operator clears it: not after a restart, and not when the activation it was waiting for arrives. Clearing lets it sign again,
so clear a conflict only when the retained state is known to be the original one -- a restored copy of the home is not. A clear names the
conflict it reviewed (--id) and why (--reason).`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			if clear && (id == "" || reason == "") {
				return errors.New("clearing a signing conflict needs --id of the reviewed conflict and --reason")
			}
			if !clear && (reason != "" || id != "") {
				return errors.New("--id and --reason are only for --clear")
			}
			log, err := openSigningFaultLog(storage.SigningFaultsPath(rootDB), nil)
			if err != nil {
				return err
			}
			if clear {
				if err := log.Clear(id, reason, time.Now()); err != nil {
					return err
				}
				fmt.Printf("cleared %s: %s\n", id, log.Path())
				return nil
			}
			faults, err := log.ActiveAll()
			if err != nil {
				return err
			}
			if len(faults) == 0 {
				fmt.Printf("no active signing conflict in %s\n", log.Path())
				return nil
			}
			out, err := json.MarshalIndent(faults, "", "  ")
			if err != nil {
				return err
			}
			fmt.Printf("%s\n%s\n", log.Path(), out)
			return nil
		},
	}
	cmd.Flags().StringVar(&rootDB, "root-db", "", "the root store the node runs with (default: root.db in --home)")
	cmd.Flags().BoolVar(&clear, "clear", false, "clear the conflict --id, which lets the root sign again")
	cmd.Flags().StringVar(&id, "id", "", "the conflict to clear: the id of the one that was reviewed")
	cmd.Flags().StringVar(&reason, "reason", "", "why clearing is safe; kept in the record")
	cmd.PreRunE = func(*cobra.Command, []string) error {
		if rootDB == "" {
			if baseFlags.HomeDir == "" {
				return errors.New("--root-db or --home is required")
			}
			rootDB = filepath.Join(baseFlags.HomeDir, rootDBFileName)
		}
		return nil
	}
	return cmd
}
