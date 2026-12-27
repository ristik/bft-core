// Package signerjournal holds a root validator's signing custody outside the replaceable root store.
//
// A root started from a checkpoint replaces its root store with one built from the boundary. The chain can tell that root which roster it
// is in and which QCs exist, but not what its own key already signed: a vote sent to one leader, a proposal slot reserved just before a crash,
// a readiness for one candidate of a view, or a timeout that never formed a certificate leave no trace on chain. The journal is that memory.
//
// Custody is two files of one root home, opened together by one process:
//   - the key fence (fence.go) is the only holder of the consensus private key, and it pins the identity and write position of the one journal
//     it signs with; a journal or a fence restored from a copy no longer matches the other and is refused;
//   - the journal holds every signing decision, reservation and high-water mark, and the persistent checkpoint-voting gate.
//
// The key signs only inside the journal's typed operations: each one checks custody and the gate, records the signed statement before the
// signature is returned, and refuses a second statement for a slot that has one. There is no general signer: the key never leaves the package,
// and a transfer seals it to the one destination home and erases it here.
//
// A journal that detects an inconsistency latches a fault and signs nothing more; only the operator replaces it.
//
// What a home cannot see locally: a copy of the whole home (fence and journal together, taken at one moment) is a second key holder, as a
// copy of keys.json always was. Copying a fence is copying the key; it is an operator rule, like the secrecy of the key, not a check. Such a
// twin is caught by the chain witness of the consensus layer once a statement of the key that this journal never released appears in a
// verified certificate, vote or readiness: the journal then latches a fault.
package signerjournal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

// FileName is the journal's file name in a root home.
const FileName = "signer-journal.db"

// formatVersion is the journal's on-disk format. Format 3 adds the enrollment decisions; a format-2 journal (which held none) is upgraded
// when it is opened.
const formatVersion = 3

const formatVersionNoEnrollments = 2

// lockTimeout bounds the wait for a file lock: custody held by another process is refused, not waited for.
const lockTimeout = time.Second

var (
	bucketMeta        = []byte("meta")
	bucketMarks       = []byte("marks")
	bucketDecisions   = []byte("decisions")
	bucketRaw         = []byte("raw")
	bucketViews       = []byte("views")
	bucketAssemblies  = []byte("assemblies")
	bucketEnrollments = []byte("enrollments")
	keyHeader         = []byte("header")
	keyProposal       = []byte("proposal")

	allBuckets = [][]byte{bucketMeta, bucketMarks, bucketDecisions, bucketRaw, bucketViews, bucketAssemblies, bucketEnrollments}
)

var (
	// ErrNoJournal is returned when a home holds no journal: the root follows and signs nothing.
	ErrNoJournal = errors.New("no signer journal")
	// ErrExists refuses to create or import over custody that exists.
	ErrExists = errors.New("signer custody already exists in the home")
	// ErrLocked is returned when another process holds the journal or the fence.
	ErrLocked = errors.New("signer custody is held by another process")
	// ErrBinding is returned for custody of another deployment, identity, key or home.
	ErrBinding = errors.New("signer custody is bound to another deployment, identity, key or home")
	// ErrTransferred is returned by every signing path of custody that was transferred out.
	ErrTransferred = errors.New("signer custody was transferred out: this instance signs nothing")
	// ErrFaulted is returned by every signing path of a journal that latched a fault.
	ErrFaulted = errors.New("the signer journal latched a fault: this instance signs nothing")
	// ErrGateClosed is returned by every signing operation while the checkpoint-voting gate is off.
	ErrGateClosed = errors.New("the checkpoint-voting gate is off")
	// ErrNotATransfer is returned by Import for bytes that are not a complete, authenticated transfer package.
	ErrNotATransfer = errors.New("not a complete, authenticated signer transfer package")
	// ErrTransferDestination is returned by Import for a package that names another home, and by an export to a second destination.
	ErrTransferDestination = errors.New("the transfer package names another destination home")
	// ErrDecisionConflict is returned for a different statement at a slot that already has one.
	ErrDecisionConflict = errors.New("conflicting signing decision already recorded in the signer journal")
	// ErrWriteUncertain marks a write that was started: whether it is on disk isn't known.
	ErrWriteUncertain = errors.New("signer journal write uncertain")
	// ErrBelowMark is returned for a decision at or below the epoch's recorded high-water mark.
	ErrBelowMark = errors.New("the decision is at or below the signer journal's high-water mark")
	// ErrBelowHistory is returned for a signature in an epoch older than one the key already signed in.
	ErrBelowHistory = errors.New("the epoch is older than the key's signing history")
	// ErrProposalReserved is returned for a proposal slot at or below the reserved one.
	ErrProposalReserved = errors.New("proposal slot is at or below the signer journal's reservation")
	// ErrCorrupt is returned for custody whose records cannot be read or are incomplete.
	ErrCorrupt = errors.New("the signer journal is corrupt or incomplete")
)

// Binding is what custody belongs to: one deployment (network and the generation's UTB genesis entry), one root identity and its consensus
// public key. Custody of any other binding is refused.
type Binding struct {
	Network    types.NetworkID
	Generation [32]byte
	NodeID     string
	Key        []byte
}

func (b Binding) valid() error {
	if b.Generation == ([32]byte{}) || b.NodeID == "" || len(b.Key) == 0 {
		return fmt.Errorf("%w: incomplete binding", ErrBinding)
	}
	return nil
}

// Equal reports whether two bindings name the same deployment, identity and key.
func (b Binding) Equal(o Binding) bool {
	return b.Network == o.Network && b.Generation == o.Generation && b.NodeID == o.NodeID && bytes.Equal(b.Key, o.Key)
}

// Mode is how custody was established.
type Mode uint8

const (
	// ModeFirstUse is a key generated inside the fence, which no roster of the generation named when it was created.
	ModeFirstUse Mode = 1
	// ModeReturning is a key whose authoritative signing state was transferred in from the instance that held it.
	ModeReturning Mode = 2
)

func (m Mode) String() string {
	switch m {
	case ModeFirstUse:
		return "first-use"
	case ModeReturning:
		return "returning"
	}
	return "unknown"
}

// State is the journal's lifecycle state. Transferred and Faulted are terminal.
type State uint8

const (
	StateActive      State = 1
	StateTransferred State = 2
	StateFaulted     State = 3
)

func (s State) String() string {
	switch s {
	case StateActive:
		return "active"
	case StateTransferred:
		return "transferred"
	case StateFaulted:
		return "faulted"
	}
	return "unknown"
}

// Transfer names one transfer: the session that was fenced, the one home that may import the package, and a nonce.
type Transfer struct {
	_           struct{} `cbor:",toarray"`
	Session     uint64
	Destination [32]byte
	Nonce       [32]byte
}

// Gate is the checkpoint-voting gate of the journal's generation. It is off until the operator turns it on for exactly the journal's
// generation, and turning it off fences every later signature while the journal is kept.
type Gate struct {
	Enabled    bool
	Generation [32]byte
	// Session is the session that last changed the gate.
	Session uint64
}

// Header is the journal's custody record.
type Header struct {
	Version uint32
	// ID and Seq are the journal's identity and write position, which the key fence pins.
	ID      [16]byte
	Seq     uint64
	Binding Binding
	// Home is the identity of the home whose fence holds the key.
	Home [32]byte
	Mode Mode
	// Evidence is the digest of what established custody: the first-use statement over the freshly generated key, or the imported package.
	Evidence [32]byte
	// AdmittedEpoch is, for a first-use key, the newest epoch of the generation's verified history when the key was generated: it signs only
	// in a later epoch. For a returning key it is the epoch of the transferred signing state.
	AdmittedEpoch uint64
	// MaxEpoch is the newest epoch the key made any signature in (vote, timeout, proposal, endorsement, readiness): nothing older is signed.
	MaxEpoch uint64
	// Session is advanced durably by every open, and past the transferred session by an import.
	Session uint64
	State   State
	Fault   string `json:",omitempty"`
	// Transfer is set when the journal was fenced for transfer; ImportedFrom names the transfer this journal was imported from.
	Transfer     *Transfer `json:",omitempty"`
	ImportedFrom *Transfer `json:",omitempty"`
	Gate         Gate
}

// Usable reports whether a journal in this state may sign.
func (h Header) Usable() error {
	switch h.State {
	case StateActive:
		return nil
	case StateTransferred:
		return ErrTransferred
	case StateFaulted:
		return fmt.Errorf("%w: %s", ErrFaulted, h.Fault)
	}
	return fmt.Errorf("%w: state %d", ErrCorrupt, h.State)
}

// GateOpen reports whether the gate is on for the journal's generation.
func (h Header) GateOpen() bool {
	return h.Gate.Enabled && h.Gate.Generation == h.Binding.Generation
}

// signable is what every signing operation requires: an active journal with the gate on, and an epoch not older than the key's history.
func (h Header) signable(epoch uint64) error {
	if err := h.Usable(); err != nil {
		return err
	}
	if !h.GateOpen() {
		return ErrGateClosed
	}
	if epoch < h.MaxEpoch {
		return fmt.Errorf("%w: epoch %d, signed in epoch %d", ErrBelowHistory, epoch, h.MaxEpoch)
	}
	return nil
}

// Journal is open signer custody: the journal and its key fence. It is safe for concurrent use.
type Journal struct {
	db    *bbolt.DB
	fence *fence
	dir   string
	key   abcrypto.Signer
	pub   []byte

	// sections are the signing operations in flight (read side); SetGate, TransferOut and Close take the write side, so they return only
	// after every operation that was admitted before them has finished, and no operation starts while they run.
	sections sync.RWMutex
	// wmu serializes the journal write and the fence's position update that follows it.
	wmu    sync.Mutex
	broken error
	// latched mirrors broken for section, which must not wait for wmu: a cached result is admitted while a write holds wmu for its fence
	// update (fencedRawRecord waits there instead)
	latched atomic.Pointer[error]
	// faultWriteFailure, set by tests only, fails the fault's transaction before it commits (fault_inject.go, behind the custodyfaults build
	// tag, for the tests of the journal's callers)
	faultWriteFailure atomic.Pointer[func() error]
	// pending is the first cause of a confirmed fault this instance could not record (wmu). It is published under the signing exclusion
	// together with broken, so no signing operation enters once it is visible; RetryFault or the next Fault writes it, and only that fault
	// write is made past broken. hasPending mirrors it for RetryFault's lock-free check.
	pending    string
	hasPending atomic.Bool
	// recorded is set once a fault is durable in this instance's journal: a later Fault or RetryFault is a no-op, never an error of the latch
	recorded  bool
	decisions *decisionBatch
}

// Dir is the home the custody belongs to.
func (j *Journal) Dir() string { return j.dir }

// PublicKey is the consensus public key in custody.
func (j *Journal) PublicKey() []byte { return bytes.Clone(j.pub) }

// Verifier is the verifier of the key in custody.
func (j *Journal) Verifier() (abcrypto.Verifier, error) { return j.key.Verifier() }

// Close drains the signing operations and releases both files.
func (j *Journal) Close() error {
	j.sections.Lock()
	defer j.sections.Unlock()
	j.wmu.Lock()
	defer j.wmu.Unlock()
	return errors.Join(j.db.Close(), j.fence.close())
}

func readHeader(tx *bbolt.Tx) (Header, error) {
	h, err := readAnyHeader(tx)
	if err == nil && h.Version != formatVersion {
		err = fmt.Errorf("%w: format version %d", ErrCorrupt, h.Version)
	}
	return h, err
}

func readAnyHeader(tx *bbolt.Tx) (Header, error) {
	var h Header
	meta := tx.Bucket(bucketMeta)
	if meta == nil {
		return h, fmt.Errorf("%w: no header", ErrCorrupt)
	}
	raw := meta.Get(keyHeader)
	if raw == nil {
		return h, fmt.Errorf("%w: no header", ErrCorrupt)
	}
	if err := types.Cbor.Unmarshal(raw, &h); err != nil {
		return h, fmt.Errorf("%w: header: %w", ErrCorrupt, err)
	}
	return h, nil
}

// upgrade brings a format-2 journal to the current format: it held no enrollment decisions, so it gains an empty set of them. The write
// position does not move (the content is the same), so the fence still pins it.
func upgrade(db *bbolt.DB) error {
	return db.Update(func(tx *bbolt.Tx) error {
		h, err := readAnyHeader(tx)
		if err != nil || h.Version != formatVersionNoEnrollments {
			return err
		}
		if tx.Bucket(bucketEnrollments) != nil {
			return fmt.Errorf("%w: a format-%d journal with enrollment records", ErrCorrupt, h.Version)
		}
		if _, err := tx.CreateBucket(bucketEnrollments); err != nil {
			return err
		}
		h.Version = formatVersion
		return writeHeader(tx, h)
	})
}

func writeHeader(tx *bbolt.Tx, h Header) error {
	raw, err := types.Cbor.Marshal(h)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketMeta).Put(keyHeader, raw)
}

func createBuckets(tx *bbolt.Tx) error {
	for _, b := range allBuckets {
		if _, err := tx.CreateBucket(b); err != nil {
			return err
		}
	}
	return nil
}

// checkBuckets refuses a journal that lacks any of its record sets: an absent set is never read as an empty one.
func checkBuckets(tx *bbolt.Tx) error {
	for _, b := range allBuckets {
		if tx.Bucket(b) == nil {
			return fmt.Errorf("%w: no %s records", ErrCorrupt, b)
		}
	}
	return nil
}

// Open opens a home's custody for signing (a binding without a key takes the fenced key): the fence must hold the key of this binding and pin exactly this journal at its current write
// position, the journal must be active, and the session is advanced durably before anything is signed.
func Open(dir string, b Binding) (*Journal, error) {
	return OpenWithSigningBatch(dir, b, false)
}

// OpenWithSigningBatch can group concurrent decisions before syncing the journal
// and its fence. A caller gets a signature only after both commits succeed.
func OpenWithSigningBatch(dir string, b Binding, batchWrites bool) (*Journal, error) {
	j, err := open(dir, b)
	if err != nil {
		return nil, err
	}
	if batchWrites {
		j.decisions = new(decisionBatch)
	}
	if err := j.write(func(h Header) error { return h.Usable() }, func(_ *bbolt.Tx, h *Header) error {
		h.Session++
		return nil
	}); err != nil {
		_ = j.Close()
		return nil, err
	}
	return j, nil
}

// open opens the fence and the journal and checks them against each other and the binding. The journal may be in any state. A binding
// without a key takes the key the fence holds.
func open(dir string, b Binding) (*Journal, error) {
	if b.Generation == ([32]byte{}) || b.NodeID == "" {
		return nil, fmt.Errorf("%w: incomplete binding", ErrBinding)
	}
	f, err := openFence(dir)
	if err != nil {
		return nil, err
	}
	j, err := openWith(dir, f, b)
	if err != nil {
		_ = f.close()
		return nil, err
	}
	return j, nil
}

func openWith(dir string, f *fence, b Binding) (*Journal, error) {
	r, err := f.read()
	if err != nil {
		return nil, err
	}
	switch r.State {
	case FenceHolding:
	case FenceTransferredOut:
		return nil, ErrTransferred
	case FenceEmpty:
		return nil, fmt.Errorf("%w: the key fence holds no key", ErrNoJournal)
	default:
		return nil, fmt.Errorf("%w: fence state %d", ErrCorrupt, r.State)
	}
	if len(b.Key) == 0 {
		b.Key = r.Pub
	}
	if !equalKey(r.Pub, b.Key) {
		return nil, fmt.Errorf("%w: the fence holds another key", ErrBinding)
	}
	home, err := r.home()
	if err != nil {
		return nil, err
	}
	if err := completeInstall(dir, r.JournalID); err != nil {
		return nil, err
	}
	path := journalPath(dir)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w at %s: the key fence holds a key whose journal is missing", ErrNoJournal, dir)
		}
		return nil, err
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: lockTimeout})
	if errors.Is(err, bbolt.ErrTimeout) {
		return nil, fmt.Errorf("%w: %s", ErrLocked, path)
	}
	if err != nil {
		return nil, err
	}
	key, err := abcrypto.NewInMemorySecp256K1SignerFromKey(r.Key)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%w: the fenced key: %w", ErrCorrupt, err)
	}
	if pub, err := publicKey(key); err != nil || !bytes.Equal(pub, r.Pub) {
		_ = db.Close()
		return nil, fmt.Errorf("%w: the fenced key does not match its public key", ErrCorrupt)
	}
	var h Header
	err = db.View(func(tx *bbolt.Tx) (err error) {
		if h, err = readAnyHeader(tx); err == nil && h.Version != formatVersion && h.Version != formatVersionNoEnrollments {
			err = fmt.Errorf("%w: format version %d", ErrCorrupt, h.Version)
		}
		return err
	})
	if err == nil && (h.ID != r.JournalID || h.Seq < r.Seq || h.Seq > r.Seq+1) {
		err = fmt.Errorf("%w: journal %x at %d, the fence pins %x at %d", ErrRolledBack, h.ID[:4], h.Seq, r.JournalID[:4], r.Seq)
	}
	if err == nil && (!h.Binding.Equal(b) || h.Home != home) {
		err = ErrBinding
	}
	if err == nil {
		// only the journal this fence pins is upgraded, and only once it is known to be that journal at its pinned position
		err = upgrade(db)
	}
	if err == nil {
		err = db.View(func(tx *bbolt.Tx) error {
			if err := checkBuckets(tx); err != nil {
				return err
			}
			_, err := readHeader(tx)
			return err
		})
	}
	if err == nil && h.Seq == r.Seq+1 {
		// the journal committed a write whose fence update was interrupted: the fence catches up
		err = f.update(func(fr *fenceRecord) error { fr.Seq = h.Seq; return nil })
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Journal{db: db, fence: f, dir: dir, key: key, pub: bytes.Clone(r.Pub)}, nil
}

func publicKey(s abcrypto.Signer) ([]byte, error) {
	v, err := s.Verifier()
	if err != nil {
		return nil, err
	}
	return v.MarshalPublicKey()
}

// write runs fn in one journal transaction after check accepted the header, advances the journal's write position, and then the fence's. A
// fence that cannot follow breaks this instance: it writes and signs nothing more.
func (j *Journal) write(check func(h Header) error, fn func(tx *bbolt.Tx, h *Header) error) error {
	j.wmu.Lock()
	defer j.wmu.Unlock()
	return j.writeLocked(check, fn)
}

// setBroken closes this instance for good; wmu is held.
func (j *Journal) setBroken(err error) {
	j.broken = err
	j.latched.Store(&err)
}

// writeLocked is write with wmu held.
func (j *Journal) writeLocked(check func(h Header) error, fn func(tx *bbolt.Tx, h *Header) error) error {
	if j.broken != nil {
		return j.broken
	}
	return j.commitLocked(check, fn)
}

// commitLocked is writeLocked without the broken check: only a fault that could not be recorded before writes past it (Fault).
func (j *Journal) commitLocked(check func(h Header) error, fn func(tx *bbolt.Tx, h *Header) error) error {
	var h Header
	applied := false // the commit was started
	err := j.db.Update(func(tx *bbolt.Tx) (err error) {
		if h, err = readHeader(tx); err != nil {
			return err
		}
		if check != nil {
			if err := check(h); err != nil {
				return err
			}
		}
		if err := fn(tx, &h); err != nil {
			return err
		}
		h.Seq++
		if err := writeHeader(tx, h); err != nil {
			return err
		}
		applied = true
		return nil
	})
	if err != nil {
		if applied {
			return fmt.Errorf("%w: %w", ErrWriteUncertain, err)
		}
		return err
	}
	if err := j.fence.update(func(r *fenceRecord) error {
		if r.JournalID != h.ID || r.Seq+1 != h.Seq {
			return fmt.Errorf("%w: the fence moved from %d", ErrRolledBack, r.Seq)
		}
		r.Seq = h.Seq
		return nil
	}); err != nil {
		j.setBroken(fmt.Errorf("%w: the key fence did not follow the journal: %w", ErrWriteUncertain, err))
		return j.broken
	}
	return nil
}

// Header returns the current custody record.
func (j *Journal) Header() (Header, error) {
	var h Header
	err := j.db.View(func(tx *bbolt.Tx) (err error) { h, err = readHeader(tx); return err })
	return h, err
}

// Usable reports whether the journal may sign: it is active, neither transferred nor faulted, and its fence follows it.
func (j *Journal) Usable() error {
	j.wmu.Lock()
	broken := j.broken
	j.wmu.Unlock()
	if broken != nil {
		return broken
	}
	h, err := j.Header()
	if err != nil {
		return err
	}
	return h.Usable()
}

// Fault latches the journal: it signs nothing more, in this process or after a restart. A journal already faulted keeps its first cause.
//
// The latch is taken under the signing exclusion: Fault waits for the signing operations in flight and admits none until it is done. A fault
// the journal cannot record (its transaction fails before it commits) still closes this instance for good: every later write and signing
// operation is refused and Usable reports the fault. Its cause is kept as the pending fault, which RetryFault (or the next Fault, whatever its
// own cause) writes: the error is returned, and the caller retries. A fault already durable makes Fault a no-op.
func (j *Journal) Fault(cause string) error {
	j.sections.Lock()
	defer j.sections.Unlock()
	j.wmu.Lock()
	defer j.wmu.Unlock()
	return j.faultLocked(cause)
}

// RetryFault writes the pending fault: one an earlier Fault confirmed but could not record. pending reports whether there was one; without
// one (none was confirmed, or it is durable already, by this call's predecessor too) it does nothing, so a late or concurrent retry never
// makes a durable fault pending again.
func (j *Journal) RetryFault() (pending bool, err error) {
	if !j.hasPending.Load() {
		return false, nil
	}
	j.sections.Lock()
	defer j.sections.Unlock()
	j.wmu.Lock()
	defer j.wmu.Unlock()
	if j.pending == "" {
		return false, nil
	}
	return true, j.faultLocked(j.pending)
}

// faultLocked is Fault under the signing exclusion and wmu.
func (j *Journal) faultLocked(cause string) error {
	if j.recorded {
		return nil
	}
	write := j.writeLocked
	if j.pending != "" {
		// this instance is closed by the fault it could not record: that fault, with its first cause, is the only write it still makes
		cause, write = j.pending, j.commitLocked
	}
	wasBroken := j.broken != nil
	err := write(func(h Header) error {
		if h.State != StateActive {
			return errNoChange
		}
		return nil
	}, func(_ *bbolt.Tx, h *Header) error {
		if fail := j.faultWriteFailure.Load(); fail != nil {
			if err := (*fail)(); err != nil {
				return err
			}
		}
		h.State, h.Fault = StateFaulted, cause
		h.Gate = Gate{}
		return nil
	})
	switch {
	case err == nil || errors.Is(err, errNoChange):
		j.recorded = true
		j.pending = ""
		j.hasPending.Store(false)
		return nil
	case !wasBroken && j.broken != nil:
		// the transaction committed and the fence did not follow it (writeLocked latched that): the fault is durable, nothing is pending
		j.recorded = true
	case j.broken == nil:
		// the transaction did not commit: closed now, the cause kept until it is written
		j.setBroken(fmt.Errorf("%w: %s (the fault is not recorded: %v)", ErrFaulted, cause, err))
		j.pending = cause
		j.hasPending.Store(true)
	}
	return err
}

var errNoChange = errors.New("no change")

// SetGate turns the checkpoint-voting gate on for the journal's own generation, or off. Turning it on for another generation is refused;
// turning it off is always possible and keeps every record. It returns after every signing operation admitted before it has finished: once it
// has turned the gate off, the key signs nothing more.
func (j *Journal) SetGate(enabled bool, generation [32]byte) error {
	j.sections.Lock()
	defer j.sections.Unlock()
	err := j.write(func(h Header) error {
		if !enabled {
			return nil
		}
		if err := h.Usable(); err != nil {
			return err
		}
		if generation != h.Binding.Generation {
			return fmt.Errorf("%w: the gate names generation %x, the journal is of %x", ErrBinding, generation[:8], h.Binding.Generation[:8])
		}
		return nil
	}, func(_ *bbolt.Tx, h *Header) error {
		h.Gate = Gate{Enabled: enabled, Generation: generation, Session: h.Session}
		if !enabled {
			h.Gate.Generation = [32]byte{}
		}
		return nil
	})
	if errors.Is(err, errNoChange) {
		return nil
	}
	return err
}

// Admit is a signing operation's admission: the epoch it signs in, or why it may not sign. It runs inside the operation's section, so a gate
// turned off concurrently either waits for the operation or refuses it.
type Admit func() (epoch uint64, err error)

// section runs one signing operation: admission, then fn, while the gate cannot change.
func (j *Journal) section(admit Admit, fn func(epoch uint64) error) error {
	j.sections.RLock()
	defer j.sections.RUnlock()
	if broken := j.latched.Load(); broken != nil {
		return *broken
	}
	h, err := j.Header()
	if err != nil {
		return err
	}
	if err := h.Usable(); err != nil {
		return err
	}
	if !h.GateOpen() {
		return ErrGateClosed
	}
	epoch, err := admit()
	if err != nil {
		return err
	}
	if epoch < h.MaxEpoch {
		return fmt.Errorf("%w: epoch %d, signed in epoch %d", ErrBelowHistory, epoch, h.MaxEpoch)
	}
	return fn(epoch)
}

// Marks are a key's high-water marks in one epoch: the highest round it voted or timed out in, and the highest QC round it holds as its
// lock, with the QC itself when it is known.
type Marks struct {
	_       struct{} `cbor:",toarray"`
	Voted   uint64
	QCRound uint64
	QC      []byte
}

func epochKey(epoch uint64) []byte { return binary.BigEndian.AppendUint64(nil, epoch) }

func readMarks(tx *bbolt.Tx, epoch uint64) (Marks, error) {
	var m Marks
	raw := tx.Bucket(bucketMarks).Get(epochKey(epoch))
	if raw == nil {
		return m, nil
	}
	if err := types.Cbor.Unmarshal(raw, &m); err != nil {
		return m, fmt.Errorf("%w: marks of epoch %d: %w", ErrCorrupt, epoch, err)
	}
	return m, nil
}

func writeMarks(tx *bbolt.Tx, epoch uint64, m Marks) error {
	raw, err := types.Cbor.Marshal(m)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketMarks).Put(epochKey(epoch), raw)
}

// Marks returns the epoch's high-water marks (zero for an epoch the key never signed in).
func (j *Journal) Marks(epoch uint64) (Marks, error) {
	var m Marks
	err := j.db.View(func(tx *bbolt.Tx) (err error) { m, err = readMarks(tx, epoch); return err })
	return m, err
}

// Raise raises the epoch's marks; a mark never goes down. qc is kept with the QC round it is the certificate of. Raising a mark never signs
// anything, so it needs no gate.
func (j *Journal) Raise(epoch, voted, qcRound uint64, qc []byte) error {
	return j.RaiseMarks(epoch, MarkRaise{Voted: voted, QCRound: qcRound, QC: qc})
}

// RaiseMarks is Raise with every part of a raise.
func (j *Journal) RaiseMarks(epoch uint64, r MarkRaise) error {
	return j.write(func(h Header) error { return h.Usable() }, func(tx *bbolt.Tx, _ *Header) error {
		m, err := readMarks(tx, epoch)
		if err != nil {
			return err
		}
		if _, err := keepRoundTC(tx, r, m.Voted); err != nil {
			return err
		}
		m.raise(r)
		return writeMarks(tx, epoch, m)
	})
}

// bucketRoundTC is made on first use: a journal without it has kept no such certificate.
var bucketRoundTC = []byte("round-tc")

// keepRoundTC keeps the certificate of r with the voted round it led to, unless the key has signed in a later round than that (voted), and
// reports whether it wrote. There is one row: the certificate names its epoch and round itself.
func keepRoundTC(tx *bbolt.Tx, r MarkRaise, voted uint64) (bool, error) {
	if len(r.TC) == 0 || r.Voted < voted {
		return false, nil
	}
	b, err := tx.CreateBucketIfNotExists(bucketRoundTC)
	if err != nil {
		return false, err
	}
	if bytes.Equal(b.Get(bucketRoundTC), r.TC) {
		return false, nil
	}
	return true, b.Put(bucketRoundTC, r.TC)
}

func readRoundTC(tx *bbolt.Tx) []byte {
	if b := tx.Bucket(bucketRoundTC); b != nil {
		return bytes.Clone(b.Get(bucketRoundTC))
	}
	return nil
}

// RoundTC is the last timeout certificate kept with a signature of the round it led to, nil if there is none.
func (j *Journal) RoundTC() (tc []byte, err error) {
	err = j.db.View(func(tx *bbolt.Tx) error {
		tc = readRoundTC(tx)
		return nil
	})
	return tc, err
}

// raise applies r to the marks and reports whether any changed.
func (m *Marks) raise(r MarkRaise) bool {
	changed := false
	if r.Voted > m.Voted {
		m.Voted, changed = r.Voted, true
	}
	if r.QCRound > m.QCRound || (r.QCRound == m.QCRound && len(m.QC) == 0 && len(r.QC) != 0) {
		m.QCRound, m.QC, changed = r.QCRound, bytes.Clone(r.QC), true
	}
	return changed
}

// DecisionKind separates a vote from a timeout at one (epoch, round); the values are those of the root store.
type DecisionKind byte

const (
	DecisionVote    DecisionKind = 1
	DecisionTimeout DecisionKind = 2
)

func decisionKey(kind DecisionKind, epoch, round uint64) []byte {
	k := append(make([]byte, 0, 17), byte(kind))
	k = binary.BigEndian.AppendUint64(k, epoch)
	return binary.BigEndian.AppendUint64(k, round)
}

func decisionValue(statement, message []byte) []byte {
	v := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(statement)+len(message)), uint32(len(statement)))
	v = append(v, statement...)
	return append(v, message...)
}

func splitDecision(v []byte) (statement, message []byte, err error) {
	if len(v) < 4 {
		return nil, nil, fmt.Errorf("%w: decision", ErrCorrupt)
	}
	n := binary.BigEndian.Uint32(v)
	if uint64(n) > uint64(len(v)-4) {
		return nil, nil, fmt.Errorf("%w: decision", ErrCorrupt)
	}
	return bytes.Clone(v[4 : 4+n]), bytes.Clone(v[4+n:]), nil
}

// SignedDecision returns the statement and the signed message recorded for (kind, epoch, round), or nils. Its result may be released, so it is
// fenced: it waits for a write in progress to finish its fence update, and an instance whose fence did not follow reads nothing.
func (j *Journal) SignedDecision(kind DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
	j.wmu.Lock()
	defer j.wmu.Unlock()
	if j.broken != nil {
		return nil, nil, j.broken
	}
	err = j.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketDecisions).Get(decisionKey(kind, epoch, round))
		if v == nil {
			return nil
		}
		statement, message, err = splitDecision(v)
		return err
	})
	return statement, message, err
}

// MarkedDecision is a retained vote or timeout at the journal's voted mark.
type MarkedDecision struct {
	Kind               DecisionKind
	Statement, Message []byte
}

// MarkedDecisions reads the mark and both exact decision keys under the same
// journal fence and Bolt snapshot. A journal-first commit may precede the
// root store's mirror, so the caller can verify these messages independently.
func (j *Journal) MarkedDecisions(epoch uint64) (marks Marks, rows []MarkedDecision, err error) {
	j.wmu.Lock()
	defer j.wmu.Unlock()
	if j.broken != nil {
		return marks, nil, j.broken
	}
	err = j.db.View(func(tx *bbolt.Tx) error {
		var err error
		marks, err = readMarks(tx, epoch)
		if err != nil {
			return err
		}
		for _, kind := range []DecisionKind{DecisionVote, DecisionTimeout} {
			key := decisionKey(kind, epoch, marks.Voted)
			if raw := tx.Bucket(bucketDecisions).Get(key); raw != nil {
				statement, message, err := splitDecision(raw)
				if err != nil || len(statement) == 0 || len(message) == 0 {
					return fmt.Errorf("%w: decision key %x", ErrCorrupt, key)
				}
				rows = append(rows, MarkedDecision{Kind: kind, Statement: statement, Message: message})
			}
		}
		return nil
	})
	return marks, rows, err
}

// RecordSignedDecision records the statement and the complete signed message for (kind, epoch, round) and raises the epoch's voted mark to
// the round, in one transaction, before the message may leave. The same statement again is a no-op; a different one is a conflict. A new
// decision below the epoch's voted mark is refused (a vote also at the mark: one vote per round; a timeout may follow a vote of its round).
// It needs the gate: a vote or timeout signed before the gate was turned off is not recorded after, so it is never released.
//
// It returns the message recorded for the statement: message when the decision is new, and the message first recorded when the same
// statement was recorded before. The two can differ in what the statement does not sign, and only the recorded one may leave the node.
func (j *Journal) RecordSignedDecision(kind DecisionKind, epoch, round uint64, statement, message []byte) (recorded []byte, err error) {
	return j.RecordSignedDecisionRaising(kind, epoch, round, statement, message)
}

// MarkRaise is a raise of an epoch's marks, as Raise makes it: a mark never goes down, and qc is kept with the QC round it is the
// certificate of. tc is the timeout certificate of the round before Voted when that round was entered by one, and is kept with Voted.
type MarkRaise struct {
	Voted, QCRound uint64
	QC, TC         []byte
}

// RecordSignedDecisionRaising is RecordSignedDecision that also applies raises of the decision's epoch marks, in order, in the same
// transaction: the decision and the marks it implies (a vote's QC round and lock certificate) become durable together, with one write and
// one fsync, before the message may leave. A transaction that does not commit leaves neither. A decision already recorded with the same
// statement still applies the raises; a different statement is a conflict and raises nothing. It needs the gate, as RecordSignedDecision,
// and returns the recorded message, as RecordSignedDecision does.
func (j *Journal) RecordSignedDecisionRaising(kind DecisionKind, epoch, round uint64, statement, message []byte, raises ...MarkRaise) (recorded []byte, err error) {
	if len(statement) == 0 || len(message) == 0 {
		return nil, errors.New("a decision needs its statement and its signed message")
	}
	err = j.write(func(h Header) error { return h.signable(epoch) }, func(tx *bbolt.Tx, h *Header) error {
		b := tx.Bucket(bucketDecisions)
		key := decisionKey(kind, epoch, round)
		m, err := readMarks(tx, epoch)
		if err != nil {
			return err
		}
		changed := false
		voted := m.Voted
		recorded = message
		if v := b.Get(key); v != nil {
			prior, priorMessage, err := splitDecision(v)
			if err != nil {
				return err
			}
			if !bytes.Equal(prior, statement) {
				return fmt.Errorf("%w: kind %d epoch %d round %d", ErrDecisionConflict, kind, epoch, round)
			}
			recorded = priorMessage
		} else {
			if round < m.Voted || (kind == DecisionVote && round == m.Voted && round != 0) {
				return fmt.Errorf("%w: kind %d epoch %d round %d, voted through round %d", ErrBelowMark, kind, epoch, round, m.Voted)
			}
			if err := b.Put(key, decisionValue(statement, message)); err != nil {
				return err
			}
			m.Voted = max(m.Voted, round)
			h.MaxEpoch = max(h.MaxEpoch, epoch)
			changed = true
		}
		for _, r := range raises {
			kept, err := keepRoundTC(tx, r, voted)
			if err != nil {
				return err
			}
			changed = m.raise(r) || kept || changed
		}
		if !changed {
			return errNoChange
		}
		return writeMarks(tx, epoch, m)
	})
	if errors.Is(err, errNoChange) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

// Proposal is the highest proposal slot the key reserved, and the hash it signed there.
type Proposal struct {
	_            struct{} `cbor:",toarray"`
	Epoch, Round uint64
	Hash         [32]byte
}

// Covers reports whether the slot (epoch, round) is at or below the reservation.
func (p Proposal) Covers(epoch, round uint64) bool {
	return p.Round != 0 && (epoch < p.Epoch || epoch == p.Epoch && round <= p.Round)
}

func readProposal(tx *bbolt.Tx) (Proposal, error) {
	var p Proposal
	raw := tx.Bucket(bucketMeta).Get(keyProposal)
	if raw == nil {
		return p, nil
	}
	if err := types.Cbor.Unmarshal(raw, &p); err != nil {
		return p, fmt.Errorf("%w: proposal reservation: %w", ErrCorrupt, err)
	}
	return p, nil
}

func writeProposal(tx *bbolt.Tx, p Proposal) error {
	raw, err := types.Cbor.Marshal(p)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketMeta).Put(keyProposal, raw)
}

// ProposalReservation returns the highest reserved proposal slot.
func (j *Journal) ProposalReservation() (Proposal, error) {
	var p Proposal
	err := j.db.View(func(tx *bbolt.Tx) (err error) { p, err = readProposal(tx); return err })
	return p, err
}

// ReserveProposal reserves a proposal slot above the recorded one, before the key is called for it. It needs the gate.
func (j *Journal) ReserveProposal(p Proposal) error {
	if p.Round == 0 {
		return errors.New("a proposal reservation needs a round")
	}
	return j.write(func(h Header) error { return h.signable(p.Epoch) }, func(tx *bbolt.Tx, h *Header) error {
		prior, err := readProposal(tx)
		if err != nil {
			return err
		}
		if prior.Covers(p.Epoch, p.Round) {
			return fmt.Errorf("%w: epoch %d round %d, reserved through epoch %d round %d", ErrProposalReserved, p.Epoch, p.Round, prior.Epoch, prior.Round)
		}
		h.MaxEpoch = max(h.MaxEpoch, p.Epoch)
		return writeProposal(tx, p)
	})
}

// RawSignature is a signature over exact bytes, recorded at the key: the session and epoch it was made in, and the signature.
type RawSignature struct {
	_         struct{} `cbor:",toarray"`
	Session   uint64
	Epoch     uint64
	Signature []byte
}

const (
	rawBytesDomain = "unicity/root-signer/bytes/1"
	rawHashDomain  = "unicity/root-signer/hash/1"
)

// RawDigest names exact bytes signed as bytes (hash false) or as a prehashed digest (hash true).
func RawDigest(data []byte, hash bool) [32]byte {
	h := sha256.New()
	if hash {
		h.Write([]byte(rawHashDomain))
	} else {
		h.Write([]byte(rawBytesDomain))
	}
	h.Write([]byte{0})
	h.Write(data)
	return [32]byte(h.Sum(nil))
}

// SignConsensus signs exact consensus bytes the caller constructed in its own signing domain (a vote, timeout, proposal or consensus
// endorsement of the root module that holds the journal). The signature is recorded before it is returned; the same bytes again get the
// recorded signature back. The caller records the semantic decision (RecordSignedDecision, ReserveProposal) under the same gate.
func (j *Journal) SignConsensus(admit Admit, data []byte, hash bool) (sig []byte, err error) {
	digest := RawDigest(data, hash)
	err = j.section(admit, func(epoch uint64) error {
		if r, ok, err := j.fencedRawRecord(digest); err != nil {
			return err
		} else if ok {
			sig = r.Signature
			return nil
		}
		if hash {
			sig, err = j.key.SignHash(data)
		} else {
			sig, err = j.key.SignBytes(data)
		}
		if err != nil {
			return err
		}
		return j.write(func(h Header) error { return h.signable(epoch) }, func(tx *bbolt.Tx, h *Header) error {
			b := tx.Bucket(bucketRaw)
			if v := b.Get(digest[:]); v != nil {
				var r RawSignature
				if err := types.Cbor.Unmarshal(v, &r); err != nil {
					return fmt.Errorf("%w: raw signature: %w", ErrCorrupt, err)
				}
				sig = r.Signature // a concurrent call recorded first: that one is the signature
				return nil
			}
			raw, err := types.Cbor.Marshal(RawSignature{Session: h.Session, Epoch: epoch, Signature: sig})
			if err != nil {
				return err
			}
			h.MaxEpoch = max(h.MaxEpoch, epoch)
			return b.Put(digest[:], raw)
		})
	})
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// beforeFencedRead, when set (by this package's tests only), runs as a raw lookup is admitted, before it waits for the writer.
var beforeFencedRead func()

// fencedRawRecord is RawRecord for a result that may be released: it waits for a write in progress to finish its fence update, and an
// instance whose fence did not follow reads nothing.
func (j *Journal) fencedRawRecord(digest [32]byte) (RawSignature, bool, error) {
	if beforeFencedRead != nil {
		beforeFencedRead()
	}
	j.wmu.Lock()
	defer j.wmu.Unlock()
	if j.broken != nil {
		return RawSignature{}, false, j.broken
	}
	return j.RawRecord(digest)
}

// RawRecord returns what the journal holds for the bytes with this digest.
func (j *Journal) RawRecord(digest [32]byte) (r RawSignature, ok bool, err error) {
	err = j.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketRaw).Get(digest[:])
		if v == nil {
			return nil
		}
		ok = true
		return types.Cbor.Unmarshal(v, &r)
	})
	return r, ok, err
}

// ViewRecord is the key's readiness decision of one handoff view: the one candidate it signed for, and the readiness it issued for each binding
// (a successor's readiness, an incumbent's support readiness).
type ViewRecord struct {
	_               struct{} `cbor:",toarray"`
	CandidateDigest [32]byte
	Readiness       []byte
	Support         []byte
}

func viewKey(intent [32]byte, view uint64) []byte {
	return binary.BigEndian.AppendUint64(append(make([]byte, 0, 40), intent[:]...), view)
}

// View returns the readiness decision recorded for (intent, view).
func (j *Journal) View(intent [32]byte, view uint64) (r ViewRecord, ok bool, err error) {
	err = j.db.View(func(tx *bbolt.Tx) error {
		v := tx.Bucket(bucketViews).Get(viewKey(intent, view))
		if v == nil {
			return nil
		}
		ok = true
		return types.Cbor.Unmarshal(v, &r)
	})
	return r, ok, err
}

// ViewIssue names one readiness the key issues: the intent and view, the one candidate of the view, and which binding.
type ViewIssue struct {
	Intent          [32]byte
	View            uint64
	CandidateDigest [32]byte
	Support         bool
}

// IssueView issues the key's readiness of one view, at most one candidate per (intent, view). build makes the encoded readiness with sign, which
// is valid only during the call; the result is recorded before it is returned. A readiness recorded for the same candidate and binding is
// returned as it was; another candidate is a conflict. The admission runs inside the operation.
func (j *Journal) IssueView(admit Admit, v ViewIssue, build func(sign func([]byte) ([]byte, error)) ([]byte, error)) (out []byte, err error) {
	key := viewKey(v.Intent, v.View)
	pick := func(r ViewRecord) []byte {
		if v.Support {
			return r.Support
		}
		return r.Readiness
	}
	err = j.section(admit, func(epoch uint64) error {
		r, ok, err := j.View(v.Intent, v.View)
		if err != nil {
			return err
		}
		if ok && r.CandidateDigest != v.CandidateDigest {
			return fmt.Errorf("%w: view %d of intent %x has candidate %x", ErrDecisionConflict, v.View, v.Intent[:8], r.CandidateDigest[:8])
		}
		if ok && len(pick(r)) != 0 {
			out = pick(r)
			return nil
		}
		var live = true
		sign := func(data []byte) ([]byte, error) {
			if !live {
				return nil, errors.New("the readiness signer is valid only while the readiness is built")
			}
			return j.key.SignBytes(data)
		}
		built, err := build(sign)
		live = false
		if err != nil {
			return err
		}
		if len(built) == 0 {
			return errors.New("an empty readiness")
		}
		return j.write(func(h Header) error { return h.signable(epoch) }, func(tx *bbolt.Tx, h *Header) error {
			b := tx.Bucket(bucketViews)
			var cur ViewRecord
			if raw := b.Get(key); raw != nil {
				if err := types.Cbor.Unmarshal(raw, &cur); err != nil {
					return fmt.Errorf("%w: view record: %w", ErrCorrupt, err)
				}
				if cur.CandidateDigest != v.CandidateDigest {
					return fmt.Errorf("%w: view %d of intent %x", ErrDecisionConflict, v.View, v.Intent[:8])
				}
				if len(pick(cur)) != 0 {
					out = pick(cur)
					return nil
				}
			}
			cur.CandidateDigest = v.CandidateDigest
			if v.Support {
				cur.Support = built
			} else {
				cur.Readiness = built
			}
			raw, err := types.Cbor.Marshal(cur)
			if err != nil {
				return err
			}
			out = built
			h.MaxEpoch = max(h.MaxEpoch, epoch)
			return b.Put(key, raw)
		})
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// AssemblyRecord is the key's one assembly of a handoff view as its assembler.
type AssemblyRecord struct {
	_               struct{} `cbor:",toarray"`
	CandidateDigest [32]byte
	Signature       []byte
}

// IssueAssembly signs the assembly bytes msg of (intent, slot) over the candidate digest, at most one candidate per slot; the same candidate
// again gets the recorded signature back.
func (j *Journal) IssueAssembly(admit Admit, intent [32]byte, slot uint64, cd [32]byte, msg []byte) (sig []byte, err error) {
	key := viewKey(intent, slot)
	err = j.section(admit, func(epoch uint64) error {
		var cur AssemblyRecord
		var ok bool
		if err := j.db.View(func(tx *bbolt.Tx) error {
			raw := tx.Bucket(bucketAssemblies).Get(key)
			if raw == nil {
				return nil
			}
			ok = true
			return types.Cbor.Unmarshal(raw, &cur)
		}); err != nil {
			return err
		}
		if ok {
			if cur.CandidateDigest != cd {
				return fmt.Errorf("%w: the assembly of view %d of intent %x", ErrDecisionConflict, slot, intent[:8])
			}
			sig = cur.Signature
			return nil
		}
		if sig, err = j.key.SignBytes(msg); err != nil {
			return err
		}
		return j.write(func(h Header) error { return h.signable(epoch) }, func(tx *bbolt.Tx, h *Header) error {
			b := tx.Bucket(bucketAssemblies)
			if raw := b.Get(key); raw != nil {
				return fmt.Errorf("%w: a concurrent assembly of view %d", ErrDecisionConflict, slot)
			}
			raw, err := types.Cbor.Marshal(AssemblyRecord{CandidateDigest: cd, Signature: sig})
			if err != nil {
				return err
			}
			h.MaxEpoch = max(h.MaxEpoch, epoch)
			return b.Put(key, raw)
		})
	})
	if err != nil {
		return nil, err
	}
	return sig, nil
}

// SignStatement signs a deterministic statement that has no slot to conflict in (a support commitment, a possession-miss statement): it is
// gated like every signature and recorded as raw bytes.
func (j *Journal) SignStatement(admit Admit, data []byte) ([]byte, error) {
	return j.SignConsensus(admit, data, false)
}

// FirstUse is the operator's statement for a first-use key and the newest epoch of the generation's verified history it was checked at.
type FirstUse struct {
	Statement []byte
	Epoch     uint64
}

const firstUseDomain = "unicity/signer-first-use/1"

// CreateFirstUse generates a fresh consensus key inside the home's fence and creates its journal. The fence must be initialized and hold no
// key: the key exists nowhere else, so no instance can have signed with it. The returned journal is open; its public key is the one to enroll.
// The caller checked that no roster of the generation's verified history through ev.Epoch names the key (it cannot: the key is new).
func CreateFirstUse(dir string, b Binding, ev FirstUse) (*Journal, error) {
	if len(ev.Statement) == 0 || ev.Epoch == 0 {
		return nil, errors.New("first-use custody needs the operator's statement and the verified epoch it was checked at")
	}
	key, err := abcrypto.NewInMemorySecp256K1Signer()
	if err != nil {
		return nil, err
	}
	priv, err := key.MarshalPrivateKey()
	if err != nil {
		return nil, err
	}
	pub, err := publicKey(key)
	if err != nil {
		return nil, err
	}
	b.Key = pub
	if err := b.valid(); err != nil {
		return nil, err
	}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	e := sha256.New()
	for _, part := range [][]byte{[]byte(firstUseDomain), id[:], pub, ev.Statement} {
		e.Write(binary.BigEndian.AppendUint32(nil, uint32(len(part))))
		e.Write(part)
	}
	h := Header{Version: formatVersion, ID: id, Seq: 1, Binding: b, Mode: ModeFirstUse, Evidence: [32]byte(e.Sum(nil)), AdmittedEpoch: ev.Epoch,
		State: StateActive}
	if err := install(dir, h, priv, nil, nil); err != nil {
		return nil, err
	}
	return Open(dir, b)
}

// install creates a journal with header h (its Home is set here) and the records populate writes, and gives the fence the key, the journal's
// identity and position, and the consumed transfer nonce. The journal is written aside, the fence takes it, and then it is moved into place:
// an interruption before the fence update leaves no custody, one after it is completed by the next open.
func install(dir string, h Header, priv []byte, nonce *[32]byte, populate func(tx *bbolt.Tx) error) error {
	f, err := openFence(dir)
	if err != nil {
		return err
	}
	defer f.close()
	r, err := f.read()
	if err != nil {
		return err
	}
	if r.State == FenceHolding {
		return fmt.Errorf("%w: the key fence holds a key", ErrExists)
	}
	if nonce != nil && r.consumed(*nonce) {
		return ErrConsumed
	}
	if h.Home, err = r.home(); err != nil {
		return err
	}
	path := journalPath(dir)
	if _, err := os.Stat(path); err == nil {
		// only the journal this fence transferred out may be replaced: its records left with the package
		old, err := readHeaderAt(path)
		if err != nil {
			return err
		}
		if r.State != FenceTransferredOut || old.ID != r.JournalID || old.State != StateTransferred {
			return fmt.Errorf("%w: %s", ErrExists, path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	tmp := path + ".install"
	_ = os.Remove(tmp)
	db, err := bbolt.Open(tmp, 0o600, &bbolt.Options{Timeout: lockTimeout})
	if err != nil {
		return err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if err := createBuckets(tx); err != nil {
			return err
		}
		if populate != nil {
			if err := populate(tx); err != nil {
				return err
			}
		}
		return writeHeader(tx, h)
	})
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := syncFile(tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := f.update(func(r *fenceRecord) error {
		r.State, r.Key, r.Pub, r.JournalID, r.Seq = FenceHolding, bytes.Clone(priv), bytes.Clone(h.Binding.Key), h.ID, h.Seq
		r.Outgoing, r.OutgoingTo = nil, [32]byte{}
		if nonce != nil {
			r.Consumed = append(r.Consumed, *nonce)
		}
		// any install ends a prepared import: the one-time receiving key opened its package, or the home took a first-use key, and a
		// package sealed to it must not open here after a later transfer out
		clear(r.Pending)
		r.Pending = nil
		return nil
	}); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return completeInstall(dir, h.ID)
}

// completeInstall moves a journal written aside into place when the fence already pins it (an install interrupted after the fence update).
func completeInstall(dir string, id [16]byte) error {
	tmp := journalPath(dir) + ".install"
	if _, err := os.Stat(tmp); err != nil {
		return nil
	}
	h, err := readHeaderAt(tmp)
	if err != nil || h.ID != id {
		return os.Remove(tmp) // an install the fence never took
	}
	if err := os.Rename(tmp, journalPath(dir)); err != nil {
		return err
	}
	return syncDir(dir)
}

func readHeaderAt(path string) (Header, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: lockTimeout, ReadOnly: true})
	if errors.Is(err, bbolt.ErrTimeout) {
		return Header{}, fmt.Errorf("%w: %s", ErrLocked, path)
	}
	if err != nil {
		return Header{}, err
	}
	defer db.Close()
	var h Header
	err = db.View(func(tx *bbolt.Tx) (err error) { h, err = readAnyHeader(tx); return err })
	if err == nil && h.Version != formatVersion && h.Version != formatVersionNoEnrollments {
		err = fmt.Errorf("%w: format version %d", ErrCorrupt, h.Version) // a format-2 journal is read as it is, and upgraded when opened
	}
	return h, err
}

// DecisionDigest is one recorded decision as the qualification compares them: the slot and the digest of the statement.
type DecisionDigest struct {
	Kind      DecisionKind `json:"kind"`
	Epoch     uint64       `json:"epoch"`
	Round     uint64       `json:"round"`
	Statement string       `json:"statement"` // hex SHA-256 of the recorded statement
}

// ReadDecisions lists every recorded decision of a home's journal without opening custody (it fails while a root holds it).
func ReadDecisions(dir string) ([]DecisionDigest, error) {
	path := journalPath(dir)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w at %s", ErrNoJournal, dir)
		}
		return nil, err
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: lockTimeout, ReadOnly: true})
	if errors.Is(err, bbolt.ErrTimeout) {
		return nil, fmt.Errorf("%w: %s", ErrLocked, path)
	}
	if err != nil {
		return nil, err
	}
	defer db.Close()
	var out []DecisionDigest
	err = db.View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketDecisions)
		if b == nil {
			return fmt.Errorf("%w: no decisions bucket", ErrCorrupt)
		}
		return b.ForEach(func(k, v []byte) error {
			if len(k) != 17 {
				return fmt.Errorf("%w: decision key", ErrCorrupt)
			}
			statement, _, err := splitDecision(v)
			if err != nil {
				return err
			}
			d := sha256.Sum256(statement)
			out = append(out, DecisionDigest{Kind: DecisionKind(k[0]), Epoch: binary.BigEndian.Uint64(k[1:9]), Round: binary.BigEndian.Uint64(k[9:17]),
				Statement: fmt.Sprintf("%x", d)})
			return nil
		})
	})
	return out, err
}

// ReadHeader reads a home's journal header without opening custody (it fails while a root holds it).
func ReadHeader(dir string) (Header, error) {
	path := journalPath(dir)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Header{}, fmt.Errorf("%w at %s", ErrNoJournal, dir)
		}
		return Header{}, err
	}
	return readHeaderAt(path)
}

func syncFile(path string) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
