// Package signerjournal holds a root validator's signing custody outside the replaceable root store.
//
// A root started from a checkpoint replaces its root store with one built from the boundary. The chain can tell that root which roster it
// is in and which QCs exist, but not what its own key already signed: a vote sent to one leader, a proposal slot reserved just before a crash,
// or a timeout that never formed a certificate leave no trace on chain. The journal is that memory. It is a separate file, bound to one
// deployment, one node identity, one consensus key and one root home, and it is the only place from which a checkpoint-started root may sign.
//
// Custody is exclusive by construction, not by a checksum:
//   - a journal is opened by one process at a time (the file lock), and every open advances its session generation durably;
//   - a journal leaves a host only by TransferOut, which fences it first (it signs nothing afterwards) and names the one home that may
//     import it; Import refuses a journal that was not fenced that way, so a copied live journal, a backup or a journal whose old host
//     is unreachable is never enough;
//   - every signature is reserved before the key is called and recorded before it is released; a reservation whose signature was
//     never recorded stays consumed.
//
// A journal that detects an inconsistency latches a fault and signs nothing more; only the operator replaces it.
package signerjournal

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

// FileName is the journal's file name in a root home.
const FileName = "signer-journal.db"

// formatVersion is the journal's on-disk format.
const formatVersion = 1

// lockTimeout bounds the wait for the file lock: a journal held by another process is refused, not waited for.
const lockTimeout = time.Second

var (
	bucketMeta      = []byte("meta")
	bucketMarks     = []byte("marks")
	bucketDecisions = []byte("decisions")
	bucketRaw       = []byte("raw")
	keyHeader       = []byte("header")
	keyProposal     = []byte("proposal")
)

var (
	// ErrNoJournal is returned when a home holds no journal: the root follows and signs nothing.
	ErrNoJournal = errors.New("no signer journal")
	// ErrExists refuses to create or import over an existing journal: a journal is never overwritten.
	ErrExists = errors.New("a signer journal already exists at the path")
	// ErrLocked is returned when another process holds the journal.
	ErrLocked = errors.New("the signer journal is held by another process")
	// ErrBinding is returned for a journal of another deployment, identity, key or home.
	ErrBinding = errors.New("the signer journal is bound to another deployment, identity, key or home")
	// ErrTransferred is returned by every signing path of a journal that was transferred out.
	ErrTransferred = errors.New("the signer journal was transferred out: this instance signs nothing")
	// ErrFaulted is returned by every signing path of a journal that latched a fault.
	ErrFaulted = errors.New("the signer journal latched a fault: this instance signs nothing")
	// ErrNotATransfer is returned by Import for a journal that was not fenced by TransferOut: a copy of a live journal or a backup.
	ErrNotATransfer = errors.New("the journal is not a transfer package: a copied or backed-up journal is not custody")
	// ErrTransferDestination is returned by Import for a package that names another home, and by TransferOut for a second destination.
	ErrTransferDestination = errors.New("the transfer package names another destination home")
	// ErrAmbiguousReservation is returned for bytes reserved for signing whose signature was never recorded: the reservation stays
	// consumed, because the signature may have left the process.
	ErrAmbiguousReservation = errors.New("an earlier reservation of these bytes has no recorded signature: it stays consumed")
	// ErrDecisionConflict is returned for a different statement at a (kind, epoch, round) that already has one.
	ErrDecisionConflict = errors.New("conflicting signing decision already recorded in the signer journal")
	// ErrBelowMark is returned for a decision at or below the epoch's recorded high-water mark.
	ErrBelowMark = errors.New("the decision is at or below the signer journal's high-water mark")
	// ErrProposalReserved is returned for a proposal slot at or below the reserved one.
	ErrProposalReserved = errors.New("proposal slot is at or below the signer journal's reservation")
	// ErrCorrupt is returned for a journal whose records cannot be read.
	ErrCorrupt = errors.New("the signer journal is corrupt")
)

// Binding is what a journal belongs to: one deployment (network and the generation's UTB genesis entry), one root identity and its
// consensus key. A journal of any other binding is refused.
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
	// ModeFirstUse is a key that was in no installed roster when its journal was created.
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

// Transfer is the fence a TransferOut writes: the session that was fenced, the one home that may import the journal, and a nonce that
// names this transfer.
type Transfer struct {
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
	Binding Binding
	Home    [32]byte
	Mode    Mode
	// Evidence is the digest of what established custody: the operator's first-use statement, or the imported transfer package.
	Evidence [32]byte
	// AdmittedEpoch is, for a first-use key, the newest installed epoch whose roster did not name the key when the journal was created:
	// the key signs only in a later epoch. For a returning key it is the epoch of the transferred signing state.
	AdmittedEpoch uint64
	// Session is the fence generation: advanced durably by every open, and past the transferred session by an import.
	Session uint64
	State   State
	Fault   string `json:",omitempty"`
	// Transfer is set when the journal was fenced for transfer; ImportedFrom names the transfer this journal was imported from.
	Transfer     *Transfer `json:",omitempty"`
	ImportedFrom *Transfer `json:",omitempty"`
	Gate         Gate
}

// Journal is an open signer journal. It is safe for concurrent use.
type Journal struct {
	db   *bbolt.DB
	path string
}

// Path is the journal's file.
func (j *Journal) Path() string { return j.path }

// Close releases the journal and its file lock.
func (j *Journal) Close() error { return j.db.Close() }

func openBolt(path string, create bool) (*bbolt.DB, error) {
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) && !create {
			return nil, fmt.Errorf("%w at %s", ErrNoJournal, path)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if create {
		return nil, fmt.Errorf("%w: %s", ErrExists, path)
	}
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: lockTimeout})
	if errors.Is(err, bbolt.ErrTimeout) {
		return nil, fmt.Errorf("%w: %s", ErrLocked, path)
	}
	return db, err
}

func readHeader(tx *bbolt.Tx) (Header, error) {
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
	if h.Version != formatVersion {
		return h, fmt.Errorf("%w: format version %d", ErrCorrupt, h.Version)
	}
	return h, nil
}

func writeHeader(tx *bbolt.Tx, h Header) error {
	raw, err := types.Cbor.Marshal(h)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketMeta).Put(keyHeader, raw)
}

func initBuckets(tx *bbolt.Tx) error {
	for _, b := range [][]byte{bucketMeta, bucketMarks, bucketDecisions, bucketRaw} {
		if _, err := tx.CreateBucketIfNotExists(b); err != nil {
			return err
		}
	}
	return nil
}

// FirstUse is the operator's evidence for a first-use key: a statement that the key was newly generated, is held exclusively and was never
// enabled for voting, and the newest installed epoch whose verified roster does not name the key (the caller checked every roster up to it).
type FirstUse struct {
	Statement []byte
	Epoch     uint64
}

// CreateFirstUse creates the journal of a first-use key. It refuses an existing file: a journal is never re-initialized, since a key whose
// journal was lost may already have signed.
func CreateFirstUse(path string, b Binding, home [32]byte, ev FirstUse) (*Journal, error) {
	if err := b.valid(); err != nil {
		return nil, err
	}
	if home == ([32]byte{}) {
		return nil, fmt.Errorf("%w: no home identity", ErrBinding)
	}
	if len(ev.Statement) == 0 || ev.Epoch == 0 {
		return nil, errors.New("first-use custody needs the operator's statement and the verified epoch it was checked at")
	}
	db, err := openBolt(path, true)
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if err := initBuckets(tx); err != nil {
			return err
		}
		return writeHeader(tx, Header{Version: formatVersion, Binding: b, Home: home, Mode: ModeFirstUse,
			Evidence: sha256.Sum256(ev.Statement), AdmittedEpoch: ev.Epoch, Session: 1, State: StateActive})
	})
	if err != nil {
		_ = db.Close()
		_ = os.Remove(path)
		return nil, err
	}
	return &Journal{db: db, path: path}, nil
}

// Open opens the journal of a home for signing: the binding and the home must match, the journal must be active, and the session
// generation is advanced durably before anything is signed.
func Open(path string, b Binding, home [32]byte) (*Journal, error) {
	db, err := openBolt(path, false)
	if err != nil {
		return nil, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		if !h.Binding.Equal(b) || h.Home != home {
			return ErrBinding
		}
		if err := h.Usable(); err != nil {
			return err
		}
		h.Session++
		return writeHeader(tx, h)
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Journal{db: db, path: path}, nil
}

// ReadHeader reads a journal's header without opening it for signing (it still takes the file lock, so it fails while a root holds it).
func ReadHeader(path string) (Header, error) {
	db, err := openBolt(path, false)
	if err != nil {
		return Header{}, err
	}
	defer db.Close()
	var h Header
	err = db.View(func(tx *bbolt.Tx) (err error) { h, err = readHeader(tx); return err })
	return h, err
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

// Header returns the current custody record.
func (j *Journal) Header() (Header, error) {
	var h Header
	err := j.db.View(func(tx *bbolt.Tx) (err error) { h, err = readHeader(tx); return err })
	return h, err
}

// Usable reports whether the journal may sign: it is active, neither transferred nor faulted.
func (j *Journal) Usable() error {
	h, err := j.Header()
	if err != nil {
		return err
	}
	return h.Usable()
}

// update runs fn in one transaction on an active journal.
func (j *Journal) update(fn func(tx *bbolt.Tx, h *Header) error) error {
	return j.db.Update(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		if err := h.Usable(); err != nil {
			return err
		}
		return fn(tx, &h)
	})
}

// Fault latches the journal: it signs nothing more, in this process or after a restart. A journal already faulted keeps its first cause.
func (j *Journal) Fault(cause string) error {
	return j.db.Update(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		if h.State != StateActive {
			return nil
		}
		h.State, h.Fault = StateFaulted, cause
		return writeHeader(tx, h)
	})
}

// SetGate turns the checkpoint-voting gate on for the journal's own generation, or off. Turning it on for another generation is refused;
// turning it off is always possible and keeps every record.
func (j *Journal) SetGate(enabled bool, generation [32]byte) error {
	return j.db.Update(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		if enabled {
			if err := h.Usable(); err != nil {
				return err
			}
			if generation != h.Binding.Generation {
				return fmt.Errorf("%w: the gate names generation %x, the journal is of %x", ErrBinding, generation[:8], h.Binding.Generation[:8])
			}
		}
		h.Gate = Gate{Enabled: enabled, Generation: generation, Session: h.Session}
		if !enabled {
			h.Gate.Generation = [32]byte{}
		}
		return writeHeader(tx, h)
	})
}

// GateOpen reports whether the gate is on for the journal's generation.
func (h Header) GateOpen() bool {
	return h.Gate.Enabled && h.Gate.Generation == h.Binding.Generation
}

// Marks are a key's high-water marks in one epoch: the highest round it voted or timed out in, and the highest QC round it holds as its
// lock, with the QC itself when it is known.
type Marks struct {
	Voted   uint64
	QCRound uint64
	QC      []byte `json:",omitempty"`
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

// LatestMarks returns the newest epoch the journal has marks for, and its marks.
func (j *Journal) LatestMarks() (epoch uint64, m Marks, err error) {
	err = j.db.View(func(tx *bbolt.Tx) error {
		k, v := tx.Bucket(bucketMarks).Cursor().Last()
		if k == nil {
			return nil
		}
		if len(k) != 8 {
			return fmt.Errorf("%w: marks key", ErrCorrupt)
		}
		epoch = binary.BigEndian.Uint64(k)
		if err := types.Cbor.Unmarshal(v, &m); err != nil {
			return fmt.Errorf("%w: marks of epoch %d: %w", ErrCorrupt, epoch, err)
		}
		return nil
	})
	return epoch, m, err
}

// Raise raises the epoch's marks; a mark never goes down. qc is kept with the QC round it is the certificate of.
func (j *Journal) Raise(epoch, voted, qcRound uint64, qc []byte) error {
	return j.update(func(tx *bbolt.Tx, _ *Header) error {
		m, err := readMarks(tx, epoch)
		if err != nil {
			return err
		}
		m.Voted = max(m.Voted, voted)
		if qcRound > m.QCRound {
			m.QCRound, m.QC = qcRound, bytes.Clone(qc)
		}
		return writeMarks(tx, epoch, m)
	})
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

// SignedDecision returns the statement and the signed message recorded for (kind, epoch, round), or nils.
func (j *Journal) SignedDecision(kind DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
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

// RecordSignedDecision records the statement and the complete signed message for (kind, epoch, round) and raises the epoch's voted mark to
// the round, in one transaction, before the message may leave. The same statement again is a no-op; a different one is a conflict. A new
// decision below the epoch's voted mark is refused (a vote also at the mark: one vote per round; a timeout may follow a vote of its round).
func (j *Journal) RecordSignedDecision(kind DecisionKind, epoch, round uint64, statement, message []byte) error {
	if len(statement) == 0 || len(message) == 0 {
		return errors.New("a decision needs its statement and its signed message")
	}
	return j.update(func(tx *bbolt.Tx, _ *Header) error {
		b := tx.Bucket(bucketDecisions)
		key := decisionKey(kind, epoch, round)
		if v := b.Get(key); v != nil {
			recorded, _, err := splitDecision(v)
			if err != nil {
				return err
			}
			if !bytes.Equal(recorded, statement) {
				return fmt.Errorf("%w: kind %d epoch %d round %d", ErrDecisionConflict, kind, epoch, round)
			}
			return nil
		}
		m, err := readMarks(tx, epoch)
		if err != nil {
			return err
		}
		if round < m.Voted || (kind == DecisionVote && round == m.Voted && round != 0) {
			return fmt.Errorf("%w: kind %d epoch %d round %d, voted through round %d", ErrBelowMark, kind, epoch, round, m.Voted)
		}
		if err := b.Put(key, decisionValue(statement, message)); err != nil {
			return err
		}
		m.Voted = max(m.Voted, round)
		return writeMarks(tx, epoch, m)
	})
}

// Proposal is the highest proposal slot the key reserved, and the hash it signed there.
type Proposal struct {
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

// ProposalReservation returns the highest reserved proposal slot.
func (j *Journal) ProposalReservation() (Proposal, error) {
	var p Proposal
	err := j.db.View(func(tx *bbolt.Tx) (err error) { p, err = readProposal(tx); return err })
	return p, err
}

// ReserveProposal reserves a proposal slot above the recorded one, before the key is called for it.
func (j *Journal) ReserveProposal(p Proposal) error {
	if p.Round == 0 {
		return errors.New("a proposal reservation needs a round")
	}
	return j.update(func(tx *bbolt.Tx, _ *Header) error {
		prior, err := readProposal(tx)
		if err != nil {
			return err
		}
		if prior.Covers(p.Epoch, p.Round) {
			return fmt.Errorf("%w: epoch %d round %d, reserved through epoch %d round %d", ErrProposalReserved, p.Epoch, p.Round, prior.Epoch, prior.Round)
		}
		raw, err := types.Cbor.Marshal(p)
		if err != nil {
			return err
		}
		return tx.Bucket(bucketMeta).Put(keyProposal, raw)
	})
}

// RawSignature is a signature over exact bytes, recorded at the key: the session and epoch it was made in, and the signature (empty while
// only reserved).
type RawSignature struct {
	Session   uint64
	Epoch     uint64
	Signature []byte `json:",omitempty"`
}

// ReserveRaw reserves exact bytes (named by their digest) for signing, before the key is called. It returns the recorded signature when the
// same bytes were signed and recorded before, which the caller releases instead of signing again; it refuses bytes whose earlier reservation
// has no recorded signature.
func (j *Journal) ReserveRaw(digest [32]byte, epoch uint64) (recorded []byte, err error) {
	err = j.update(func(tx *bbolt.Tx, h *Header) error {
		b := tx.Bucket(bucketRaw)
		if v := b.Get(digest[:]); v != nil {
			var r RawSignature
			if err := types.Cbor.Unmarshal(v, &r); err != nil {
				return fmt.Errorf("%w: raw signature: %w", ErrCorrupt, err)
			}
			if len(r.Signature) == 0 {
				return fmt.Errorf("%w: reserved in session %d", ErrAmbiguousReservation, r.Session)
			}
			recorded = r.Signature
			return nil
		}
		raw, err := types.Cbor.Marshal(RawSignature{Session: h.Session, Epoch: epoch})
		if err != nil {
			return err
		}
		return b.Put(digest[:], raw)
	})
	return recorded, err
}

// RecordRaw records the signature of reserved bytes before it is released.
func (j *Journal) RecordRaw(digest [32]byte, signature []byte) error {
	if len(signature) == 0 {
		return errors.New("an empty signature cannot be recorded")
	}
	return j.update(func(tx *bbolt.Tx, h *Header) error {
		b := tx.Bucket(bucketRaw)
		v := b.Get(digest[:])
		if v == nil {
			return fmt.Errorf("%w: a signature for bytes that were not reserved", ErrCorrupt)
		}
		var r RawSignature
		if err := types.Cbor.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("%w: raw signature: %w", ErrCorrupt, err)
		}
		if len(r.Signature) != 0 {
			if bytes.Equal(r.Signature, signature) {
				return nil
			}
			return fmt.Errorf("%w: a second signature for recorded bytes", ErrDecisionConflict)
		}
		if r.Session != h.Session {
			return fmt.Errorf("%w: reserved in session %d, recording in %d", ErrAmbiguousReservation, r.Session, h.Session)
		}
		r.Signature = bytes.Clone(signature)
		raw, err := types.Cbor.Marshal(r)
		if err != nil {
			return err
		}
		return b.Put(digest[:], raw)
	})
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

// SigningState is a key's authoritative signing state as a root store holds it: the epoch of its safety record and the marks there, the
// proposal reservation and every recorded decision. It is what an export from a root store carries into a journal.
type SigningState struct {
	Epoch     uint64
	Marks     Marks
	Proposal  Proposal
	Decisions []Decision
}

// Decision is one recorded signing decision.
type Decision struct {
	Kind         DecisionKind
	Epoch, Round uint64
	Statement    []byte
	Message      []byte
}

// TransferOut fences the journal for transfer to one destination home and writes the transfer package to w. After the fence is durable the
// journal signs nothing. An interrupted transfer is resumed by calling TransferOut again with the same destination, which writes the same
// fenced journal again; a different destination is refused, since the first package may already have been delivered.
func (j *Journal) TransferOut(destination [32]byte, w io.Writer) (Transfer, error) {
	if destination == ([32]byte{}) {
		return Transfer{}, fmt.Errorf("%w: no destination home", ErrTransferDestination)
	}
	var t Transfer
	err := j.db.Update(func(tx *bbolt.Tx) error {
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		switch h.State {
		case StateTransferred:
			if h.Transfer == nil || h.Transfer.Destination != destination {
				return ErrTransferDestination
			}
			t = *h.Transfer
			return nil
		case StateActive:
		default:
			return h.Usable()
		}
		if h.Home == destination {
			return fmt.Errorf("%w: the destination is this journal's own home", ErrTransferDestination)
		}
		t = Transfer{Session: h.Session, Destination: destination}
		if _, err := rand.Read(t.Nonce[:]); err != nil {
			return err
		}
		h.State, h.Transfer = StateTransferred, &t
		h.Gate = Gate{}
		return writeHeader(tx, h)
	})
	if err != nil {
		return Transfer{}, err
	}
	// The fence is committed: the package is the fenced journal itself.
	err = j.db.View(func(tx *bbolt.Tx) error {
		_, err := tx.WriteTo(w)
		return err
	})
	return t, err
}

// BuildTransfer writes, at path, a transfer package for a key whose signing state a root store held: a fenced journal naming the
// destination home, holding the state's marks, proposal reservation and decisions. The caller fenced the root store first.
func BuildTransfer(path string, b Binding, sourceHome [32]byte, st SigningState, destination [32]byte) (Transfer, error) {
	if err := b.valid(); err != nil {
		return Transfer{}, err
	}
	if destination == ([32]byte{}) || destination == sourceHome {
		return Transfer{}, fmt.Errorf("%w: no distinct destination home", ErrTransferDestination)
	}
	db, err := openBolt(path, true)
	if err != nil {
		return Transfer{}, err
	}
	defer db.Close()
	t := Transfer{Session: 1, Destination: destination}
	if _, err := rand.Read(t.Nonce[:]); err != nil {
		return Transfer{}, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if err := initBuckets(tx); err != nil {
			return err
		}
		if st.Epoch != 0 {
			if err := writeMarks(tx, st.Epoch, st.Marks); err != nil {
				return err
			}
		}
		if st.Proposal.Round != 0 {
			raw, err := types.Cbor.Marshal(st.Proposal)
			if err != nil {
				return err
			}
			if err := tx.Bucket(bucketMeta).Put(keyProposal, raw); err != nil {
				return err
			}
		}
		for _, d := range st.Decisions {
			if len(d.Statement) == 0 || len(d.Message) == 0 {
				return fmt.Errorf("%w: an empty decision at epoch %d round %d", ErrCorrupt, d.Epoch, d.Round)
			}
			if err := tx.Bucket(bucketDecisions).Put(decisionKey(d.Kind, d.Epoch, d.Round), decisionValue(d.Statement, d.Message)); err != nil {
				return err
			}
			m, err := readMarks(tx, d.Epoch)
			if err != nil {
				return err
			}
			if d.Round > m.Voted {
				m.Voted = d.Round
				if err := writeMarks(tx, d.Epoch, m); err != nil {
					return err
				}
			}
		}
		return writeHeader(tx, Header{Version: formatVersion, Binding: b, Home: sourceHome, Mode: ModeReturning, AdmittedEpoch: st.Epoch,
			Session: 1, State: StateTransferred, Transfer: &t})
	})
	if err != nil {
		_ = os.Remove(path)
		return Transfer{}, err
	}
	return t, nil
}

// Import installs a transfer package as the journal of home at path. The package must be a fenced journal of the same binding that names
// this home; a copied live journal or a backup is refused. The imported journal continues past the transferred session. An interrupted
// import leaves no journal at path and is repeated with the same package.
func Import(pkg, path string, b Binding, home [32]byte) (*Journal, error) {
	if _, err := os.Stat(path); err == nil {
		return nil, fmt.Errorf("%w: %s", ErrExists, path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	data, err := os.ReadFile(pkg)
	if err != nil {
		return nil, err
	}
	tmp := path + ".import"
	_ = os.Remove(tmp)
	if err := writeSynced(tmp, data); err != nil {
		return nil, err
	}
	db, err := bbolt.Open(tmp, 0o600, &bbolt.Options{Timeout: lockTimeout})
	if err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("%w: the package is not a journal: %w", ErrNotATransfer, err)
	}
	digest := sha256.Sum256(data)
	err = db.Update(func(tx *bbolt.Tx) error {
		if tx.Bucket(bucketMeta) == nil {
			return fmt.Errorf("%w: the package is not a journal", ErrNotATransfer)
		}
		if err := initBuckets(tx); err != nil {
			return err
		}
		h, err := readHeader(tx)
		if err != nil {
			return err
		}
		if !h.Binding.Equal(b) {
			return ErrBinding
		}
		if h.State != StateTransferred || h.Transfer == nil {
			return fmt.Errorf("%w: its state is %s", ErrNotATransfer, h.State)
		}
		if h.Transfer.Destination != home {
			return ErrTransferDestination
		}
		from := *h.Transfer
		h.State, h.Transfer, h.ImportedFrom = StateActive, nil, &from
		h.Home, h.Mode, h.Evidence = home, ModeReturning, digest
		h.Session = from.Session + 1
		h.Gate = Gate{}
		h.Fault = ""
		return writeHeader(tx, h)
	})
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return nil, err
	}
	return Open(path, b, home)
}

func writeSynced(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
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

// ExportTransfer opens the journal of a home for transfer and runs TransferOut: an active journal is fenced, and a journal already fenced for
// the same destination (an interrupted export) is written again. The binding and the home must match.
func ExportTransfer(path string, b Binding, home, destination [32]byte, w io.Writer) (Transfer, error) {
	db, err := openBolt(path, false)
	if err != nil {
		return Transfer{}, err
	}
	defer db.Close()
	var h Header
	if err := db.View(func(tx *bbolt.Tx) (err error) { h, err = readHeader(tx); return err }); err != nil {
		return Transfer{}, err
	}
	if !h.Binding.Equal(b) || h.Home != home {
		return Transfer{}, ErrBinding
	}
	return (&Journal{db: db, path: path}).TransferOut(destination, w)
}
