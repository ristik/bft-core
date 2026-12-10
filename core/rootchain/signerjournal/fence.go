package signerjournal

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"
)

// The key fence is the home's custody of the consensus key. It is a file of its own beside the journal and the only place the private key is
// kept: the root's keys.json carries no consensus key in a custody home. It holds
//   - the home's receiving key, whose public half is the home identity a transfer package is sealed to;
//   - the consensus key while the home holds custody, and nothing of it after the key was transferred out;
//   - the identity and write position (Seq) of the one journal it holds custody with. Every journal write advances the journal's Seq and then
//     the fence's, so a journal file restored from a backup, or a fence restored without its journal, no longer matches and is refused;
//   - the nonces of every transfer this home imported, so one package is consumed once.
//
// The fence is opened under its file lock together with the journal's, by one process.

// FenceFile is the key fence's file name in a root home.
const FenceFile = "signer-key.db"

var (
	bucketFence = []byte("fence")
	keyFence    = []byte("state")
)

// fenceVersion is the fence's on-disk format.
const fenceVersion = 1

// FenceState is the fence's custody state.
type FenceState uint8

const (
	// FenceEmpty is an initialized home that holds no key: it can receive a transfer or create a first-use key.
	FenceEmpty FenceState = 1
	// FenceHolding holds the consensus key and the journal it signs with.
	FenceHolding FenceState = 2
	// FenceTransferredOut held the key and sealed it to another home; the key is erased.
	FenceTransferredOut FenceState = 3
)

func (s FenceState) String() string {
	switch s {
	case FenceEmpty:
		return "empty"
	case FenceHolding:
		return "holding"
	case FenceTransferredOut:
		return "transferred-out"
	}
	return "unknown"
}

var (
	// ErrNoFence is returned for a home without a key fence (`root-node signer-custody home-id` creates it).
	ErrNoFence = errors.New("the home has no signer key fence")
	// ErrRolledBack is returned when the journal and the fence disagree on the journal's identity or write position: one of them was restored
	// from a copy or a backup. Nothing is signed from either.
	ErrRolledBack = errors.New("the signer journal does not match the key fence: one of them was restored from a copy")
	// ErrFenceState is returned for an operation the fence's state does not allow.
	ErrFenceState = errors.New("the key fence is not in a state that allows this")
	// ErrConsumed is returned for a transfer package this home imported before.
	ErrConsumed = errors.New("this transfer package was already imported by this home")
)

type fenceRecord struct {
	_         struct{} `cbor:",toarray"`
	Version   uint32
	State     FenceState
	Receive   []byte // X25519 private key: the home identity is its public key
	Key       []byte // the consensus private key while holding; empty otherwise
	Pub       []byte // the consensus public key while holding, or the one transferred out
	JournalID [16]byte
	Seq       uint64
	// Outgoing is the sealed package of the transfer out, kept for an interrupted export to resume; OutgoingTo is its destination.
	Outgoing   []byte
	OutgoingTo [32]byte
	Consumed   [][32]byte
}

type fence struct {
	db   *bbolt.DB
	path string
}

func fencePath(dir string) string   { return filepath.Join(dir, FenceFile) }
func journalPath(dir string) string { return filepath.Join(dir, FileName) }

func openFenceDB(path string) (*bbolt.DB, error) {
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: lockTimeout})
	if errors.Is(err, bbolt.ErrTimeout) {
		return nil, fmt.Errorf("%w: %s", ErrLocked, path)
	}
	return db, err
}

// InitHome creates the home's key fence with a fresh receiving key, unless it exists, and returns the home identity.
func InitHome(dir string) ([32]byte, error) {
	path := fencePath(dir)
	if _, err := os.Stat(path); err == nil {
		return HomeID(dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return [32]byte{}, err
	}
	recv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return [32]byte{}, err
	}
	tmp := path + ".init"
	_ = os.Remove(tmp)
	db, err := openFenceDB(tmp)
	if err != nil {
		return [32]byte{}, err
	}
	err = db.Update(func(tx *bbolt.Tx) error {
		if _, err := tx.CreateBucket(bucketFence); err != nil {
			return err
		}
		return putFence(tx, fenceRecord{Version: fenceVersion, State: FenceEmpty, Receive: recv.Bytes()})
	})
	if cerr := db.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return [32]byte{}, err
	}
	// a fence is never replaced: the link fails when another process created one meanwhile
	if err := os.Link(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if errors.Is(err, os.ErrExist) {
			return HomeID(dir)
		}
		return [32]byte{}, err
	}
	_ = os.Remove(tmp)
	if err := syncDir(dir); err != nil {
		return [32]byte{}, err
	}
	return [32]byte(recv.PublicKey().Bytes()), nil
}

// HomeID is the identity of the home: the public half of its fence's receiving key.
func HomeID(dir string) ([32]byte, error) {
	f, err := openFence(dir)
	if err != nil {
		return [32]byte{}, err
	}
	defer f.close()
	r, err := f.read()
	if err != nil {
		return [32]byte{}, err
	}
	return r.home()
}

func openFence(dir string) (*fence, error) {
	path := fencePath(dir)
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w at %s", ErrNoFence, dir)
		}
		return nil, err
	}
	db, err := openFenceDB(path)
	if err != nil {
		return nil, err
	}
	return &fence{db: db, path: path}, nil
}

func (f *fence) close() error { return f.db.Close() }

func getFence(tx *bbolt.Tx) (fenceRecord, error) {
	var r fenceRecord
	b := tx.Bucket(bucketFence)
	if b == nil {
		return r, fmt.Errorf("%w: key fence without its bucket", ErrCorrupt)
	}
	raw := b.Get(keyFence)
	if raw == nil {
		return r, fmt.Errorf("%w: key fence without its record", ErrCorrupt)
	}
	if err := types.Cbor.Unmarshal(raw, &r); err != nil {
		return r, fmt.Errorf("%w: key fence: %w", ErrCorrupt, err)
	}
	if r.Version != fenceVersion || len(r.Receive) != 32 {
		return r, fmt.Errorf("%w: key fence version %d", ErrCorrupt, r.Version)
	}
	return r, nil
}

func putFence(tx *bbolt.Tx, r fenceRecord) error {
	raw, err := types.Cbor.Marshal(r)
	if err != nil {
		return err
	}
	return tx.Bucket(bucketFence).Put(keyFence, raw)
}

func (f *fence) read() (r fenceRecord, err error) {
	err = f.db.View(func(tx *bbolt.Tx) (err error) { r, err = getFence(tx); return err })
	return r, err
}

func (f *fence) update(fn func(r *fenceRecord) error) error {
	return f.db.Update(func(tx *bbolt.Tx) error {
		r, err := getFence(tx)
		if err != nil {
			return err
		}
		if err := fn(&r); err != nil {
			return err
		}
		return putFence(tx, r)
	})
}

func (r fenceRecord) home() ([32]byte, error) {
	k, err := ecdh.X25519().NewPrivateKey(r.Receive)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: receiving key: %w", ErrCorrupt, err)
	}
	return [32]byte(k.PublicKey().Bytes()), nil
}

func (r fenceRecord) consumed(nonce [32]byte) bool {
	for _, n := range r.Consumed {
		if n == nonce {
			return true
		}
	}
	return false
}

// eraseKey replaces the fence file with a copy that holds no trace of the consensus key: the record is rewritten without it and the file is
// compacted into a new one, so the old pages (and the key in them) are not part of the fence any more. The fence stays open.
func (f *fence) eraseKey(fn func(r *fenceRecord) error) error {
	if err := f.update(func(r *fenceRecord) error {
		if err := fn(r); err != nil {
			return err
		}
		clear(r.Key)
		r.Key = nil
		return nil
	}); err != nil {
		return err
	}
	tmp := f.path + ".compact"
	_ = os.Remove(tmp)
	dst, err := bbolt.Open(tmp, 0o600, &bbolt.Options{Timeout: lockTimeout})
	if err != nil {
		return err
	}
	if err := bbolt.Compact(dst, f.db, 0); err != nil {
		_ = dst.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := dst.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, f.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := syncDir(filepath.Dir(f.path)); err != nil {
		return err
	}
	// reopen the replaced file under its own lock; the old inode's lock goes with the close
	_ = f.db.Close()
	db, err := openFenceDB(f.path)
	if err != nil {
		return err
	}
	f.db = db
	r, err := f.read()
	if err != nil {
		return err
	}
	if len(r.Key) != 0 {
		return fmt.Errorf("%w: the compacted fence still holds the key", ErrCorrupt)
	}
	return nil
}

// FenceStatus is the fence's report for the operator.
type FenceStatus struct {
	State     string `json:"state"`
	Home      string `json:"home"`
	Key       string `json:"key,omitempty"`
	JournalID string `json:"journalId,omitempty"`
	Seq       uint64 `json:"seq,omitempty"`
	Imported  int    `json:"imported"`
}

// ReadFence reports a home's key fence (it takes the fence's lock, so it fails while a root holds the home).
func ReadFence(dir string) (FenceStatus, error) {
	f, err := openFence(dir)
	if err != nil {
		return FenceStatus{}, err
	}
	defer f.close()
	r, err := f.read()
	if err != nil {
		return FenceStatus{}, err
	}
	home, err := r.home()
	if err != nil {
		return FenceStatus{}, err
	}
	s := FenceStatus{State: r.State.String(), Home: fmt.Sprintf("%x", home), Seq: r.Seq, Imported: len(r.Consumed)}
	if len(r.Pub) != 0 {
		s.Key = fmt.Sprintf("%x", r.Pub)
	}
	if r.JournalID != ([16]byte{}) {
		s.JournalID = fmt.Sprintf("%x", r.JournalID)
	}
	return s, nil
}

// IsCustodyHome reports whether dir holds a key fence: its consensus key is in custody and nothing else may sign with it.
func IsCustodyHome(dir string) bool {
	_, err := os.Stat(fencePath(dir))
	return err == nil
}

func equalKey(a, b []byte) bool { return len(a) != 0 && bytes.Equal(a, b) }
