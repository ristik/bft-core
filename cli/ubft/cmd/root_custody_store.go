package cmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// custodyStoreFile is the custody home's binding to its root store: the signing identity of the checkpoint-started store it signs through, so that
// the root and a journal export read that store's conflict record and no other (#1611). It is written only by a fresh admission (import,
// init-first-use) of a home that has never held a key; a home that holds or held custody without one is refused everywhere and re-provisioned.
const custodyStoreFile = "signer-custody-store.json"

// ErrCustodyStoreBinding is a root store that is not the one a custody home is bound to, or a custody home that records no finished binding.
var ErrCustodyStoreBinding = errors.New("the root store is not the one this custody home is bound to")

// ErrCustodyNeedsRegistry is signer custody in a home whose chain has no validator registry in its genesis.
var ErrCustodyNeedsRegistry = errors.New("signer custody needs a chain with a validator registry in its genesis")

const (
	// custodyStoreAdmitting is written before an admission creates custody: the admission has not finished. Nothing signs or exports through it.
	// An admission that failed before the key fence took a key is run again; one interrupted after it needs the home re-provisioned.
	custodyStoreAdmitting = "admitting"
	// custodyStoreBound is written once the admission created custody: the home signs through this store only.
	custodyStoreBound = "bound"
)

type custodyStoreBinding struct {
	SigningStore string `json:"signingStore"`
	State        string `json:"state"`
}

// custodyStoreLockWait bounds how long a custody command or a starting root waits for another one that holds the binding's lock.
var custodyStoreLockWait = 5 * time.Second

// requireRegistryChain checks that the chain of the root store has a validator registry: its committed state carries the registry's root state
// from genesis on. Without one, nothing replays the rounds a catching-up root passes over, so the root cannot see that another holder of its key
// signed there, and it must not vote. It can still follow without signer custody.
func requireRegistryChain(db storage.BoltDB) error {
	root, err := db.ReadCommittedRoot(context.Background())
	if err != nil {
		return fmt.Errorf("reading the root store's committed state: %w", err)
	}
	if root == nil || root.ShardState.Control == nil || len(root.ShardState.Control.VR) == 0 {
		return fmt.Errorf("%w: this home can follow the chain without --signer-custody, but it cannot vote", ErrCustodyNeedsRegistry)
	}
	return nil
}

func signingStoreID(db storage.BoltDB) (string, error) {
	id, err := db.SigningStoreID()
	if err != nil {
		return "", err
	}
	if len(id) == 0 {
		return "", errors.New("the root store has no signing identity")
	}
	return hex.EncodeToString(id), nil
}

func readCustodyStore(dir string) (custodyStoreBinding, error) {
	path := filepath.Join(dir, custodyStoreFile)
	raw, err := os.ReadFile(path) // #nosec G304 -- the custody home's own file
	if err != nil {
		return custodyStoreBinding{}, err
	}
	var b custodyStoreBinding
	if err := json.Unmarshal(raw, &b); err != nil || b.SigningStore == "" || (b.State != custodyStoreAdmitting && b.State != custodyStoreBound) {
		return custodyStoreBinding{}, fmt.Errorf("%w: %s is not a custody store binding", ErrCustodyStoreBinding, path)
	}
	return b, nil
}

func writeCustodyStore(dir string, b custodyStoreBinding) error {
	raw, err := json.Marshal(b)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, custodyStoreFile), raw, true)
}

// lockCustodyStore takes the binding's lock file: exclusive for an admission, which decides and writes the binding, shared for a reader.
func lockCustodyStore(dir string, how int) (func(), error) {
	path := filepath.Join(dir, custodyStoreFile+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600) // #nosec G304 -- the custody home's own lock file
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(custodyStoreLockWait)
	for {
		err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB) // #nosec G115 -- a file descriptor
		if err == nil {
			return func() { _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("%w: %s: %w", signerjournal.ErrLocked, path, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func errUnboundCustody(dir string) error {
	return fmt.Errorf("%w: this custody home records no root store (%s is missing), so which store's conflict record fences its key cannot be "+
		"established. Keep the key where it is; re-provision the custody home", ErrCustodyStoreBinding, filepath.Join(dir, custodyStoreFile))
}

func errUnfinishedAdmission(dir string) error {
	return fmt.Errorf("%w: the admission of this custody home did not finish (%s says %q): run the admission again if the home holds no key, "+
		"otherwise re-provision the custody home", ErrCustodyStoreBinding, filepath.Join(dir, custodyStoreFile), custodyStoreAdmitting)
}

// beginCustodyAdmission starts an admission (import, init-first-use) of the custody home in dir through the open root store db, under the binding's
// exclusive lock, which release ends. A home bound to db is admitted as it is (whether the key fence takes another key is the journal's decision),
// one bound to another store is refused. Otherwise the home must be fresh -- no key fence, or one that has never held a key -- and it is marked as
// admitting to db; bound records the binding once the admission created custody. A home that holds or held custody without a finished binding is
// refused and nothing is written: it does not become bound to whatever store a later command names.
func beginCustodyAdmission(dir string, db storage.BoltDB) (bound func() error, release func(), err error) {
	unlock, err := lockCustodyStore(dir, syscall.LOCK_EX)
	if err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			unlock()
		}
	}()
	id, err := signingStoreID(db)
	if err != nil {
		return nil, nil, err
	}
	b, err := readCustodyStore(dir)
	switch {
	case err == nil && b.State == custodyStoreBound:
		if b.SigningStore != id {
			return nil, nil, fmt.Errorf("%w: this custody home is bound to the root store %s, the store given is %s", ErrCustodyStoreBinding,
				b.SigningStore, id)
		}
		return func() error { return nil }, unlock, nil
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return nil, nil, err
	}
	if signerjournal.IsCustodyHome(dir) {
		st, err := signerjournal.ReadFence(dir)
		if err != nil {
			return nil, nil, err
		}
		if st.State != signerjournal.FenceEmpty.String() {
			if b.State == custodyStoreAdmitting {
				return nil, nil, errUnfinishedAdmission(dir)
			}
			return nil, nil, errUnboundCustody(dir)
		}
	}
	if err := writeCustodyStore(dir, custodyStoreBinding{SigningStore: id, State: custodyStoreAdmitting}); err != nil {
		return nil, nil, err
	}
	return func() error {
		return writeCustodyStore(dir, custodyStoreBinding{SigningStore: id, State: custodyStoreBound})
	}, unlock, nil
}

// requireCustodyStore checks that db is the root store the custody home in dir is bound to: a finished admission recorded db's signing identity.
// A home without a binding, or whose admission did not finish, is refused: which store is its own cannot be established after the fact.
func requireCustodyStore(dir string, db storage.BoltDB, dbPath string) error {
	release, err := holdCustodyStore(dir, db, dbPath)
	if err != nil {
		return err
	}
	release()
	return nil
}

// holdCustodyStore is requireCustodyStore that keeps the binding's shared lock until release: no admission decides or rewrites the binding
// meanwhile.
func holdCustodyStore(dir string, db storage.BoltDB, dbPath string) (release func(), err error) {
	unlock, err := lockCustodyStore(dir, syscall.LOCK_SH)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			unlock()
		}
	}()
	b, err := readCustodyStore(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, errUnboundCustody(dir)
	}
	if err != nil {
		return nil, err
	}
	if b.State != custodyStoreBound {
		return nil, errUnfinishedAdmission(dir)
	}
	id, err := signingStoreID(db)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrCustodyStoreBinding, dbPath, err)
	}
	if id != b.SigningStore {
		return nil, fmt.Errorf("%w: %s is the root store %s, this custody home is bound to %s", ErrCustodyStoreBinding, dbPath, id, b.SigningStore)
	}
	return unlock, nil
}
