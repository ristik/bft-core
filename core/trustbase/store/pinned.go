package utbstore

// A store may start from a trusted entry that is not the genesis: the operator pins an epoch and the EntryID of its entry (OpenPinned).
//
// What the pin trusts: that the entry whose EntryID the operator named is a genuine finalized entry of this deployment. The EntryID is the hash of the
// whole unsigned entry (network, epoch, start round, members, weights, threshold, hashes, predecessor), so the pinned bytes are fixed by it. The pinned
// entry's own witness is not examined (its predecessor's committee is not held); nothing below the pin is trusted unless it is reached by the
// hash links (Backfill). Everything above the pin is verified exactly as in a genesis-rooted store, from the pinned entry as its first predecessor.
//
// The base never moves silently: the pin is written once, in the same transaction that creates the database, and a later open with another pin (a
// different epoch or EntryID, higher or lower) is refused. Entries are only ever added, above the base by Append and below it by Backfill.
//
// Stored format. A genesis-rooted store keeps schema 1 and is untouched by this file. A pinned store keeps schema 2 (an older binary refuses to open it)
// and the keys
//
//	utb/genesis-id  the deployment's genesis EntryID (32 bytes), the deployment identity
//	utb/anchor      the canonical bytes of the pinned entry (the durable lower bound of the trusted base)
//	utb/e/<epoch>   entries above the pin, as in schema 1
//	utb/b/<epoch>   entries below the pin, each admitted only because the entry above it names its EntryID as the predecessor
//
// Every write is one transaction, so a crash leaves either the state before or after it.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/trustbase"
)

var (
	pinnedSchemaValue = []byte{2}
	genesisIDKey      = []byte("utb/genesis-id")
	anchorKey         = []byte("utb/anchor")
)

const belowPrefix = "utb/b/"

// Pin names the trusted starting entry. Entry is the entry's canonical bytes; it is required when the database is new and optional afterwards (the
// database holds it). Epoch and EntryID are what the operator pinned and are checked against the entry and against any stored base.
type Pin struct {
	Epoch   uint64
	EntryID [types.TrustBaseV2IDLen]byte
	Entry   []byte
}

func belowKey(epoch uint64) []byte {
	k := make([]byte, len(belowPrefix)+8)
	copy(k, belowPrefix)
	binary.BigEndian.PutUint64(k[len(belowPrefix):], epoch)
	return k
}

// OpenPinned opens the store at a trusted non-genesis entry. genesis and genesisPin are the deployment identity, checked as in Open (the genesis entry
// itself is not stored; it stays the deployment check and the end of the hash links). A new database is created with the pin; an existing pinned
// database must hold exactly this pin; a database rooted in a genesis entry is refused.
func OpenPinned(db keyvaluedb.KeyValueDB, genesis *types.RootTrustBaseV2, genesisPin [types.TrustBaseV2IDLen]byte, pin Pin) (*Store, error) {
	if db == nil || genesis == nil {
		return nil, ErrGenesis
	}
	if err := genesis.VerifyGenesis(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGenesis, err)
	}
	gid, err := genesis.EntryID()
	if err != nil || gid != genesisPin {
		return nil, ErrGenesis
	}
	if pin.Epoch <= genesis.Epoch {
		return nil, fmt.Errorf("%w: epoch %d is not above the genesis epoch %d (a genesis-rooted store needs no pin)", ErrPin, pin.Epoch, genesis.Epoch)
	}
	s := &Store{db: db, pinned: true, anchorEpoch: pin.Epoch, genesisID: gid, genesisEp: genesis.Epoch}

	var schema []byte
	hasSchema, err := db.Read(schemaKey, &schema)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrIncompatible, err)
	}
	if hasSchema && !bytes.Equal(schema, pinnedSchemaValue) {
		return nil, fmt.Errorf("%w: the database holds a history from the genesis entry; a pin can neither replace nor move that base (drop the pin, or use a new database)", ErrPin)
	}
	if !hasSchema {
		var g []byte
		if ok, err := db.Read(genesisKey, &g); err != nil || ok {
			return nil, fmt.Errorf("%w: the database holds a genesis-rooted history", ErrPin)
		}
		anchor, err := s.checkPinEntry(genesis, pin)
		if err != nil {
			return nil, err
		}
		if err := s.initializePinned(pin.Entry); err != nil {
			return nil, err
		}
		s.entries, s.raw = []*types.RootTrustBaseV2{anchor}, [][]byte{bytes.Clone(pin.Entry)}
		return s, nil
	}
	return s.loadPinned(genesis, pin)
}

// checkPinEntry decodes the supplied pinned entry strictly and checks it against the pin and the deployment.
func (s *Store) checkPinEntry(genesis *types.RootTrustBaseV2, pin Pin) (*types.RootTrustBaseV2, error) {
	if len(pin.Entry) == 0 {
		return nil, fmt.Errorf("%w: a new database needs the pinned entry itself (its bytes), not only its EntryID", ErrPin)
	}
	if len(pin.Entry) > maxEntryBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrEntry, len(pin.Entry))
	}
	e, err := types.DecodeRootTrustBaseV2(pin.Entry)
	if err != nil {
		return nil, fmt.Errorf("%w: the pinned entry: %v", ErrPin, err)
	}
	id, err := e.EntryID()
	if err != nil {
		return nil, err
	}
	switch {
	case id != pin.EntryID:
		return nil, fmt.Errorf("%w: the entry's EntryID is %x, the pin names %x", ErrPin, id, pin.EntryID)
	case e.Epoch != pin.Epoch:
		return nil, fmt.Errorf("%w: the entry is epoch %d, the pin names epoch %d", ErrPin, e.Epoch, pin.Epoch)
	case e.NetworkID != genesis.NetworkID:
		return nil, fmt.Errorf("%w: the entry is for network %d, the deployment's genesis for network %d", ErrPin, e.NetworkID, genesis.NetworkID)
	case e.IsGenesis():
		return nil, fmt.Errorf("%w: the pinned entry is a genesis entry", ErrPin)
	case e.EpochStart <= genesis.EpochStart:
		return nil, fmt.Errorf("%w: the pinned entry starts at round %d, not after the genesis start %d", ErrPin, e.EpochStart, genesis.EpochStart)
	case len(e.RootNodes) > utb.MaxMembers:
		return nil, fmt.Errorf("%w: %d members", ErrPin, len(e.RootNodes))
	}
	return e, nil
}

func (s *Store) initializePinned(entry []byte) error {
	tx, err := s.db.StartTx()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, kv := range []struct{ k, v []byte }{{schemaKey, pinnedSchemaValue}, {genesisIDKey, s.genesisID[:]}, {anchorKey, entry}} {
		if err := tx.Write(kv.k, kv.v); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// loadPinned re-verifies a stored pinned database: the base equals the pin, the entries above chain from it by strict quorums, and the entries below
// chain down from it by hash links.
func (s *Store) loadPinned(genesis *types.RootTrustBaseV2, pin Pin) (*Store, error) {
	db := s.db
	var gid []byte
	if ok, err := db.Read(genesisIDKey, &gid); err != nil || !ok || !bytes.Equal(gid, s.genesisID[:]) {
		return nil, fmt.Errorf("%w: the database belongs to another deployment (genesis identity)", ErrIncompatible)
	}
	var araw []byte
	if ok, err := db.Read(anchorKey, &araw); err != nil || !ok {
		return nil, fmt.Errorf("%w: the pinned entry is missing", ErrIncompatible)
	}
	anchor, err := types.DecodeRootTrustBaseV2(araw)
	if err != nil {
		return nil, fmt.Errorf("%w: the stored pinned entry: %v", ErrIncompatible, err)
	}
	aid, err := anchor.EntryID()
	if err != nil {
		return nil, err
	}
	if anchor.Epoch != pin.Epoch || aid != pin.EntryID {
		return nil, fmt.Errorf("%w: the database is pinned at epoch %d (%x); the pin given is epoch %d (%x). The trusted base never moves silently: "+
			"start with the stored pin, or use a new database", ErrPin, anchor.Epoch, aid, pin.Epoch, pin.EntryID)
	}
	if anchor.NetworkID != genesis.NetworkID || anchor.IsGenesis() || anchor.Epoch <= genesis.Epoch {
		return nil, fmt.Errorf("%w: the stored pinned entry does not belong to this deployment", ErrIncompatible)
	}
	s.entries, s.raw = []*types.RootTrustBaseV2{anchor}, [][]byte{araw}
	for epoch := anchor.Epoch + 1; ; epoch++ {
		var b []byte
		ok, err := db.Read(key(epoch), &b)
		if err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrIncompatible, epoch, err)
		}
		if !ok {
			break
		}
		e, err := s.verify(b)
		if err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrIncompatible, epoch, err)
		}
		s.entries, s.raw = append(s.entries, e), append(s.raw, bytes.Clone(b))
	}
	last := s.entries[len(s.entries)-1].Epoch
	low := anchor.Epoch
	for epoch := anchor.Epoch - 1; epoch >= genesis.Epoch; epoch-- {
		var b []byte
		ok, err := db.Read(belowKey(epoch), &b)
		if err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrIncompatible, epoch, err)
		}
		if !ok {
			break
		}
		e, err := s.checkBelow(b, true)
		if err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrIncompatible, epoch, err)
		}
		s.entries, s.raw = append([]*types.RootTrustBaseV2{e}, s.entries...), append([][]byte{bytes.Clone(b)}, s.raw...)
		low = epoch
	}
	it := db.First()
	defer it.Close()
	for ; it.Valid(); it.Next() {
		k := it.Key()
		switch {
		case bytes.HasPrefix(k, []byte(prefix)):
			if len(k) != len(prefix)+8 || binary.BigEndian.Uint64(k[len(prefix):]) > last || binary.BigEndian.Uint64(k[len(prefix):]) <= anchor.Epoch {
				return nil, fmt.Errorf("%w: an entry beyond a gap, below the pin or a malformed key", ErrIncompatible)
			}
		case bytes.HasPrefix(k, []byte(belowPrefix)):
			if len(k) != len(belowPrefix)+8 || binary.BigEndian.Uint64(k[len(belowPrefix):]) >= anchor.Epoch || binary.BigEndian.Uint64(k[len(belowPrefix):]) < low {
				return nil, fmt.Errorf("%w: an entry below the pin that the hash links do not reach, or a malformed key", ErrIncompatible)
			}
		}
	}
	return s, nil
}

// checkBelow decodes b strictly as the entry directly below the lowest held entry: its EntryID must be that entry's PreviousEntryID (the hash link),
// and a genesis entry must be the deployment's. When the held entry above it is not the pin, that entry's witness (verified from its predecessor only
// now that the predecessor is held) must also check. The pin's own witness is never examined.
func (s *Store) checkBelow(b []byte, loading bool) (*types.RootTrustBaseV2, error) {
	if len(b) > maxEntryBytes {
		return nil, fmt.Errorf("%w: %d bytes", ErrEntry, len(b))
	}
	e, err := types.DecodeRootTrustBaseV2(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEntry, err)
	}
	if len(e.RootNodes) > utb.MaxMembers {
		return nil, fmt.Errorf("%w: %d members", ErrEntry, len(e.RootNodes))
	}
	above := s.entries[0]
	if e.Epoch+1 != above.Epoch {
		return nil, fmt.Errorf("%w: epoch %d does not directly precede %d", ErrGap, e.Epoch, above.Epoch)
	}
	id, err := e.EntryID()
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(id[:], above.PreviousEntryID) {
		return nil, fmt.Errorf("%w: the entry is not the one epoch %d names as its predecessor", ErrEntry, above.Epoch)
	}
	if e.NetworkID != above.NetworkID {
		return nil, fmt.Errorf("%w: network %d, expected %d", ErrEntry, e.NetworkID, above.NetworkID)
	}
	if e.IsGenesis() {
		if id != s.genesisID || e.Epoch != s.genesisEp {
			return nil, fmt.Errorf("%w: the history reaches a genesis entry that is not the deployment's (%x, pinned %x)", ErrGenesis, id, s.genesisID)
		}
		if err := e.VerifyGenesis(); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrGenesis, err)
		}
	} else if e.Epoch <= s.genesisEp {
		return nil, fmt.Errorf("%w: epoch %d is not above the genesis epoch", ErrEntry, e.Epoch)
	}
	if above.Epoch != s.anchorEpoch {
		if err := above.VerifySuccessor(e); err != nil {
			return nil, fmt.Errorf("%w: epoch %d: %v", ErrEntry, above.Epoch, err)
		}
	}
	return e, nil
}

// Backfill adds the entry directly below the lowest held one, given as canonical bytes. It is authenticated only by the hash link (the held entry's
// PreviousEntryID names it), so a forged or substituted entry is refused; it is how an operator fetches older entries on demand, one step at a time
// from the pin downwards, and it ends at the deployment's genesis entry. It reports whether the entry was new (a replay of the held one is not).
func (s *Store) Backfill(b []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.pinned {
		return false, fmt.Errorf("%w: a store rooted in the genesis entry holds the whole history", ErrBelowBase)
	}
	if s.entries[0].IsGenesis() {
		return false, fmt.Errorf("%w: the history already reaches the genesis entry", ErrBelowBase)
	}
	e, err := s.checkBelow(b, false)
	if err != nil {
		return false, err
	}
	tx, err := s.db.StartTx()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if err := tx.Write(belowKey(e.Epoch), b); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	s.entries, s.raw = append([]*types.RootTrustBaseV2{e}, s.entries...), append([][]byte{bytes.Clone(b)}, s.raw...)
	return true, nil
}

// Pinned reports whether the store started from a pinned entry, and if so the base: the entry that was pinned (never moves, never lowers).
func (s *Store) Pinned() (Pin, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.pinned {
		return Pin{}, false
	}
	e := s.entries[s.anchorEpoch-s.entries[0].Epoch]
	id, _ := e.EntryID()
	return Pin{Epoch: e.Epoch, EntryID: id, Entry: bytes.Clone(s.raw[s.anchorEpoch-s.entries[0].Epoch])}, true
}

// Complete reports whether the store holds the history from the genesis entry: always for a genesis-rooted store, for a pinned one only once Backfill
// reached the genesis entry. Exports and seeds that must stand alone need it.
func (s *Store) Complete() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.pinned || s.entries[0].IsGenesis()
}

// ErrBelowFloor is returned for a certificate seal of an epoch the store does not hold below its base.
var ErrBelowFloor = errors.New("utbstore: the epoch is below the lowest held entry; it cannot be verified from this store")

// VerifySeal verifies a unicity seal, the committee-signed statement of chain time, under the held entry of the epoch the seal names. It refuses a seal
// of an epoch below the lowest held entry (ErrBelowFloor) or above the tip (ErrNotFound), The round window of the epoch is the caller's check
// (Entry gives the start rounds). The returned values are authenticated by the epoch's committee quorum.
func (s *Store) VerifySeal(seal *types.UnicitySeal) (round, timestamp uint64, err error) {
	if seal == nil {
		return 0, 0, errors.New("utbstore: no seal")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	first, last := s.entries[0].Epoch, s.entries[len(s.entries)-1].Epoch
	switch {
	case seal.Epoch < first:
		return 0, 0, fmt.Errorf("%w: seal epoch %d, lowest held %d", ErrBelowFloor, seal.Epoch, first)
	case seal.Epoch > last:
		return 0, 0, fmt.Errorf("%w: seal epoch %d, tip %d", ErrNotFound, seal.Epoch, last)
	}
	e := s.entries[seal.Epoch-first]
	if seal.NetworkID != e.NetworkID {
		return 0, 0, fmt.Errorf("utbstore: seal for network %d, store for %d", seal.NetworkID, e.NetworkID)
	}
	if err := seal.Verify(e); err != nil {
		return 0, 0, fmt.Errorf("utbstore: %w", err)
	}
	return seal.RootChainRoundNumber, seal.Timestamp, nil
}
