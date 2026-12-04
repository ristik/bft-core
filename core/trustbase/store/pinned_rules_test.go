package utbstore_test

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

// legacyOpen is the Open of the release before the pinned start (core/trustbase/store/store.go of 771013103), reduced to the steps that decide what it
// does to a database it finds: it reads the genesis key first, treats an absent key as a new database and writes schema 1 and the genesis entry, and
// refuses a stored genesis that is not the one it was given.
func legacyOpen(db keyvaluedb.KeyValueDB, genesis *types.RootTrustBaseV2) error {
	graw, err := genesis.MarshalCBOR()
	if err != nil {
		return err
	}
	var stored []byte
	found, err := db.Read([]byte("utb/genesis"), &stored)
	if err != nil {
		return err
	}
	if !found {
		tx, err := db.StartTx()
		if err != nil {
			return err
		}
		defer tx.Rollback()
		for _, kv := range [][2][]byte{{[]byte("utb/schema"), {1}}, {[]byte("utb/genesis"), graw}} {
			if err := tx.Write(kv[0], kv[1]); err != nil {
				return err
			}
		}
		return tx.Commit()
	}
	if !bytes.Equal(stored, graw) {
		return fmt.Errorf("legacy open: another genesis is stored")
	}
	return nil
}

// H1 of the review: a binary from before the pin feature must refuse a pinned database and leave it untouched, never write the genesis entry over it.
func TestAnOlderBinaryRefusesAPinnedDatabaseOnARealFile(t *testing.T) {
	c := utbchain.New(t, 6)
	path := filepath.Join(t.TempDir(), "utb.db")
	db, err := boltdb.New(path)
	require.NoError(t, err)
	s, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	_, err = s.Append(raw(c, 5))
	require.NoError(t, err)
	require.NoError(t, db.Close())

	db, err = boltdb.New(path)
	require.NoError(t, err)
	require.ErrorContains(t, legacyOpen(db, c.Genesis), "another genesis")
	require.NoError(t, db.Close())

	// the database is exactly as the pin left it
	db, err = boltdb.New(path)
	require.NoError(t, err)
	defer db.Close()
	s, err = openPinned(t, db, c, utbstore.Pin{EntryID: idOf(t, raw(c, 4))})
	require.NoError(t, err)
	require.Equal(t, uint64(5), s.Tip().Epoch)
	p, _ := s.Pinned()
	require.Equal(t, uint64(4), p.Epoch)
}

func TestPinnedDatabaseWithoutItsMarkerIsRefused(t *testing.T) {
	c := utbchain.New(t, 5)
	db := memorydb.New()
	_, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	require.NoError(t, db.Delete([]byte("utb/genesis")))
	_, err = openPinned(t, db, c, utbstore.Pin{EntryID: idOf(t, raw(c, 4))})
	require.ErrorIs(t, err, utbstore.ErrIncompatible)
}

func TestReopenChecksTheDeploymentIdentity(t *testing.T) {
	c := utbchain.New(t, 5)
	db := memorydb.New()
	_, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	// the same network and pin entry, but another deployment's genesis entry
	f := utbchain.Facts(c.Members, 1, 1)
	f.StateHash = bytes.Repeat([]byte{0x77}, 32)
	other, err := utb.BuildUnsigned(nil, f)
	require.NoError(t, err)
	oid, err := other.EntryID()
	require.NoError(t, err)
	_, err = utbstore.OpenPinned(db, other, oid, utbstore.Pin{EntryID: idOf(t, raw(c, 4))})
	require.ErrorIs(t, err, utbstore.ErrIncompatible)
}

func TestReopenRefusesStrayEntries(t *testing.T) {
	c := utbchain.New(t, 8)
	key := func(prefix string, epoch uint64) []byte {
		k := make([]byte, len(prefix)+8)
		copy(k, prefix)
		binary.BigEndian.PutUint64(k[len(prefix):], epoch)
		return k
	}
	for name, stray := range map[string][]byte{
		"an entry above a gap":               key("utb/e/", 8),
		"an entry at the pin's own key":      key("utb/e/", 4),
		"an entry below the reached links":   key("utb/b/", 2),
		"a malformed key":                    append(key("utb/e/", 6), 0),
		"a below-pin entry at the pin epoch": key("utb/b/", 4),
	} {
		t.Run(name, func(t *testing.T) {
			db := memorydb.New()
			s, err := openPinned(t, db, c, pinAt(t, c, 4))
			require.NoError(t, err)
			_, err = s.Append(raw(c, 5))
			require.NoError(t, err)
			require.NoError(t, db.Write(stray, raw(c, 6)))
			_, err = openPinned(t, db, c, utbstore.Pin{EntryID: idOf(t, raw(c, 4))})
			require.ErrorIs(t, err, utbstore.ErrIncompatible)
		})
	}
}

func TestPinStartRoundMustBeAfterTheGenesisStart(t *testing.T) {
	c := utbchain.New(t, 3)
	e, err := types.DecodeRootTrustBaseV2(raw(c, 2))
	require.NoError(t, err)
	e.EpochStart = c.Genesis.EpochStart // not after the genesis start
	b, err := e.MarshalCBOR()
	require.NoError(t, err)
	_, err = openPinned(t, memorydb.New(), c, utbstore.Pin{EntryID: idOf(t, b), Entry: b})
	require.ErrorIs(t, err, utbstore.ErrPin)
	require.ErrorContains(t, err, "starts at round")
}

// Backfill examines the witness of the held entry once its predecessor is held, including the pinned entry's own, and of every backfilled entry in turn.
func TestBackfillChecksTheWitnessesAboveIt(t *testing.T) {
	c := utbchain.New(t, 6)
	// the same unsigned entry (same EntryID) with a worthless witness: one signature of the four-member quorum of three
	weak := func(epoch uint64) []byte {
		e, err := types.DecodeRootTrustBaseV2(raw(c, epoch))
		require.NoError(t, err)
		e.Signatures = nil
		require.NoError(t, e.Sign(c.Members[0].ID, c.Members[0].Signer))
		b, err := e.MarshalCBOR()
		require.NoError(t, err)
		require.Equal(t, idOf(t, raw(c, epoch)), idOf(t, b))
		return b
	}
	t.Run("the pinned entry's witness", func(t *testing.T) {
		b := weak(4)
		s, err := openPinned(t, memorydb.New(), c, utbstore.Pin{EntryID: idOf(t, b), Entry: b})
		require.NoError(t, err)
		_, err = s.Backfill(raw(c, 3))
		require.ErrorIs(t, err, utbstore.ErrEntry)
		require.False(t, s.Complete())
		require.Equal(t, uint64(4), s.GenesisEpoch())
	})
	t.Run("a backfilled entry's witness", func(t *testing.T) {
		s, err := openPinned(t, memorydb.New(), c, pinAt(t, c, 4))
		require.NoError(t, err)
		_, err = s.Backfill(weak(3)) // the hash link holds, its witness is not checked yet
		require.NoError(t, err)
		_, err = s.Backfill(raw(c, 2)) // now the predecessor shows the witness is worthless
		require.ErrorIs(t, err, utbstore.ErrEntry)
		require.Equal(t, uint64(3), s.GenesisEpoch())
	})
}

// L3: a pinned store does not answer for epochs below its base (a mirror would otherwise serve from the base and the follower would call it a gap).
func TestPinnedStoreDoesNotServeBelowItsBase(t *testing.T) {
	c := utbchain.New(t, 6)
	s, err := openPinned(t, memorydb.New(), c, pinAt(t, c, 4))
	require.NoError(t, err)
	_, _, _, err = s.Range(1, 6, 10, 1<<20)
	require.ErrorIs(t, err, utbstore.ErrBelowBase)
	_, _, _, err = s.Range(4, 6, 10, 1<<20)
	require.NoError(t, err)
}
