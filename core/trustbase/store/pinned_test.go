package utbstore_test

import (
	"errors"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

// raw returns the canonical bytes of epoch e (2 and up) of the chain.
func raw(c *utbchain.Chain, e uint64) []byte { return c.Entries[e-2] }

func idOf(t *testing.T, b []byte) [32]byte {
	e, err := types.DecodeRootTrustBaseV2(b)
	require.NoError(t, err)
	id, err := e.EntryID()
	require.NoError(t, err)
	return id
}

func pinAt(t *testing.T, c *utbchain.Chain, e uint64) utbstore.Pin {
	return utbstore.Pin{Epoch: e, EntryID: idOf(t, raw(c, e)), Entry: raw(c, e)}
}

func openPinned(t *testing.T, db keyvaluedb.KeyValueDB, c *utbchain.Chain, p utbstore.Pin) (*utbstore.Store, error) {
	return utbstore.OpenPinned(db, c.Genesis, c.Pin(t), p)
}

func TestPinnedOpenAndForwardVerification(t *testing.T) {
	c := utbchain.New(t, 8)
	db := memorydb.New()
	s, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	require.Equal(t, uint64(4), s.Tip().Epoch)
	require.Equal(t, uint64(4), s.GenesisEpoch())
	require.False(t, s.Complete())
	_, err = s.Entry(3)
	require.ErrorIs(t, err, utbstore.ErrNotFound)
	// a later entry must follow the pin directly
	_, err = s.Append(raw(c, 6))
	require.ErrorIs(t, err, utbstore.ErrGap)
	for e := uint64(5); e <= 8; e++ {
		isNew, err := s.Append(raw(c, e))
		require.NoError(t, err)
		require.True(t, isNew)
	}
	// older entries are not appended, the base never lowers through Append
	_, err = s.Append(raw(c, 3))
	require.ErrorIs(t, err, utbstore.ErrBelowBase)
	// replaying the pin (with any witness) is a no-op
	isNew, err := s.Append(raw(c, 4))
	require.NoError(t, err)
	require.False(t, isNew)
	// reopen: same state
	s2, err := openPinned(t, db, c, utbstore.Pin{Epoch: 4, EntryID: idOf(t, raw(c, 4))})
	require.NoError(t, err)
	require.Equal(t, s.Tip(), s2.Tip())
	p, ok := s2.Pinned()
	require.True(t, ok)
	require.Equal(t, uint64(4), p.Epoch)
}

func TestPinnedRefusals(t *testing.T) {
	c := utbchain.New(t, 6)
	good := pinAt(t, c, 4)
	other := utbchain.New(t, 6) // same keys: identical entries; make a different network entry instead
	_ = other
	t.Run("entry does not match the EntryID", func(t *testing.T) {
		p := good
		p.EntryID = idOf(t, raw(c, 5))
		_, err := openPinned(t, memorydb.New(), c, p)
		require.ErrorIs(t, err, utbstore.ErrPin)
	})
	t.Run("epoch does not match", func(t *testing.T) {
		p := good
		p.Epoch = 5
		_, err := openPinned(t, memorydb.New(), c, p)
		require.ErrorIs(t, err, utbstore.ErrPin)
	})
	t.Run("new database without the entry", func(t *testing.T) {
		p := good
		p.Entry = nil
		_, err := openPinned(t, memorydb.New(), c, p)
		require.ErrorIs(t, err, utbstore.ErrPin)
	})
	t.Run("garbage entry", func(t *testing.T) {
		p := good
		p.Entry = []byte{1, 2, 3}
		_, err := openPinned(t, memorydb.New(), c, p)
		require.ErrorIs(t, err, utbstore.ErrPin)
	})
	t.Run("pin at or below the genesis", func(t *testing.T) {
		_, err := openPinned(t, memorydb.New(), c, utbstore.Pin{Epoch: 1})
		require.ErrorIs(t, err, utbstore.ErrPin)
	})
	t.Run("wrong genesis identity", func(t *testing.T) {
		_, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, [32]byte{1}, good)
		require.ErrorIs(t, err, utbstore.ErrGenesis)
	})
	t.Run("wrong network", func(t *testing.T) {
		// a deployment whose genesis is for another network
		g, err := utb.BuildUnsigned(nil, func() utb.SuccessorFacts { f := utbchain.Facts(c.Members, 1, 1); f.Network = 9; return f }())
		require.NoError(t, err)
		gid, _ := g.EntryID()
		_, err = utbstore.OpenPinned(memorydb.New(), g, gid, good)
		require.ErrorIs(t, err, utbstore.ErrPin)
	})
}

func TestPinNeverMovesSilently(t *testing.T) {
	c := utbchain.New(t, 8)
	db := memorydb.New()
	s, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	for e := uint64(5); e <= 8; e++ {
		_, err = s.Append(raw(c, e))
		require.NoError(t, err)
	}
	for _, e := range []uint64{2, 3, 5, 7} { // lower and higher pins, even for entries that are held
		_, err = openPinned(t, db, c, pinAt(t, c, e))
		require.ErrorIs(t, err, utbstore.ErrPin, "pin %d", e)
	}
	// same epoch, another EntryID
	forged := pinAt(t, c, 4)
	forged.EntryID = idOf(t, raw(c, 5))
	_, err = openPinned(t, db, c, forged)
	require.ErrorIs(t, err, utbstore.ErrPin)
	// the stored base is untouched
	s2, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	require.Equal(t, uint64(8), s2.Tip().Epoch)
	p, _ := s2.Pinned()
	require.Equal(t, uint64(4), p.Epoch)
	// genesis-rooted open of a pinned database and pinned open of a genesis-rooted one are both refused
	_, err = utbstore.Open(db, c.Genesis, c.Pin(t))
	require.ErrorIs(t, err, utbstore.ErrIncompatible)
	full := memorydb.New()
	_, err = utbstore.Open(full, c.Genesis, c.Pin(t))
	require.NoError(t, err)
	_, err = openPinned(t, full, c, pinAt(t, c, 4))
	require.ErrorIs(t, err, utbstore.ErrPin)
}

func TestForgedBranchFromPinWithTooFewSignatures(t *testing.T) {
	c := utbchain.New(t, 6)
	s, err := openPinned(t, memorydb.New(), c, pinAt(t, c, 4))
	require.NoError(t, err)
	pinEntry, err := types.DecodeRootTrustBaseV2(raw(c, 4))
	require.NoError(t, err)
	wrongNetwork, sameEpoch := false, false
	forge := func(signers int, mutate func(*utb.SuccessorFacts)) []byte {
		f := utbchain.Facts(c.Members, 5, 500)
		f.StateHash = []byte("forged-state-hash-forged-state-h")
		if mutate != nil {
			mutate(&f)
		}
		e, err := utb.BuildUnsigned(pinEntry, f)
		require.NoError(t, err)
		if wrongNetwork {
			e.NetworkID = 6
		}
		if sameEpoch {
			e.Epoch = 4
		}
		for _, m := range c.Members[:signers] {
			require.NoError(t, e.Sign(m.ID, m.Signer))
		}
		b, err := e.MarshalCBOR()
		require.NoError(t, err)
		return b
	}
	for n := 0; n <= 2; n++ { // threshold of the 4 equal members is 3
		_, err = s.Append(forge(n, nil))
		require.Error(t, err, "%d signatures", n)
	}
	wrongNetwork = true
	_, err = s.Append(forge(3, nil))
	require.Error(t, err)
	wrongNetwork = false
	require.Equal(t, uint64(4), s.Tip().Epoch)
	// an entry of the pinned epoch with other unsigned bytes is a conflict
	sameEpoch = true
	_, err = s.Append(forge(3, nil))
	require.Error(t, err)
	sameEpoch = false
	// three signatures from the pin's committee are enough, and a conflicting twin at the same epoch is then refused
	_, err = s.Append(forge(3, nil))
	require.NoError(t, err)
	_, err = s.Append(forge(3, func(f *utb.SuccessorFacts) { f.StateHash = []byte("another-state-hash-another-state") }))
	require.ErrorIs(t, err, utbstore.ErrConflict)
}

func TestBackfillFollowsHashLinksOnly(t *testing.T) {
	c := utbchain.New(t, 6)
	db := memorydb.New()
	s, err := openPinned(t, db, c, pinAt(t, c, 4))
	require.NoError(t, err)
	// not the direct predecessor
	_, err = s.Backfill(raw(c, 2))
	require.ErrorIs(t, err, utbstore.ErrGap)
	// a substitute with the right epoch but other content: the hash link refuses it
	pinEntry, _ := types.DecodeRootTrustBaseV2(raw(c, 4))
	prev, _ := types.DecodeRootTrustBaseV2(raw(c, 3))
	f := utbchain.Facts(c.Members, 3, 300)
	f.StateHash = []byte("substitute-state-hash-substitute")
	sub, err := utb.BuildUnsigned(func() *types.RootTrustBaseV2 { r, _ := types.DecodeRootTrustBaseV2(raw(c, 2)); return r }(), f)
	require.NoError(t, err)
	for _, m := range c.Members[:3] {
		require.NoError(t, sub.Sign(m.ID, m.Signer))
	}
	sb, _ := sub.MarshalCBOR()
	_, err = s.Backfill(sb)
	require.ErrorIs(t, err, utbstore.ErrEntry)
	_ = pinEntry
	_ = prev
	require.False(t, s.Complete())
	isNew, err := s.Backfill(raw(c, 3))
	require.NoError(t, err)
	require.True(t, isNew)
	require.Equal(t, uint64(3), s.GenesisEpoch())
	// reopen with the base still at 4 and the backfilled entry held
	s, err = openPinned(t, db, c, utbstore.Pin{Epoch: 4, EntryID: idOf(t, raw(c, 4))})
	require.NoError(t, err)
	require.Equal(t, uint64(3), s.GenesisEpoch())
	_, err = s.Backfill(raw(c, 2))
	require.NoError(t, err)
	// the next one is the genesis entry itself
	gb, err := c.Genesis.MarshalCBOR()
	require.NoError(t, err)
	_, err = s.Backfill(gb)
	require.NoError(t, err)
	require.True(t, s.Complete())
	_, err = s.Backfill(gb)
	require.ErrorIs(t, err, utbstore.ErrBelowBase)
	// history served from the base is the complete one now
	page, _, _, err := s.Range(1, 6, 100, 1<<20)
	require.NoError(t, err)
	require.Len(t, page, 4)
	// replay of a backfilled entry is idempotent; the pin keeps its place
	isNew, err = s.Append(raw(c, 3))
	require.NoError(t, err)
	require.False(t, isNew)
	p, _ := s.Pinned()
	require.Equal(t, uint64(4), p.Epoch)
}

func TestBackfillToAnotherGenesisIsRefused(t *testing.T) {
	c := utbchain.New(t, 3)
	// the pinned deployment says another genesis identity: the chain below the pin leads to the genesis of c, which is not it
	other, err := utb.BuildUnsigned(nil, func() utb.SuccessorFacts { f := utbchain.Facts(c.Members, 1, 1); f.StateHash = nil; return f }())
	require.NoError(t, err)
	oid, _ := other.EntryID()
	s, err := utbstore.OpenPinned(memorydb.New(), other, oid, pinAt(t, c, 3))
	require.NoError(t, err) // the lineage is not checkable before the links are followed
	_, err = s.Backfill(raw(c, 2))
	require.NoError(t, err)
	gb, _ := c.Genesis.MarshalCBOR()
	_, err = s.Backfill(gb)
	require.ErrorIs(t, err, utbstore.ErrGenesis)
}

// failingDB refuses the n-th commit (1-based) and every one after it, as a crash before the write became durable.
type failingDB struct {
	*memorydb.MemoryDB
	commits, failFrom int
}

type failingTx struct {
	keyvaluedb.DBTransaction
	db *failingDB
}

func (d *failingDB) StartTx() (keyvaluedb.DBTransaction, error) {
	tx, err := d.MemoryDB.StartTx()
	return &failingTx{tx, d}, err
}

func (x *failingTx) Commit() error {
	x.db.commits++
	if x.db.failFrom > 0 && x.db.commits >= x.db.failFrom {
		_ = x.DBTransaction.Rollback()
		return errors.New("crash")
	}
	return x.DBTransaction.Commit()
}

func TestCrashAtEveryDurableStep(t *testing.T) {
	c := utbchain.New(t, 7)
	pin := pinAt(t, c, 4)
	steps := []func(*utbstore.Store) error{
		func(s *utbstore.Store) error { _, err := s.Append(raw(c, 5)); return err },
		func(s *utbstore.Store) error { _, err := s.Append(raw(c, 6)); return err },
		func(s *utbstore.Store) error { _, err := s.Backfill(raw(c, 3)); return err },
		func(s *utbstore.Store) error { _, err := s.Append(raw(c, 7)); return err },
	}
	// failing commit 1 is the creation of the database, 2.. the steps
	for failAt := 1; failAt <= len(steps)+1; failAt++ {
		db := &failingDB{MemoryDB: memorydb.New(), failFrom: failAt}
		s, err := openPinned(t, db, c, pin)
		done := 0
		if err == nil {
			for _, step := range steps {
				if err = step(s); err != nil {
					break
				}
				done++
			}
		}
		require.Error(t, err, "commit %d must fail", failAt)
		// reopen from what became durable
		db.failFrom = 0
		r, err := openPinned(t, db, c, pin)
		require.NoError(t, err, "reopen after failing commit %d", failAt)
		p, _ := r.Pinned()
		require.Equal(t, uint64(4), p.Epoch)
		// progress is exactly the completed steps: monotonic, never beyond
		want := uint64(4)
		for i := 0; i < done; i++ {
			if i == 0 {
				want = 5
			} else if i == 1 {
				want = 6
			} else if i == 3 {
				want = 7
			}
		}
		require.Equal(t, want, r.Tip().Epoch, "failing commit %d", failAt)
		// and the rest can be completed
		for _, step := range steps[done:] {
			require.NoError(t, step(r))
		}
		require.Equal(t, uint64(7), r.Tip().Epoch)
		require.Equal(t, uint64(3), r.GenesisEpoch())
	}
}

func TestTipNeverLowersAcrossReopen(t *testing.T) {
	c := utbchain.New(t, 6)
	db := memorydb.New()
	s, err := openPinned(t, db, c, pinAt(t, c, 3))
	require.NoError(t, err)
	last := s.Tip().Epoch
	for e := uint64(4); e <= 6; e++ {
		_, err = s.Append(raw(c, e))
		require.NoError(t, err)
		s, err = openPinned(t, db, c, utbstore.Pin{Epoch: 3, EntryID: idOf(t, raw(c, 3))})
		require.NoError(t, err)
		require.Greater(t, s.Tip().Epoch, last)
		last = s.Tip().Epoch
	}
}

func TestVerifySealBelowBaseIsRefused(t *testing.T) {
	c := utbchain.New(t, 5)
	s, err := openPinned(t, memorydb.New(), c, pinAt(t, c, 4))
	require.NoError(t, err)
	_, _, err = s.VerifySeal(&types.UnicitySeal{Epoch: 3})
	require.ErrorIs(t, err, utbstore.ErrBelowFloor)
	_, _, err = s.VerifySeal(&types.UnicitySeal{Epoch: 5})
	require.ErrorIs(t, err, utbstore.ErrNotFound)
}

func TestPinnedConcurrentReadersWhileAppendingAndBackfilling(t *testing.T) {
	c := utbchain.New(t, 30)
	s, err := openPinned(t, memorydb.New(), c, pinAt(t, c, 10))
	require.NoError(t, err)
	done := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			last := uint64(0)
			for {
				select {
				case <-done:
					return
				default:
				}
				tip := s.Tip().Epoch
				if tip < last { // the tip never goes back
					t.Errorf("tip went from %d to %d", last, tip)
					return
				}
				last = tip
				_, _, _, _ = s.Range(s.GenesisEpoch(), tip, 100, 1<<20)
				_, _ = s.Get(tip)
				_ = s.Complete()
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for e := uint64(9); e >= 2; e-- {
			if _, err := s.Backfill(raw(c, e)); err != nil {
				t.Errorf("backfill %d: %v", e, err)
			}
		}
	}()
	for e := uint64(11); e <= 30; e++ {
		_, err := s.Append(raw(c, e))
		require.NoError(t, err)
	}
	close(done)
	wg.Wait()
	require.Equal(t, uint64(30), s.Tip().Epoch)
	require.Equal(t, uint64(2), s.GenesisEpoch())
}
