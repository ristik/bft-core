package storage

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"go.etcd.io/bbolt"
)

func encodedCut(t *testing.T, cut any) []byte {
	t.Helper()
	raw, err := types.Cbor.Marshal(cut)
	require.NoError(t, err)
	return raw
}

func requireSameCuts(t *testing.T, want, got []CutEntry) {
	t.Helper()
	require.Len(t, got, len(want))
	for i, entry := range want {
		require.Equal(t, entry.Key, got[i].Key)
		require.True(t, bytes.Equal(encodedCut(t, entry.Cut), encodedCut(t, got[i].Cut)), "cut %d differs", i)
	}
}

func certifiedCut(t *testing.T, round uint64, salt byte) CutEntry {
	t.Helper()
	e := entryAt(t, 5, 1, round, salt)
	e.Cut.Qc = &rctypes.QuorumCert{
		Scheme:           votesig.SchemeDomainBound,
		VoteInfo:         &rctypes.RoundInfo{Version: 1, RoundNumber: round, Epoch: 1, ParentRoundNumber: round - 1, CurrentRootHash: e.Key.TreeRoot[:]},
		Signatures:       map[string]hex.Bytes{"author": {salt, byte(round)}},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1},
	}
	return e
}

func internedStore(t *testing.T, path string) BoltDB {
	t.Helper()
	db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func TestCutHistoryReadsAcrossProjectedAndPendingRows(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	// A fresh offline import also stores interned cuts. Its history becomes
	// the durable prefix when opened with the split stores.
	offline, err := NewBoltStorage(path)
	require.NoError(t, err)
	a := certifiedCut(t, 5, 1)
	b := certifiedCut(t, 7, 1)
	c := certifiedCut(t, 9, 2)
	require.NoError(t, offline.WriteBlock(cacheBlock(1), true))
	require.NoError(t, offline.PutCut(a))
	require.NoError(t, offline.Close())
	db := internedStore(t, path)
	_, err = db.CutCertificateSource()
	require.NoError(t, err)
	require.NoError(t, db.CommitBlock(cacheBlock(7), chainOf(1), &b, nil))
	// This import interleaves with already projected history. The repeated
	// control blob exists only in the durable file; the new cut refers to it.
	interleaved := certifiedCut(t, 6, 1)
	require.NoError(t, db.PutCut(interleaved))
	require.NoError(t, db.PutCut(c))
	replay := certifiedCut(t, 5, 1)
	replay.Cut.Qc.Signatures["other"] = []byte{9}
	require.NoError(t, db.PutCut(replay))
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		require.Nil(t, meta.Get(a.Key.bytes()))
		require.Nil(t, meta.Get(b.Key.bytes()))
		require.Nil(t, meta.Get(a.Key.bytes()), "replay of projected cut does not reinsert it")
		require.Nil(t, meta.Get(cutControlKey(encodedCut(t, a.Cut.Control))))
		require.True(t, isInternedCut(meta.Get(interleaved.Key.bytes())))
		require.True(t, isInternedCut(meta.Get(c.Key.bytes())))
		return nil
	}))
	require.NoError(t, db.boundary.View(func(tx *bbolt.Tx) error {
		m := tx.Bucket(bucketMetadata)
		for _, e := range []CutEntry{a, b} {
			full, err := materializeCut(cutHistoryOf(m), m.Get(e.Key.bytes()))
			require.NoError(t, err)
			require.Equal(t, encodedCut(t, e.Cut), full)
		}
		require.Nil(t, m.Get(interleaved.Key.bytes()))
		return nil
	}))
	more, err := db.BackfillCutCertificates()
	require.NoError(t, err)
	require.False(t, more)
	want := []CutEntry{a, interleaved, b, c}
	var all []CutEntry
	var after *CutKey
	for {
		page, err := db.CutPageContext(t.Context(), after, 2)
		require.NoError(t, err)
		if len(page) == 0 {
			break
		}
		all = append(all, page...)
		last := page[len(page)-1].Key
		after = &last
	}
	requireSameCuts(t, want, all)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = db.CutPageContext(ctx, nil, 2)
	require.ErrorIs(t, err, context.Canceled)
	events, err := db.CutCertificateEvents(0, MaxCutPage)
	require.NoError(t, err)
	require.Len(t, events, len(want))
	// The event order is insertion order even when cut keys interleave.
	for i, event := range events {
		require.EqualValues(t, i+1, event.Seq)
	}
	dst := internedStore(t, filepath.Join(t.TempDir(), "restore.db"))
	require.NoError(t, RestoreCuts(dst, all, nil))
	for _, e := range want {
		for _, source := range []BoltDB{db, dst} {
			got, err := source.GetCut(e.Key)
			require.NoError(t, err)
			require.Equal(t, encodedCut(t, e.Cut), encodedCut(t, got))
		}
		visits := 0
		require.NoError(t, db.VisitCutCertificates(1, e.Key.Round, "author", func(qc *rctypes.QuorumCert) bool {
			visits++
			require.Equal(t, encodedCut(t, e.Cut.Qc), encodedCut(t, qc))
			return true
		}))
		require.Equal(t, 1, visits)
	}
	// Project the pending prefix, then verify every byte remains available
	// even after the disposable replica is lost and rebuilt.
	require.NoError(t, db.CommitBlock(cacheBlock(10), chainOf(2)[1:], nil, nil))
	id, err := db.CutCertificateSource()
	require.NoError(t, err)
	require.NoError(t, db.Close())
	db = internedStore(t, path)
	cleanID, err := db.CutCertificateSource()
	require.NoError(t, err)
	require.Equal(t, id, cleanID)
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))
	db = internedStore(t, path)
	newID, err := db.CutCertificateSource()
	require.NoError(t, err)
	require.NotEqual(t, id, newID, "lost replica starts a new observer source incarnation")
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		m := tx.Bucket(bucketMetadata)
		for _, prefix := range cutHistoryPrefixes {
			k, _ := m.Cursor().Seek(prefix)
			require.False(t, bytes.HasPrefix(k, prefix))
		}
		return nil
	}))
	page, err := db.CutPage(nil, MaxCutPage)
	require.NoError(t, err)
	requireSameCuts(t, want, page)
	eventsAfter, err := db.CutCertificateEvents(0, MaxCutPage)
	require.NoError(t, err)
	require.Equal(t, events, eventsAfter)
}

func TestCutInterningRefusesMissingCollisionConflict(t *testing.T) {
	db := internedStore(t, filepath.Join(t.TempDir(), "root.db"))
	_, err := db.CutCertificateSource()
	require.NoError(t, err)
	e := certifiedCut(t, 5, 1)
	key := cutControlKey(encodedCut(t, e.Cut.Control))
	wrong := []byte{0xf6}
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketMetadata).Put(key, wrong) }))
	require.ErrorIs(t, db.PutCut(e), ErrCutCorrupt)
	_, err = db.GetCut(e.Key)
	require.ErrorIs(t, err, ErrCutUnavailable)
	events, err := db.CutCertificateEvents(0, 10)
	require.NoError(t, err)
	require.Empty(t, events)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		require.Equal(t, wrong, meta.Get(key))
		return meta.Delete(key)
	}))
	require.NoError(t, db.PutCut(e))
	// A replay with a different signature subset retains the first encoding.
	replay := certifiedCut(t, 5, 1)
	replay.Cut.Qc.Signatures["other"] = []byte{3}
	require.NoError(t, db.PutCut(replay))
	got, err := db.GetCut(e.Key)
	require.NoError(t, err)
	require.Equal(t, encodedCut(t, e.Cut), encodedCut(t, got))
	// Corrupt the retained row to name a different (well-formed) control.
	other := certifiedCut(t, 5, 2)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		raw, err := internCut(meta, encodedCut(t, other.Cut))
		if err != nil {
			return err
		}
		return meta.Put(e.Key.bytes(), raw)
	}))
	require.ErrorIs(t, db.PutCut(e), ErrCutConflict)
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		raw, err := internCut(meta, encodedCut(t, e.Cut))
		if err != nil {
			return err
		}
		if err := meta.Put(e.Key.bytes(), raw); err != nil {
			return err
		}
		return meta.Delete(key)
	}))
	_, err = db.GetCut(e.Key)
	require.ErrorIs(t, err, ErrCutCorrupt)
	_, err = db.CutPageContext(t.Context(), nil, 10)
	require.ErrorIs(t, err, ErrCutCorrupt)
	_, err = db.CutCertificateEvents(0, 10)
	require.ErrorIs(t, err, ErrCutCorrupt)
	require.ErrorIs(t, db.VisitCutCertificates(1, 5, "author", func(*rctypes.QuorumCert) bool { t.Fatal("unexpected visit"); return false }), ErrCutCorrupt)
	_, err = db.BackfillCutCertificates()
	require.ErrorIs(t, err, ErrCutCorrupt)
	require.ErrorIs(t, db.CommitBlock(cacheBlock(9), chainOf(1), nil, nil), ErrCutCorrupt, "projection refuses an absent blob")
}

func TestInternedCutProjectionCrash(t *testing.T) {
	if side := os.Getenv("BFT_TEST_CUT_CRASH_SIDE"); side != "" {
		db := internedStore(t, os.Getenv("BFT_TEST_CUT_CRASH_PATH"))
		require.NoError(t, db.WriteBlock(cacheBlock(1), true))
		_, err := db.CutCertificateSource()
		require.NoError(t, err)
		e := certifiedCut(t, 5, 1)
		db.boundaryPrepared = func(tx *bbolt.Tx) {
			if side == "before" {
				os.Exit(boundaryCrashExit)
			}
			if side == "after" {
				tx.OnCommit(func() { os.Exit(boundaryCrashExit) })
			}
		}
		db.historyReclaimed = func(tx *bbolt.Tx) {
			if side == "reclaimed" {
				os.Exit(boundaryCrashExit)
			}
			if side == "committed" {
				tx.OnCommit(func() { os.Exit(boundaryCrashExit) })
			}
		}
		require.NoError(t, db.CommitBlock(cacheBlock(5), chainOf(1), &e, nil))
		t.Fatal("target boundary was not reached")
	}
	for _, side := range []string{"before", "after", "reclaimed", "committed"} {
		t.Run(side, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInternedCutProjectionCrash$")
			cmd.Env = append(os.Environ(), "BFT_TEST_CUT_CRASH_SIDE="+side, "BFT_TEST_CUT_CRASH_PATH="+path)
			out, err := cmd.CombinedOutput()
			var exit *exec.ExitError
			require.ErrorAs(t, err, &exit, "%s", out)
			require.Equal(t, boundaryCrashExit, exit.ExitCode(), "%s", out)
			db := internedStore(t, path)
			e := certifiedCut(t, 5, 1)
			got, err := db.GetCut(e.Key)
			events, eventErr := db.CutCertificateEvents(0, 10)
			require.NoError(t, eventErr)
			count, countErr := db.RecordCount()
			require.NoError(t, countErr)
			require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
				blob := tx.Bucket(bucketMetadata).Get(cutControlKey(encodedCut(t, e.Cut.Control)))
				require.Nil(t, blob, "projected blobs never reappear in the rebuilt replica")
				return nil
			}))
			if side == "before" {
				require.ErrorIs(t, err, ErrCutUnavailable)
				require.Empty(t, events)
				require.Zero(t, count)
			} else {
				require.NoError(t, err)
				require.Equal(t, encodedCut(t, e.Cut), encodedCut(t, got))
				require.Len(t, events, 1)
				require.EqualValues(t, 1, count)
				require.Equal(t, encodedCut(t, e.Cut), encodedCut(t, events[0].Cut.Cut))
			}
		})
	}
}

func TestFreshRootFormatRefusesRegen12Versions(t *testing.T) {
	for _, version := range []uint64{1, 2, 3, 4, 1 | (1 << 63) | (1 << 62) | (1 << 61)} {
		path := filepath.Join(t.TempDir(), "root.db")
		db, err := NewBoltStorage(path)
		require.NoError(t, err)
		require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
			return writeUint64(tx.Bucket(bucketMetadata), keyDbVersion, version)
		}))
		require.NoError(t, db.Close())
		_, err = OpenRootBoltStorageWithDurability(path, RootDurability{})
		require.ErrorContains(t, err, "unsupported root database version")
		_, err = OpenBoltStorageReadOnly(path)
		require.ErrorContains(t, err, "unsupported root database version")
	}
	path := filepath.Join(t.TempDir(), "root.db")
	db := internedStore(t, path)
	require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
	for _, store := range []*bbolt.DB{db.db, db.boundary} {
		require.NoError(t, store.View(func(tx *bbolt.Tx) error {
			v, err := readUint64(tx.Bucket(bucketMetadata), keyDbVersion)
			require.NoError(t, err)
			require.EqualValues(t, checkpointFollowerDBVersion|rootVersionBits, v)
			return nil
		}))
	}
}

func TestCutHistoryProjectsAtPendingKeyCap(t *testing.T) {
	db := internedStore(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.WriteBlock(cacheBlock(1), true))
	_, err := db.CutCertificateSource()
	require.NoError(t, err)
	var entries []CutEntry
	for round := uint64(5); round < 5+320; round++ {
		entries = append(entries, certifiedCut(t, round, 1))
	}
	for i := 0; i < len(entries); i += MaxCutPage {
		require.NoError(t, RestoreCuts(db, entries[i:min(i+MaxCutPage, len(entries))], nil))
		require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
			count, err := pendingHistory(tx.Bucket(bucketMetadata), keyPendingHistoryKeys)
			require.NoError(t, err)
			require.Less(t, count, uint64(maxPendingHistoryKeys))
			return nil
		}))
	}
	require.NoError(t, db.boundary.View(func(tx *bbolt.Tx) error {
		require.NotNil(t, tx.Bucket(bucketMetadata).Get(entries[0].Key.bytes()), "cap creates a synced boundary without a record-bearing commit")
		return nil
	}))
	var all []CutEntry
	var after *CutKey
	for {
		page, err := db.CutPage(after, MaxCutPage)
		require.NoError(t, err)
		if len(page) == 0 {
			break
		}
		all = append(all, page...)
		after = &all[len(all)-1].Key
	}
	requireSameCuts(t, entries, all)
}

func TestCutHistoryProjectsAtPendingByteCap(t *testing.T) {
	db := internedStore(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.WriteBlock(cacheBlock(1), true))
	var entries []CutEntry
	for i := 0; i < 17; i++ {
		control := bytes.Repeat([]byte{byte(i + 1)}, 1<<20)
		b := cutBlock(1, uint64(i+5), control)
		e, err := cutEntryOf(b)
		require.NoError(t, err)
		entries = append(entries, *e)
	}
	require.NoError(t, RestoreCuts(db, entries, nil))
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		m := tx.Bucket(bucketMetadata)
		n, err := pendingHistory(m, keyPendingHistoryBytes)
		require.NoError(t, err)
		require.Zero(t, n)
		return nil
	}))
	page, err := db.CutPage(nil, MaxCutPage)
	require.NoError(t, err)
	requireSameCuts(t, entries, page)
	require.NoError(t, db.boundary.View(func(tx *bbolt.Tx) error {
		require.NotNil(t, tx.Bucket(bucketMetadata).Get(entries[0].Key.bytes()))
		return nil
	}))
}

func TestCutHistoryRejectsDifferingDuplicate(t *testing.T) {
	db := internedStore(t, filepath.Join(t.TempDir(), "root.db"))
	e := certifiedCut(t, 5, 1)
	require.NoError(t, db.CommitBlock(cacheBlock(5), chainOf(1), &e, nil))
	require.NoError(t, db.db.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket(bucketMetadata).Put(e.Key.bytes(), []byte{0xff})
	}))
	_, err := db.GetCut(e.Key)
	require.ErrorIs(t, err, ErrCutCorrupt)
	_, err = db.CutPage(nil, MaxCutPage)
	require.ErrorIs(t, err, ErrCutCorrupt)
	require.ErrorIs(t, db.PutCut(e), ErrCutCorrupt)
}

func TestProjectionMismatchKeepsPendingReplica(t *testing.T) {
	for _, clean := range []bool{true, false} {
		t.Run(map[bool]string{true: "clean close", false: "interrupted shutdown"}[clean], func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "root.db")
			db, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
			require.NoError(t, err)
			require.NoError(t, db.WriteBlock(cacheBlock(1), true))
			e := certifiedCut(t, 5, 1)
			require.NoError(t, db.PutCut(e))
			checkPending := func(tx *bbolt.Tx) error {
				m := tx.Bucket(bucketMetadata)
				got, err := materializeCut(cutHistoryOf(m), m.Get(e.Key.bytes()))
				require.NoError(t, err)
				require.Equal(t, encodedCut(t, e.Cut), got)
				return nil
			}
			db.boundaryPrepared = func(tx *bbolt.Tx) {
				tx.OnCommit(func() {
					require.NoError(t, db.boundary.Update(func(tx *bbolt.Tx) error {
						return tx.Bucket(bucketMetadata).Put(e.Key.bytes(), []byte{0xff})
					}))
				})
			}
			require.ErrorIs(t, db.CommitBlock(cacheBlock(5), chainOf(1), nil, nil), ErrCutCorrupt)
			require.NoError(t, db.db.View(checkPending))
			if clean {
				require.NoError(t, db.Close())
			} else {
				// Close the file handles without publishing finishChainSession,
				// so reopening takes the interrupted-session recovery path.
				require.NoError(t, db.db.Close())
				require.NoError(t, db.signing.Close())
				require.NoError(t, db.boundary.Close())
			}
			reopened, err := OpenRootBoltStorageWithDurability(path, RootDurability{})
			if err == nil {
				defer reopened.Close()
			}
			require.ErrorIs(t, err, ErrCutCorrupt)
			// A refused recovery must preserve the previous replica and the
			// damaged durable copy for repair under exclusive custody.
			replica, err := bbolt.Open(chainPath(path), 0600, &bbolt.Options{ReadOnly: true})
			require.NoError(t, err)
			require.NoError(t, replica.View(checkPending))
			require.NoError(t, replica.Close())
			durable, err := bbolt.Open(path, 0600, &bbolt.Options{ReadOnly: true})
			require.NoError(t, err)
			require.NoError(t, durable.View(func(tx *bbolt.Tx) error {
				require.Equal(t, []byte{0xff}, tx.Bucket(bucketMetadata).Get(e.Key.bytes()))
				return nil
			}))
			require.NoError(t, durable.Close())
		})
	}
}

func TestEpochAnchorProjectsPendingHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db := internedStore(t, path)
	require.NoError(t, db.WriteBlock(cacheBlock(1), true))
	e := certifiedCut(t, 5, 1)
	require.NoError(t, db.PutCut(e))
	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32)}
	root := cacheBlock(anchor.Slot)
	root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = anchor.Epoch, anchor, nil
	require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, nil))
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		require.Nil(t, tx.Bucket(bucketMetadata).Get(e.Key.bytes()))
		return nil
	}))
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))
	db = internedStore(t, path)
	got, err := db.GetCut(e.Key)
	require.NoError(t, err)
	require.Equal(t, encodedCut(t, e.Cut), encodedCut(t, got))
	installed, err := db.ReadEpochAnchorSafety()
	require.NoError(t, err)
	require.Equal(t, anchor, installed)
}
