package storage

import (
	"bytes"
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

func certifiedCut(t *testing.T, round uint64, salt byte) CutEntry {
	t.Helper()
	e := entryAt(t, 5, 1, round, salt)
	e.Cut.Qc = &rctypes.QuorumCert{
		Scheme:           votesig.SchemeDomainBound,
		VoteInfo:         &rctypes.RoundInfo{RoundNumber: round, Epoch: 1, ParentRoundNumber: round - 1, CurrentRootHash: e.Key.TreeRoot[:]},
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

func TestCutInterningUpgradeAndReadPaths(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	legacy, err := openRootBoltStorage(path, nil)
	require.NoError(t, err)
	require.NoError(t, legacy.migrateChain())
	require.NoError(t, legacy.startChainSession())
	entries := []CutEntry{certifiedCut(t, 5, 1), certifiedCut(t, 6, 1), certifiedCut(t, 7, 1), certifiedCut(t, 8, 2)}
	require.NoError(t, legacy.WriteBlock(cacheBlock(1), true))
	require.NoError(t, legacy.PutCut(entries[0]))
	require.NoError(t, legacy.Close())

	db := internedStore(t, path)
	_, err = db.CutCertificateSource()
	require.NoError(t, err)
	require.NoError(t, db.CommitBlock(cacheBlock(6), chainOf(1), &entries[1], nil))
	for _, e := range entries[2:] {
		require.NoError(t, db.PutCut(e))
	}
	// Project a cut reusing an already durable blob and a cut with a new blob.
	require.NoError(t, db.CommitBlock(cacheBlock(9), chainOf(2)[1:], nil, nil))
	for _, file := range []*bbolt.DB{db.db, db.boundary} {
		require.NoError(t, file.View(func(tx *bbolt.Tx) error {
			meta := tx.Bucket(bucketMetadata)
			version, err := readUint64(meta, keyDbVersion)
			require.NoError(t, err)
			require.NotZero(t, version&internedCutVersionBit)
			require.False(t, supportedDBVersion(version&^(splitSigningVersionBit|splitChainVersionBit)), "old reader's version check refuses the marked store")
			c := meta.Cursor()
			count := 0
			for k, _ := c.Seek(cutControlPrefix); bytes.HasPrefix(k, cutControlPrefix); k, _ = c.Next() {
				count++
			}
			require.Equal(t, 2, count)
			for i, e := range entries {
				raw := meta.Get(e.Key.bytes())
				require.Equal(t, i != 0, isInternedCut(raw))
				full, err := materializeCut(meta, raw)
				require.NoError(t, err)
				require.Equal(t, encodedCut(t, e.Cut), full)
			}
			return nil
		}))
	}
	require.NoError(t, db.signing.View(func(tx *bbolt.Tx) error {
		enabled, err := cutInterningEnabled(tx.Bucket(bucketMetadata))
		require.NoError(t, err)
		require.False(t, enabled)
		return nil
	}))
	require.NoError(t, db.Close())
	db = internedStore(t, path)
	more, err := db.BackfillCutCertificates()
	require.NoError(t, err)
	require.False(t, more)
	page, err := db.CutPageContext(t.Context(), nil, MaxCutPage)
	require.NoError(t, err)
	require.Len(t, page, len(entries))
	dst := internedStore(t, filepath.Join(t.TempDir(), "restore.db"))
	require.NoError(t, RestoreCuts(dst, page, nil))
	events, err := db.CutCertificateEvents(0, MaxCutPage)
	require.NoError(t, err)
	require.Len(t, events, len(entries))
	eventCuts := make(map[CutKey][]byte)
	for _, event := range events {
		eventCuts[event.Cut.Key] = encodedCut(t, event.Cut.Cut)
	}
	for i, e := range entries {
		want := encodedCut(t, e.Cut)
		for _, source := range []BoltDB{db, dst} {
			got, err := source.GetCut(e.Key)
			require.NoError(t, err)
			require.Equal(t, want, encodedCut(t, got))
		}
		require.Equal(t, want, encodedCut(t, page[i].Cut))
		bt := &BlockTree{blocksDB: db}
		cut, err := bt.ControlCut(e.Key)
		require.NoError(t, err)
		require.Equal(t, encodedCut(t, e.Cut.Control), encodedCut(t, cut.Control))
		require.Equal(t, encodedCut(t, e.Cut.Path), encodedCut(t, cut.Path))
		require.Equal(t, want, eventCuts[e.Key])
		visits := 0
		require.NoError(t, db.VisitCutCertificates(1, e.Key.Round, "author", func(qc *rctypes.QuorumCert) bool {
			visits++
			require.Equal(t, encodedCut(t, e.Cut.Qc), encodedCut(t, qc))
			return true
		}))
		require.Equal(t, 1, visits)
	}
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
			tx.OnCommit(func() { os.Exit(boundaryCrashExit) })
		}
		require.NoError(t, db.CommitBlock(cacheBlock(5), chainOf(1), &e, nil))
		t.Fatal("target boundary was not reached")
	}
	for _, side := range []string{"before", "after"} {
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
				if side == "before" {
					require.Nil(t, blob)
				} else {
					require.Equal(t, encodedCut(t, e.Cut.Control), blob)
				}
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

func TestCutInterningResumesMarkerAndKeepsItOnRoleChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	legacy, err := openRootBoltStorage(path, nil)
	require.NoError(t, err)
	require.NoError(t, legacy.migrateChain())
	require.NoError(t, legacy.startChainSession())
	// The first durable marker is committed, then the process stops before marking its replica.
	require.NoError(t, legacy.boundary.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		v, err := readUint64(meta, keyDbVersion)
		if err != nil {
			return err
		}
		return writeUint64(meta, keyDbVersion, v|internedCutVersionBit)
	}))
	require.NoError(t, legacy.Close())
	// An offline writer can be the first opener after the interrupted enable.
	db, err := NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
	for _, store := range []*bbolt.DB{db.db, db.boundary} {
		require.NoError(t, store.View(func(tx *bbolt.Tx) error {
			meta := tx.Bucket(bucketMetadata)
			enabled, err := cutInterningEnabled(meta)
			require.NoError(t, err)
			require.True(t, enabled)
			v, err := readUint64(meta, keyDbVersion)
			require.NoError(t, err)
			require.EqualValues(t, checkpointFollowerDBVersion, v&^rootVersionBits)
			return nil
		}))
	}
	require.NoError(t, db.Close())
	db = internedStore(t, path)
	require.NoError(t, db.db.View(func(tx *bbolt.Tx) error {
		enabled, err := cutInterningEnabled(tx.Bucket(bucketMetadata))
		require.NoError(t, err)
		require.True(t, enabled)
		return nil
	}))
}
