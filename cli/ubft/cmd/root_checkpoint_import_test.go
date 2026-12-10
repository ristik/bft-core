package cmd

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

func TestRootCheckpointImportPublishesOnlyVerifiedState(t *testing.T) {
	c := newCheckpointImportFixture(t)
	f, bundle, target := c.fixture, c.bundle, filepath.Join(c.dir, "follower")
	t.Run("missing shard", func(t *testing.T) {
		head := *f.Snapshot
		head.ShardInfo = head.ShardInfo[:1]
		bad := bundle
		bad.Snapshot = &head
		c.export(t, bad, []rootrecords.Record{c.record})
		require.ErrorContains(t, c.importHome(t, target), "authenticate root activation")
		_, err := os.Lstat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("substituted shard leaf", func(t *testing.T) {
		head := *f.Snapshot
		head.ShardInfo = append([]abdrc.ShardInfo(nil), f.Snapshot.ShardInfo...)
		input := *head.ShardInfo[1].IR
		input.Hash = bytes.Repeat([]byte{9}, 32)
		head.ShardInfo[1].IR = &input
		bad := bundle
		bad.Snapshot = &head
		c.export(t, bad, []rootrecords.Record{c.record})
		require.ErrorContains(t, c.importHome(t, target), "authenticate root activation")
		_, err := os.Lstat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("invalid issuing epoch signature", func(t *testing.T) {
		head := *f.Snapshot
		head.ShardInfo = append([]abdrc.ShardInfo(nil), f.Snapshot.ShardInfo...)
		uc := *head.ShardInfo[1].UC
		seal := *uc.UnicitySeal
		seal.Signatures = maps.Clone(seal.Signatures)
		for id, sig := range seal.Signatures {
			changed := bytes.Clone(sig)
			changed[0] ^= 1
			seal.Signatures[id] = changed
			break
		}
		uc.UnicitySeal = &seal
		head.ShardInfo[1].UC = &uc
		bad := bundle
		bad.Snapshot = &head
		c.export(t, bad, []rootrecords.Record{c.record})
		require.ErrorContains(t, c.importHome(t, target), "last certificate")
		_, err := os.Lstat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("wrong record prefix", func(t *testing.T) {
		bad := c.record
		bad.Data = bytes.Repeat([]byte{2}, len(c.record.Data))
		var empty [32]byte
		bad.ID = rootrecords.RecordID(0, empty, bad.Kind, bad.Progress, bad.UCTime, bad.Data)
		c.export(t, bundle, []rootrecords.Record{bad})
		require.ErrorContains(t, c.importHome(t, target), "record prefix differs")
		_, err := os.Lstat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	c.export(t, bundle, []rootrecords.Record{c.record})
	require.NoError(t, c.importHome(t, target))
	require.ErrorContains(t, c.importHome(t, target), "already exists")
	c.requirePublishedHome(t, target)
}

// TestRootCheckpointImportSurvivesACrashAtEachStage kills the importer at each stage that must be safe to interrupt: while the private home is
// staged, while the boundary's activation is written into its journal, and after it is fully written but not yet published. Every crash leaves
// no home behind, and the retry installs the same boundary from scratch: the watermark the interrupted attempt retained does not refuse it.
func TestRootCheckpointImportSurvivesACrashAtEachStage(t *testing.T) {
	for _, stage := range []string{"staging", "journal", "publish"} {
		t.Run(stage, func(t *testing.T) {
			c := newCheckpointImportFixture(t)
			c.export(t, c.bundle, []rootrecords.Record{c.record})
			home := filepath.Join(c.dir, "follower")
			crashed := errors.New("injected crash")
			rootCheckpointFault = func(at string) {
				if at == stage {
					panic(crashed)
				}
			}
			t.Cleanup(func() { rootCheckpointFault = nil })
			func() {
				defer func() { require.Equal(t, crashed, recover()) }()
				_ = c.importHome(t, home)
			}()
			rootCheckpointFault = nil

			// No half-published store: the home is not there, and the private directory the crash left behind is not a runnable home either.
			_, err := os.Lstat(home)
			require.ErrorIs(t, err, os.ErrNotExist)
			staged, err := filepath.Glob(filepath.Join(c.dir, ".follower.checkpoint-*"))
			require.NoError(t, err)
			kept := make([]string, 0, len(staged))
			for _, path := range staged {
				if info, err := os.Stat(path); err == nil && info.IsDir() {
					kept = append(kept, path)
				}
			}
			require.Len(t, kept, 1, "the interrupted attempt leaves its private directory behind")
			staged = kept
			provenance := filepath.Join(staged[0], rootCheckpointProvenanceName)
			if stage == "publish" {
				// the home was complete, and a complete directory nothing links to is still not a home
				require.FileExists(t, provenance)
			} else {
				require.NoFileExists(t, provenance, "before the publish stage the staging directory carries no provenance")
			}
			linked, err := os.Readlink(home)
			require.ErrorIs(t, err, os.ErrNotExist, "nothing links to the staging directory")
			require.Empty(t, linked)

			// The retry resumes: it stages a new home and publishes that one, leaving the interrupted copy where the crash left it.
			require.NoError(t, c.importHome(t, home))
			c.requirePublishedHome(t, home)
			published, err := os.Readlink(home)
			require.NoError(t, err)
			require.NotEqual(t, filepath.Base(staged[0]), published, "the retry publishes its own staging directory")
		})
	}
}

func TestRootCheckpointWatermarkSurvivesRetry(t *testing.T) {
	c := cliChain(t)
	e2, err := types.DecodeRootTrustBaseV2(c.entries[0])
	require.NoError(t, err)
	e3, err := types.DecodeRootTrustBaseV2(c.entries[1])
	require.NoError(t, err)
	id2, err := e2.EntryID()
	require.NoError(t, err)
	id3, err := e3.EntryID()
	require.NoError(t, err)
	history, err := checkpoint.VerifyHistory(c.pins, []*types.RootTrustBaseV2{c.genesis, e2, e3})
	require.NoError(t, err)
	target := filepath.Join(t.TempDir(), "follower")
	db, err := openRootCheckpointWatermark(target)
	require.NoError(t, err)
	got, err := retainRootCheckpointWatermark(db, history, 5, id3, e3.Epoch)
	require.NoError(t, err)
	require.Equal(t, id3, got)
	require.NoError(t, db.Close())
	db, err = openRootCheckpointWatermark(target)
	require.NoError(t, err)
	defer db.Close()
	got, err = retainRootCheckpointWatermark(db, history, 5, id2, e2.Epoch)
	require.NoError(t, err)
	require.Equal(t, id3, got)
	short, err := checkpoint.VerifyHistory(c.pins, []*types.RootTrustBaseV2{c.genesis, e2})
	require.NoError(t, err)
	_, err = retainRootCheckpointWatermark(db, short, 5, id2, e2.Epoch)
	require.ErrorIs(t, err, checkpoint.ErrPinned)
}

// The archive's one-page bound is a bound, not a limit on the boundary: a prefix of more than rootArchiveRecordPage records is written as
// successive pages and installed as one prefix.
func TestRootCheckpointImportInstallsSeveralRecordPages(t *testing.T) {
	c := newCheckpointImportFixturePrefix(t, rootArchiveRecordPage+1)
	require.Len(t, c.records, 257)
	c.export(t, c.bundle, c.records)
	pages, err := filepath.Glob(filepath.Join(c.archive, "records-*.cbor"))
	require.NoError(t, err)
	require.Len(t, pages, 2)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)
}

// A boundary deep enough needs more inventory than a manifest of single files can hold, so the importer accepts the paged form end to end.
func TestRootCheckpointImportAcceptsPagedInventories(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.exportPaged(t, c.bundle, c.records, true)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)
}

// Two importers of the same target are a race the watermark lock has to settle: the loser must not write the watermark of the home the winner
// published, and must not report success. The seam holds the loser between its first absence check and the lock, which is the window a second
// run can publish in.
func TestRootCheckpointImportLosesTheRaceWithoutTouchingThePublishedHome(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.export(t, c.bundle, c.records)
	target := filepath.Join(c.dir, "follower")
	reached, release := make(chan struct{}), make(chan struct{})
	armed := make(chan struct{})
	var once sync.Once
	rootCheckpointBeforeLock = func() {
		once.Do(func() {
			close(reached)
			close(armed)
			<-release
		})
	}
	t.Cleanup(func() { rootCheckpointBeforeLock = nil })

	var lost error
	done := make(chan struct{})
	go func() {
		defer close(done)
		lost = c.importHome(t, target)
	}()
	<-reached
	// The winner runs without the seam blocking it: it publishes the target while the first importer waits.
	rootCheckpointBeforeLock = nil
	require.NoError(t, c.importHome(t, target))
	<-armed
	close(release)
	<-done
	require.ErrorContains(t, lost, "already exists")
	c.requirePublishedHome(t, target)
}
