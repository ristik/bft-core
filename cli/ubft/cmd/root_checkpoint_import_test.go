package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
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
	c.usePagedHistory(t)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)
}

// The archive's duty replay inputs are staged in the observer's own durable queue by the import, in commit order and before the live ones:
// a checkpoint-started root then sees the historical EVM observations exactly as an incumbent did when they were committed.
func TestRootCheckpointImportStagesTheDutyReplayInputs(t *testing.T) {
	c := newCheckpointImportFixture(t)
	// The set a follower is handed is judged against what the boundary's own snapshot certifies: the observations end at the state the
	// boundary's input record names, and nothing in the set reaches the position the import starts at. Only the observation the import
	// holds the authenticated block of is staged: the one at the boundary snapshot's own position.
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	c.replay = c.certified(t, append(replayEndingAt(boundary, 2), c.snapshotObservation()))
	c.export(t, c.bundle, c.records)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)

	db, err := storage.NewBoltStorage(filepath.Join(target, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	// Only the boundary's own observation is at a position the import holds an authenticated block of; the others are not certified history:
	// they are not queued and the set is reported by range, which is what keeps the observer's backlog — and its duty — backfilling.
	pending, cursor, err := db.PendingObservations(16)
	require.NoError(t, err)
	require.Equal(t, c.replay[2:], pending, "an observation without a per-round proof is not queued")
	require.False(t, cursor.Set, "nothing is acknowledged before the observer consumes it")

	withheld, ok, err := db.UnverifiedReplay()
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 2, withheld.Count)
	require.EqualValues(t, 2, withheld.FromRound)
	require.EqualValues(t, 3, withheld.ToRound)
}

// The observation the authenticated snapshot proves is staged: it is the one position the import can hold the archive to, and the observer
// consumes it exactly as an incumbent did.
func TestRootCheckpointImportStagesTheObservationTheSnapshotProves(t *testing.T) {
	c := newCheckpointImportFixture(t)
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	at := c.fixture.Snapshot.Block
	// Every field the observer reads is the authenticated block's: its shard record, its parent round and its commit time.
	require.Equal(t, storage.ObservationInput{RootEpoch: at.Epoch, RootRound: at.Round, ParentRound: at.GetParentRound(), RootUCTime: at.Timestamp,
		BlockHash: [32]byte(boundary.BlockHash), StateRoot: [32]byte(boundary.Hash), ShardRound: boundary.RoundNumber}, c.snapshotObservation())
	c.replay = c.certified(t, []storage.ObservationInput{c.snapshotObservation()})
	c.export(t, c.bundle, c.records)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)

	db, err := storage.NewBoltStorage(filepath.Join(target, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	pending, cursor, err := db.PendingObservations(16)
	require.NoError(t, err)
	require.Equal(t, c.replay, pending)
	require.False(t, cursor.Set)
	_, ok, err := db.UnverifiedReplay()
	require.NoError(t, err)
	require.False(t, ok, "nothing is withheld when every observation is proved")
}

// replayEndingAt is a well-formed historical set of n observations before the boundary: the root chain is contiguous and time advances.
// The shard is quiet: every observation repeats the block the boundary certifies (a new block would need a lower shard round than the
// boundary's first one). Its rounds start at 2 (round 1 is the genesis block, whose certificate is the local genesis QC), so with n = 2 it
// ends at the boundary snapshot's parent round, 3; the boundary's own observation completes it.
func replayEndingAt(boundary *types.InputRecord, n int) []storage.ObservationInput {
	out := make([]storage.ObservationInput, 0, n)
	for i := 1; i <= n; i++ {
		out = append(out, storage.ObservationInput{RootEpoch: 1, RootRound: uint64(i + 1), ParentRound: uint64(i),
			RootUCTime: 100 + uint64(i), BlockHash: [32]byte{byte(i + 1)}, StateRoot: [32]byte{byte(i + 1), 0x5a}, ShardRound: uint64(i)})
	}
	if boundary != nil {
		for i := range out {
			out[i].BlockHash, out[i].StateRoot, out[i].ShardRound = [32]byte(boundary.BlockHash), [32]byte(boundary.Hash), boundary.RoundNumber
		}
	}
	return out
}

// A replay input set with a hole is refused at the archive boundary: an omitted middle observation may not pass as replayed.
func TestRootCheckpointImportRefusesAReplayWithAGap(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.replay = []storage.ObservationInput{
		{RootEpoch: 1, RootRound: 1, BlockHash: [32]byte{1}, StateRoot: [32]byte{1, 0x5a}},
		{RootEpoch: 1, RootRound: 3, ParentRound: 2, BlockHash: [32]byte{3}, StateRoot: [32]byte{3, 0x5a}},
	}
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "inventory is malformed")
	require.Contains(t, err.Error(), "skip a committed round: (1,3) is the child of round 2")
}

// A replay that reaches past the verified boundary is refused: the archive cannot hand a follower history the boundary never committed.
func TestRootCheckpointImportRefusesAReplayPastTheBoundary(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.replay = []storage.ObservationInput{
		{RootEpoch: c.descriptor.NextEpoch, RootRound: c.descriptor.OrderedRound + 1, BlockHash: [32]byte{1}, StateRoot: [32]byte{1, 0x5a}},
	}
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "inventory is malformed")
	require.Contains(t, err.Error(), "past the boundary")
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

// A copy whose inventory is malformed is a failure of that copy, not of the boundary: an archive with two activations for one epoch is skipped
// and the intact copy installs. The loader's inventory errors must therefore reach selection as availability, not as a conflict.
func TestRootCheckpointImportSkipsAnArchiveWithADuplicateActivation(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.exportPaged(t, c.bundle, c.records, true)
	bad := filepath.Join(c.dir, "archive-bad")
	require.NoError(t, os.MkdirAll(bad, 0o700))
	files, err := os.ReadDir(c.archive)
	require.NoError(t, err)
	for _, entry := range files {
		raw, err := os.ReadFile(filepath.Join(c.archive, entry.Name()))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(bad, entry.Name()), raw, 0o600))
	}
	// A second page carrying the same bundle: two activations for one epoch, which no boundary can have.
	raw, err := os.ReadFile(filepath.Join(bad, "activation-000.cbor"))
	require.NoError(t, err)
	var page [][]byte
	require.NoError(t, types.Cbor.Unmarshal(raw, &page))
	duplicate, err := types.Cbor.Marshal(page)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(bad, "activation-001.cbor"), duplicate, 0o600))
	historyFiles, err := filepath.Glob(filepath.Join(bad, "history-*.cbor"))
	require.NoError(t, err)
	args := []string{"root-node", "checkpoint-export", "--dir", bad, "--network", "5", "--utb-genesis-id", c.genesisID,
		"--config-id", c.configID, "--entry-id", fmt.Sprintf("%x", c.entryID), "--file", "sidecar=sidecar.cbor",
		"--file", "activation-page=activation-000.cbor", "--file", "activation-page=activation-001.cbor"}
	for _, file := range historyFiles {
		args = append(args, "--file", "history-page="+filepath.Base(file))
	}
	for _, file := range mustGlob(t, filepath.Join(bad, "records-*.cbor")) {
		args = append(args, "--file", "record-page="+filepath.Base(file))
	}
	_, err = runCLI(t, args...)
	require.NoError(t, err)

	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHomeFrom(t, target, bad, c.archive))
	c.requirePublishedHome(t, target)
	// The skip is on the record: the malformed copy is reported, not silently ignored, and the installed archive is the intact one.
	raw, err = os.ReadFile(filepath.Join(target, rootCheckpointProvenanceName))
	require.NoError(t, err)
	var provenance struct {
		Archive string   `json:"archive"`
		Skipped []string `json:"skipped"`
	}
	require.NoError(t, json.Unmarshal(raw, &provenance))
	require.Equal(t, c.archive, provenance.Archive)
	require.Len(t, provenance.Skipped, 1)
	require.Contains(t, provenance.Skipped[0], "archive-bad")
	require.Contains(t, provenance.Skipped[0], "two activations for epoch 2")
}

func mustGlob(t *testing.T, pattern string) []string {
	t.Helper()
	matches, err := filepath.Glob(pattern)
	require.NoError(t, err)
	sort.Strings(matches)
	return matches
}

// An archive's list of observations is a claim: a set has to contain the boundary's own position, the one the sealed snapshot authenticates
// (its parent is not authenticated by the snapshot). One that stops a committed block earlier is refused before a single entry is queued,
// even where it ends in the state the boundary's record follows (a quiet shard repeats its state across rounds).
func TestRootCheckpointImportRefusesAReplayTheBoundaryDoesNotFollow(t *testing.T) {
	c := newCheckpointImportFixture(t)
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	c.replay = c.certified(t, replayEndingAt(boundary, 2))
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "end at round 3, its committed end is round 4")
}

// One block observed twice is one block: a second state root or shard round for it is a substitution, and the set is refused rather than fed to
// the observer as if the chain had certified the same block twice with different content. Its root commit time is not part of the block's
// identity — a quiet shard repeats the same block across different root rounds, and its own record time does not move with them.
func TestRootCheckpointImportRefusesARedatedRepeat(t *testing.T) {
	c := newCheckpointImportFixture(t)
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	c.replay = replayEndingAt(boundary, 2)
	c.replay[1] = c.replay[0]
	c.replay[1].RootRound, c.replay[1].ParentRound = 3, 2
	c.replay[1].RootUCTime++
	c.replay[1].ShardRound++
	c.replay = c.certified(t, append(c.replay, c.snapshotObservation()))
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "with another state root or shard round")
}

// The observation's parent round and commit time are read by the observer (continuity and the persisted publication time), so they are part
// of what the authenticated block has to say: an archive that writes its own is refused rather than queued.
func TestRootCheckpointImportRefusesAnObservationWithItsOwnParentOrTime(t *testing.T) {
	for _, mutate := range []struct {
		name string
		set  func(o *storage.ObservationInput)
	}{
		{"parent round", func(o *storage.ObservationInput) { o.ParentRound-- }},
		{"commit time", func(o *storage.ObservationInput) { o.RootUCTime++ }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			c := newCheckpointImportFixture(t)
			o := c.snapshotObservation()
			mutate.set(&o)
			// the committee's certificate of what the archive says: the import still holds it to the authenticated snapshot
			c.replay = c.certified(t, []storage.ObservationInput{o})
			c.export(t, c.bundle, c.records)
			err := c.importHome(t, filepath.Join(c.dir, "follower"))
			require.Error(t, err)
			require.Contains(t, err.Error(), "the certified snapshot says")
		})
	}
}

// Across an earlier activation, the archive's part of the old epoch is accepted up to that activation's sealed snapshot S_1; what follows S_1
// in the old epoch (its outgoing tail) has no authenticated end and is never staged. With S_1 staged the tail is frozen (it repeats S_1's
// state): reported apart from, and never merged with, the ranges the import could not prove, which stay withheld.
func TestVerifyReplayAgainstChainFreezesAnOldEpochsTail(t *testing.T) {
	obs := func(epoch, round, parent uint64) storage.ObservationInput {
		o := storage.ObservationInput{RootEpoch: epoch, RootRound: round, ParentRound: parent, RootUCTime: 1000 + round,
			BlockHash: [32]byte{byte(epoch), byte(round)}, StateRoot: [32]byte{byte(epoch), byte(round), 0x5a}, ShardRound: round}
		o.QC = &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{Epoch: epoch, RoundNumber: round, ParentRoundNumber: parent, Timestamp: o.RootUCTime}}
		return o
	}
	s1, b := obs(1, 12, 11), obs(2, 21, 20)
	set := []storage.ObservationInput{obs(1, 11, 10), s1, obs(1, 13, 12), obs(1, 14, 13), obs(2, 20, 19), b}
	anchor := func(o storage.ObservationInput) replayAnchor {
		return replayAnchor{ShardRound: o.ShardRound, UCTime: o.RootUCTime, ParentRound: o.ParentRound, StateRoot: o.StateRoot, BlockHash: o.BlockHash}
	}
	anchors := map[[2]uint64]replayAnchor{{1, 12}: anchor(s1), {2, 21}: anchor(b)}
	rng := storage.ReplayRange{Starts: map[uint64]uint64{2: 20}, Ends: map[uint64]storage.SegmentEnd{1: {Round: 12}, 2: {Round: 21}}, Final: 2}
	verify := func(*rctypes.QuorumCert) error { return nil } // the signatures are the storage judge's tests'; here the position rules matter
	boundary := storage.ObservationID{Epoch: 2, Round: 21}
	verified, withheld, frozen, err := verifyReplayAgainstChain(anchors, rng, boundary, storage.ReplayInputs{Epoch: 2, Round: 21, Inputs: set}, verify)
	require.NoError(t, err)
	require.Equal(t, []storage.ObservationInput{s1, b}, verified)
	require.Equal(t, []storage.UnverifiedReplay{{FromEpoch: 1, FromRound: 13, ToEpoch: 1, ToRound: 19, Count: 2}}, frozen, "S_1 is staged: its tail is frozen")
	require.NotNil(t, withheld)
	require.Equal(t, 2, withheld.Count, "11 and 20 carry no per-round proof: withheld, not merged with the tail")
	require.Equal(t, []uint64{1, 11, 2, 20}, []uint64{withheld.FromEpoch, withheld.FromRound, withheld.ToEpoch, withheld.ToRound})

	// the tail is a gap of the range even where the archive supplies none of it
	_, withheld, frozen, err = verifyReplayAgainstChain(anchors, rng, boundary,
		storage.ReplayInputs{Epoch: 2, Round: 21, Inputs: []storage.ObservationInput{s1, obs(2, 20, 19), b}}, verify)
	require.NoError(t, err)
	require.Equal(t, []storage.UnverifiedReplay{{FromEpoch: 1, FromRound: 13, ToEpoch: 1, ToRound: 19}}, frozen)
	require.Equal(t, 1, withheld.Count, "20 has no anchor")

	// without S_1 accounted for (no authenticated content for it, so it is not staged) the tail is not frozen: it is withheld and blocks
	unanchored := map[[2]uint64]replayAnchor{{2, 21}: anchor(b)}
	verified, withheld, frozen, err = verifyReplayAgainstChain(unanchored, rng, boundary, storage.ReplayInputs{Epoch: 2, Round: 21, Inputs: set}, verify)
	require.NoError(t, err)
	require.Equal(t, []storage.ObservationInput{b}, verified)
	require.Empty(t, frozen)
	require.Equal(t, []uint64{1, 11, 2, 20}, []uint64{withheld.FromEpoch, withheld.FromRound, withheld.ToEpoch, withheld.ToRound})
	require.Equal(t, 5, withheld.Count, "11, 12 and 20 without proof, and the two tail observations")

	// an old segment that stops before its sealed snapshot is short of its committed end, even at the snapshot's parent
	_, _, _, err = verifyReplayAgainstChain(anchors, rng, boundary,
		storage.ReplayInputs{Epoch: 2, Round: 21, Inputs: []storage.ObservationInput{obs(1, 10, 9), obs(1, 11, 10), obs(2, 20, 19), b}}, verify)
	require.ErrorIs(t, err, storage.ErrReplayGap)
}
