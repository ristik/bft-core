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
	// boundary's input record names, and nothing in the set reaches the position the import starts at.
	c.replay = quietReplay(t, c, 3)
	c.export(t, c.bundle, c.records)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)

	db, err := storage.NewBoltStorage(filepath.Join(target, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	pending, cursor, err := db.PendingObservations(16)
	require.NoError(t, err)
	require.Equal(t, c.replay, pending, "the staged set is queued in commit order, unchanged")
	require.False(t, cursor.Set, "nothing is acknowledged before the observer consumes it")
	require.NotNil(t, pending[0].Proof, "the staged observation carries the certificate that proves it")
	gap, err := db.ReadReplayProofGap()
	require.NoError(t, err)
	require.Nil(t, gap, "every observation was proved")

	// Re-staging the same set (a resumed import) adds nothing and disturbs nothing.
	added, err := db.StageObservations(c.replay)
	require.NoError(t, err)
	require.Zero(t, added)
}

// replayEndingAt is a well-formed historical set of n observations whose last one is the state the boundary's input record follows: the
// block chain is contiguous, time and shard round advance with every new block, and the final state root is the boundary's.
func replayEndingAt(boundary *types.InputRecord, n int) []storage.ObservationInput {
	out := make([]storage.ObservationInput, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, storage.ObservationInput{RootEpoch: 1, RootRound: uint64(i + 1), ParentRound: uint64(i),
			RootUCTime: 100 + uint64(i), BlockHash: [32]byte{byte(i + 1)}, StateRoot: [32]byte{byte(i + 1), 0x5a}, ShardRound: uint64(i + 1)})
	}
	if boundary != nil && len(boundary.Hash) == 32 {
		copy(out[len(out)-1].StateRoot[:], boundary.Hash)
	}
	return out
}

// A replay input set with a hole is refused at the archive boundary: an omitted middle observation may not pass as replayed.
func TestRootCheckpointImportRefusesAReplayWithAGap(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.replay = []storage.ObservationInput{
		{RootEpoch: 1, RootRound: 1, BlockHash: [32]byte{1}, StateRoot: [32]byte{1, 0x5a}},
		{RootEpoch: 1, RootRound: 3, BlockHash: [32]byte{3}, StateRoot: [32]byte{3, 0x5a}},
	}
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "inventory is malformed")
	require.Contains(t, err.Error(), "skip a committed round: [2,2] of epoch 1")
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

// An archive's list of observations is a claim, and consecutive round numbers prove nothing: a set whose end is not the state the boundary's
// input record follows is history the boundary never committed, and it is refused before a single entry is queued.
func TestRootCheckpointImportRefusesAReplayTheBoundaryDoesNotFollow(t *testing.T) {
	c := newCheckpointImportFixture(t)
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	c.replay = replayEndingAt(boundary, 3)
	c.replay[len(c.replay)-1].StateRoot = [32]byte{0xab, 0xcd}
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "the replay ends at state")
}

// One block observed twice is one block: a repeat with another state root is a substitution, and a repeat that carries another certificate is
// a second certification of one block. Both are refused rather than fed to the observer as if the chain had certified the block again.
func TestRootCheckpointImportRefusesARestatedRepeat(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.replay = quietReplay(t, c, 3)
	c.replay[1].StateRoot = [32]byte{0xab, 0xcd}
	c.export(t, c.bundle, c.records)
	err := c.importHome(t, filepath.Join(c.dir, "follower"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "carries state root")
}

// A quiet shard repeats one block across root rounds, and each round's committee certifies the repeated record again: the repeat carries a
// resealed certificate of the same record. That is the live chain's shape (a chain of quiet rounds exports one block per round, each with its
// own seal) and it is accepted; a certificate naming another record for the same block is a substitution and is refused.
func TestRootCheckpointImportAcceptsARepeatResealedButNotAnotherRecord(t *testing.T) {
	t.Run("resealed at the repeat's own round", func(t *testing.T) {
		c := newCheckpointImportFixture(t)
		c.replay = quietReplay(t, c, 3)
		// every round of the quiet run is certified again at that very round, with that round's time: a new seal of the same record
		for i := range c.replay {
			c.replay[i].Proof = c.replayProofAt(t, uint64(i+1), c.replay[i].RootUCTime)
		}
		c.export(t, c.bundle, c.records)
		target := filepath.Join(c.dir, "follower")
		require.NoError(t, c.importHome(t, target))
		db, err := storage.NewBoltStorage(filepath.Join(target, rootDBFileName))
		require.NoError(t, err)
		defer db.Close()
		pending, _, err := db.PendingObservations(16)
		require.NoError(t, err)
		require.Len(t, pending, 3, "every round of the quiet run is staged, resealed repeats included")
	})
	t.Run("another record", func(t *testing.T) {
		c := newCheckpointImportFixture(t)
		c.replay = quietReplay(t, c, 3)
		forged := *c.replay[1].Proof
		ir := *forged.IR
		ir.RoundNumber++
		forged.IR = &ir
		c.replay[1].Proof = &forged
		c.export(t, c.bundle, c.records)
		err := c.importHome(t, filepath.Join(c.dir, "follower"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "the certificate certifies another input record")
	})
}

// A certificate the archive cannot back is refused: a proof whose signature does not verify, one issued after the observation it travels with,
// and one issued under a shard configuration the import does not authenticate are each a lie about the chain, not a gap to report.
func TestRootCheckpointImportRefusesACertificateThatDoesNotProveTheObservation(t *testing.T) {
	t.Run("a tampered certificate", func(t *testing.T) {
		c := newCheckpointImportFixture(t)
		c.replay = quietReplay(t, c, 2)
		c.replay[1].Proof.UC.UnicitySeal.Timestamp++
		c.export(t, c.bundle, c.records)
		err := c.importHome(t, filepath.Join(c.dir, "follower"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "the observation's certificate does not prove it")
	})
	t.Run("a certificate issued after the observation", func(t *testing.T) {
		c := newCheckpointImportFixture(t)
		c.replay = quietReplay(t, c, 2)
		// Re-seal the block's certificate at a root round after the observation it is attached to.
		stamp := c.fixture.Snapshot.Block.Timestamp - 1
		proof := c.replayProofAt(t, 3, stamp)
		c.replay[0].Proof, c.replay[1].Proof = proof, proof
		c.replay[0].RootUCTime, c.replay[1].RootUCTime = stamp, stamp+1
		c.export(t, c.bundle, c.records)
		err := c.importHome(t, filepath.Join(c.dir, "follower"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "after the observation's")
	})
	t.Run("a configuration the import does not authenticate", func(t *testing.T) {
		c := newCheckpointImportFixture(t)
		c.replay = quietReplay(t, c, 2)
		c.replay[1].Proof.UC.ShardConfHash = bytes.Repeat([]byte{0x99}, 32)
		c.export(t, c.bundle, c.records)
		err := c.importHome(t, filepath.Join(c.dir, "follower"))
		require.Error(t, err)
		require.Contains(t, err.Error(), "which the import does not authenticate")
	})
}

// An observation without a certificate is not refused and not staged: the archive may hand over a range it cannot prove, but the observer must
// not see a round no authenticated evidence shows the chain committed. The unproved range is recorded, so the duties report it as work still
// to fill rather than as a complete history.
func TestRootCheckpointImportLeavesAnUnprovedRangeOutOfTheQueue(t *testing.T) {
	c := newCheckpointImportFixture(t)
	c.replay = quietReplay(t, c, 3)
	c.replay[1].Proof, c.replay[2].Proof = nil, nil
	c.export(t, c.bundle, c.records)
	target := filepath.Join(c.dir, "follower")
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)

	db, err := storage.NewBoltStorage(filepath.Join(target, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	pending, _, err := db.PendingObservations(16)
	require.NoError(t, err)
	require.Equal(t, c.replay[:1], pending, "only the proved prefix reached the observer's queue")
	gap, err := db.ReadReplayProofGap()
	require.NoError(t, err)
	require.NotNil(t, gap, "the range the archive could not prove is recorded")
	require.EqualValues(t, 2, gap.FromRound)
	require.EqualValues(t, 3, gap.ToRound)
	require.EqualValues(t, c.replay[1].RootEpoch, gap.FromEpoch)
}

// The observation's parent round and commit time are read by the observer (continuity and the persisted publication time), so they are part
// of what the authenticated block has to say: an archive that writes its own is refused rather than queued. The check is made at every
// position the archive carries an activation for, which is where the import holds the block itself.
func TestRootCheckpointImportRefusesAnObservationWithItsOwnParentOrTime(t *testing.T) {
	var blockHash, stateRoot, previous [32]byte
	for i := range blockHash {
		blockHash[i], stateRoot[i], previous[i] = 0x11, 0x22, 0x33
	}
	anchor := replayAnchor{ShardRound: 7, UCTime: 1_000, ParentRound: 6, StateRoot: stateRoot, BlockHash: blockHash, Previous: previous}
	// The archive carries an activation for the position before the boundary, which is where the import holds the block itself; the boundary's
	// own activation anchors the end of the set.
	// The set ends in the state the boundary's block follows, which is the boundary anchor's Previous.
	anchors := map[[2]uint64]replayAnchor{{1, 7}: anchor, {1, 8}: {ShardRound: 8, StateRoot: blockHash, BlockHash: previous, Previous: stateRoot}}
	start := storage.ObservationID{Epoch: 1, Round: 8}
	observation := storage.ObservationInput{RootEpoch: 1, RootRound: 7, ParentRound: 6, RootUCTime: 1_000,
		BlockHash: blockHash, StateRoot: stateRoot, ShardRound: 7}
	verify := func(o storage.ObservationInput) error {
		if o.Proof == nil {
			return storage.ErrObservationUnproven
		}
		return nil
	}
	for _, mutate := range []struct {
		name string
		set  func(o *storage.ObservationInput)
	}{
		{"parent round", func(o *storage.ObservationInput) { o.ParentRound++ }},
		{"commit time", func(o *storage.ObservationInput) { o.RootUCTime++ }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			o := observation
			mutate.set(&o)
			_, _, _, err := verifyReplayAgainstChain(anchors, start, storage.ReplayInputs{Epoch: 1, Round: 7, Inputs: []storage.ObservationInput{o}}, verify)
			require.Error(t, err)
			require.Contains(t, err.Error(), "the certified snapshot says")
		})
	}
	// Without the change the same set passes the anchor: an observation the import holds no certificate for is withheld, not refused, so the
	// rule here is the equality and not a blanket refusal of the position.
	verified, withheld, _, err := verifyReplayAgainstChain(anchors, start,
		storage.ReplayInputs{Epoch: 1, Round: 7, Inputs: []storage.ObservationInput{observation}}, verify)
	require.NoError(t, err)
	require.Empty(t, verified)
	require.NotNil(t, withheld)
}

// A replay is the past: the boundary's own position is not history an archive may rewrite, so an observation of it is refused before anything
// is read.
func TestRootCheckpointImportRefusesAnObservationAtTheBoundary(t *testing.T) {
	var blockHash, stateRoot [32]byte
	anchors := map[[2]uint64]replayAnchor{{1, 8}: {ShardRound: 8, UCTime: 1_001, ParentRound: 7, StateRoot: stateRoot, BlockHash: blockHash}}
	start := storage.ObservationID{Epoch: 1, Round: 8}
	at := storage.ObservationInput{RootEpoch: 1, RootRound: 8, ParentRound: 7, RootUCTime: 1_001,
		BlockHash: blockHash, StateRoot: stateRoot, ShardRound: 8}
	_, _, _, err := verifyReplayAgainstChain(anchors, start, storage.ReplayInputs{Epoch: 1, Round: 8, Inputs: []storage.ObservationInput{at}},
		func(storage.ObservationInput) error { return nil })
	require.ErrorContains(t, err, "is not before the start")
}
