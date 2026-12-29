package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	testobserve "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3process"
	"github.com/unicitynetwork/bft-core/monitoring"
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

func TestSignerCustodyVerifiesTimeoutAgainstCheckpointHistory(t *testing.T) {
	c := newCheckpointImportFixture(t)
	home := filepath.Join(c.dir, "follower")
	c.export(t, c.bundle, []rootrecords.Record{c.record})
	require.NoError(t, c.importHome(t, home))
	f := c.fixture
	history, err := f.NewHistory(t).VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	v, g, ok := history.Tip().Handoff()
	require.True(t, ok)
	anchor := &rctypes.EpochAnchor{GenesisID: g.ID(), Epoch: g.Epoch, Slot: g.Start - 1, StateRoot: v.Root}
	cfg, err := history.Signing(g.Epoch)
	require.NoError(t, err)
	tc := &rctypes.TimeoutCert{Timeout: rctypes.NewAnchorTimeout(g.Start, anchor), Scheme: cfg.Scheme, Signatures: map[string]*rctypes.TimeoutVote{}}
	for id, signer := range q3fixture.Signers(f.NewNodes) {
		msg := abdrc.NewTimeoutMsg(tc.Timeout, id, nil)
		require.NoError(t, msg.SignDomainBound(signer, cfg))
		require.NoError(t, tc.Add(id, tc.Timeout, msg.Signature))
	}
	flags := &signerCustodyFlags{base: &baseFlags{HomeDir: home, observe: testobserve.Default(t)}, protocolID: c.configID}
	genesis, err := history.UTBEntry(history.FirstEpoch())
	require.NoError(t, err)
	generation, err := genesis.EntryID()
	require.NoError(t, err)
	require.NoError(t, flags.verifyTransferRoundTC(tc, generation))
	t.Run("retry with protocol ID", func(t *testing.T) {
		node := f.NewNodes[0]
		keys := &KeyConf{AuthKey: Key{Algorithm: KeyAlgorithmSecp256k1, PrivateKey: node.PeerConf.KeyPair.PrivateKey}}
		// The checkpoint archive fixture has no validator registry. Use a
		// registry-backed follower with the same genesis and verified history.
		gen := custodyGen{tb: f.Old, id: "0x" + c.genesisID}
		dst := newCustodyHome(t, keys, gen, custodyOpts{kind: homeFollower})
		dest, err := parseCustodyHash("destination", custodyDest(t, dst))
		require.NoError(t, err)
		pub, err := node.Verifier.MarshalPublicKey()
		require.NoError(t, err)
		binding := signerjournal.Binding{Network: 5, Generation: generation, NodeID: node.PeerConf.ID.String(), Key: pub}
		raw, err := types.Cbor.Marshal(tc)
		require.NoError(t, err)
		state := signerjournal.SigningState{Epoch: g.Epoch, Marks: signerjournal.Marks{Voted: tc.GetRound() + 1}, RoundTC: raw}
		pkg, err := signerjournal.BuildTransfer(binding, node.Signer, state, dest)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "transfer.pkg")
		require.NoError(t, os.WriteFile(path, pkg, 0600))
		args := []string{"import", "--package", path, "--utb-genesis-id", gen.id,
			"--q3-journal-db", filepath.Join(home, q3JournalDBFileName)}
		_, err = custody(t, dst, args...)
		require.ErrorContains(t, err, "--utb-protocol-config-id")
		require.NoFileExists(t, filepath.Join(dst, signerjournal.FileName))
		_, err = custody(t, dst, append(args, "--utb-protocol-config-id", c.configID)...)
		require.NoError(t, err)
		journal, err := signerjournal.Open(dst, binding)
		require.NoError(t, err)
		defer journal.Close()
		kept, err := journal.RoundTC()
		require.NoError(t, err)
		require.Equal(t, raw, kept)
	})
	anchor.StateRoot[0] ^= 1
	require.ErrorIs(t, flags.verifyTransferRoundTC(tc, generation), rctypes.ErrEpochAnchor)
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
			// The store the crash left behind says whether its import finished: one interrupted between its activations, whose anchors passed
			// over the archive's history without owing it, is marked unfinished and never runs.
			db, err := storage.NewBoltStorage(filepath.Join(staged[0], rootDBFileName))
			require.NoError(t, err)
			through, unfinished, err := db.CheckpointImportPending()
			require.NoError(t, err)
			require.NoError(t, db.Close())
			require.Equal(t, stage != "publish", unfinished, "only the import's last write finishes it")
			if unfinished {
				require.Equal(t, c.descriptor.NextEpoch, through)
			}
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
	// The set a follower is handed is the committed chain up to the boundary's own position, each observation placed by its own block's
	// certificate and its shard state proved by the path to that block's unicity tree root. The shard is quiet: every round repeats the
	// boundary's block.
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	c.replay = c.certified(t, append(replayEndingAt(boundary, 2), c.snapshotObservation()))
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
	require.NotNil(t, pending[0].Proof, "the staged observation carries the proof of its shard state")
	gap, err := db.ReadReplayProofGap()
	require.NoError(t, err)
	require.Nil(t, gap, "every observation was proved")
	_, ok, err := db.UnverifiedReplay()
	require.NoError(t, err)
	require.False(t, ok, "nothing is withheld")

	// Re-staging the same set (a resumed import) adds nothing and disturbs nothing.
	added, err := db.StageObservations(c.replay)
	require.NoError(t, err)
	require.Zero(t, added)
}

// From the first observation that carries no inclusion proof, the rest of the set stays out of the observer's queue: it is recorded as the
// proof gap (and withheld), so the duty stays backfilling on it, while the proved prefix is staged.
func TestRootCheckpointImportLeavesAnUnprovedRangeOutOfTheQueue(t *testing.T) {
	c := newCheckpointImportFixture(t)
	boundary := c.fixture.Snapshot.ShardInfo[0].IR
	c.replay = c.certified(t, append(replayEndingAt(boundary, 2), c.snapshotObservation()))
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
	require.Equal(t, []uint64{c.replay[1].RootEpoch, 3, c.replay[2].RootEpoch, 4}, []uint64{gap.FromEpoch, gap.FromRound, gap.ToEpoch, gap.ToRound})
	withheld, ok, err := db.UnverifiedReplay()
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, 2, withheld.Count)
}

// An inclusion proof binds the observation's shard state to its own block: a path that does not lead to the root the block's certificate
// signs, a leaf under a configuration the import does not authenticate, and a repeat that carries another input record for the same block are
// all refused, never staged.
func TestRootCheckpointImportRefusesAProofThatDoesNotProveTheObservation(t *testing.T) {
	proved := func(t *testing.T) *checkpointImportFixture {
		c := newCheckpointImportFixture(t)
		c.replay = c.certified(t, append(replayEndingAt(c.fixture.Snapshot.ShardInfo[0].IR, 2), c.snapshotObservation()))
		return c
	}
	refused := func(t *testing.T, c *checkpointImportFixture, want string) {
		c.export(t, c.bundle, c.records)
		err := c.importHome(t, filepath.Join(c.dir, "follower"))
		require.Error(t, err)
		require.Contains(t, err.Error(), want)
	}
	t.Run("another block's root", func(t *testing.T) {
		c := proved(t)
		o := &c.replay[1]
		// the same leaf and paths, but the block's certificate signs another unicity tree root: the shard state was not that block's
		o.QC = c.fixture.CertifyBlock(t, o.RootRound, o.ParentRound, o.RootUCTime, bytes.Repeat([]byte{0x77}, 32))
		refused(t, c, "the shard's path leads to root")
	})
	t.Run("another shard's leaf", func(t *testing.T) {
		c := proved(t)
		forged := *c.replay[1].Proof
		uc := *forged.UC
		uc.TRHash = bytes.Repeat([]byte{0x55}, 32)
		forged.UC = &uc
		c.replay[1].Proof = &forged
		refused(t, c, "the technical record is not the one the certificate binds")
	})
	t.Run("an unauthenticated configuration", func(t *testing.T) {
		c := proved(t)
		forged := *c.replay[1].Proof
		uc := *forged.UC
		uc.ShardConfHash = bytes.Repeat([]byte{0x99}, 32)
		forged.UC = &uc
		c.replay[1].Proof = &forged
		refused(t, c, "which the import does not authenticate")
	})
	t.Run("another record for a repeated block", func(t *testing.T) {
		c := proved(t)
		forged := *c.replay[1].Proof
		ir := *forged.IR
		ir.RoundNumber++
		forged.IR = &ir
		c.replay[1].Proof = &forged
		refused(t, c, "the certificate certifies another input record")
	})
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
	// an inclusion proof would refuse the restated record by itself (it proves the shard round it was certified at); without one the set's
	// own identity rule still does
	c.replay[1].Proof = nil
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
	obs := func(epoch, round, parent uint64, proved bool) storage.ObservationInput {
		o := storage.ObservationInput{RootEpoch: epoch, RootRound: round, ParentRound: parent, RootUCTime: 1000 + round,
			BlockHash: [32]byte{byte(epoch), byte(round)}, StateRoot: [32]byte{byte(epoch), byte(round), 0x5a}, ShardRound: round}
		o.QC = &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{Epoch: epoch, RoundNumber: round, ParentRoundNumber: parent, Timestamp: o.RootUCTime}}
		if proved {
			o.Proof = consistentProof(t, o)
		}
		return o
	}
	s1, b := obs(1, 12, 11, true), obs(2, 21, 20, true)
	set := []storage.ObservationInput{obs(1, 11, 10, true), s1, obs(1, 13, 12, true), obs(1, 14, 13, false), obs(2, 20, 19, true), b}
	anchor := func(o storage.ObservationInput) replayAnchor {
		return replayAnchor{ShardRound: o.ShardRound, UCTime: o.RootUCTime, ParentRound: o.ParentRound, StateRoot: o.StateRoot, BlockHash: o.BlockHash}
	}
	anchors := map[[2]uint64]replayAnchor{{1, 12}: anchor(s1), {2, 21}: anchor(b)}
	// no Target: the inclusion paths are the storage judge's tests'; here the position and staging rules matter
	rng := storage.ReplayRange{Starts: map[uint64]uint64{2: 20}, Ends: map[uint64]storage.SegmentEnd{1: {Round: 12}, 2: {Round: 21}}, Final: 2}
	verify := func(*rctypes.QuorumCert) error { return nil }
	boundary := storage.ObservationID{Epoch: 2, Round: 21}
	inputs := func(in ...storage.ObservationInput) storage.ReplayInputs {
		return storage.ReplayInputs{Epoch: 2, Round: 21, Inputs: in}
	}

	verified, withheld, frozen, gap, err := verifyReplayAgainstChain(anchors, rng, boundary, inputs(set...), verify)
	require.NoError(t, err)
	require.Equal(t, []storage.ObservationInput{set[0], s1, set[4], b}, verified, "the tail is never staged, proved or not")
	require.Equal(t, []storage.UnverifiedReplay{{FromEpoch: 1, FromRound: 13, ToEpoch: 1, ToRound: 19, Count: 2}}, frozen, "S_1 is staged: its tail is frozen")
	require.Nil(t, withheld)
	require.Nil(t, gap)

	// the tail is a gap of the range even where the archive supplies none of it
	_, withheld, frozen, _, err = verifyReplayAgainstChain(anchors, rng, boundary, inputs(s1, set[4], b), verify)
	require.NoError(t, err)
	require.Equal(t, []storage.UnverifiedReplay{{FromEpoch: 1, FromRound: 13, ToEpoch: 1, ToRound: 19}}, frozen)
	require.Nil(t, withheld)

	// from the first observation without a proof, the rest is withheld and recorded as the proof gap; the tail of a staged S_1 stays frozen
	unproved := slices.Clone(set)
	unproved[4].Proof = nil
	verified, withheld, frozen, gap, err = verifyReplayAgainstChain(anchors, rng, boundary, inputs(unproved...), verify)
	require.NoError(t, err)
	require.Equal(t, []storage.ObservationInput{set[0], s1}, verified)
	require.Len(t, frozen, 1)
	require.Equal(t, []uint64{2, 20, 2, 21}, []uint64{withheld.FromEpoch, withheld.FromRound, withheld.ToEpoch, withheld.ToRound})
	require.Equal(t, 2, withheld.Count)
	require.Equal(t, &storage.ReplayProofGap{FromEpoch: 2, FromRound: 20, ToEpoch: 2, ToRound: 21}, gap)

	// without S_1 accounted for (unproved, so not staged) the tail is not frozen: it is withheld and blocks
	unproved = slices.Clone(set)
	unproved[1].Proof = nil
	verified, withheld, frozen, _, err = verifyReplayAgainstChain(anchors, rng, boundary, inputs(unproved...), verify)
	require.NoError(t, err)
	require.Equal(t, []storage.ObservationInput{set[0]}, verified)
	require.Empty(t, frozen)
	require.Equal(t, []uint64{1, 12, 2, 21}, []uint64{withheld.FromEpoch, withheld.FromRound, withheld.ToEpoch, withheld.ToRound})
	require.Equal(t, 5, withheld.Count, "12, 20 and 21 after the hole, and the two tail observations")

	// an old segment that stops before its sealed snapshot is short of its committed end, even at the snapshot's parent
	_, _, _, _, err = verifyReplayAgainstChain(anchors, rng, boundary, inputs(obs(1, 10, 9, true), obs(1, 11, 10, true), set[4], b), verify)
	require.ErrorIs(t, err, storage.ErrReplayGap)
}

// consistentProof is a proof that agrees with its observation (the input record, the certificate's record and the technical record's hash),
// with no tree paths: what validateReplayInputs checks, not what an inclusion check accepts.
func consistentProof(t *testing.T, o storage.ObservationInput) *storage.ObservationProof {
	t.Helper()
	ir := &types.InputRecord{Version: 1, RoundNumber: o.ShardRound, Epoch: 1, BlockHash: bytes.Clone(o.BlockHash[:]), Hash: bytes.Clone(o.StateRoot[:]),
		PreviousHash: bytes.Repeat([]byte{1}, 32), SummaryValue: []byte{1}, Timestamp: o.RootUCTime}
	tr := &certification.TechnicalRecord{Round: o.ShardRound + 1, Epoch: 1, Leader: "1", StatHash: []byte{1}, FeeHash: []byte{1}}
	trHash, err := tr.Hash()
	require.NoError(t, err)
	return &storage.ObservationProof{IR: ir, TR: tr, UC: &types.UnicityCertificate{Version: 1, InputRecord: ir, TRHash: trHash}}
}

func TestGovernedRootCheckpointImport(t *testing.T) {
	c := newCheckpointImportFixtureWith(t, 1, q3fixture.Options{Governed: true, Assignment: true, Weights: []uint64{20, 20, 20, 20}})
	target := filepath.Join(c.dir, "governed-follower")
	c.export(t, c.bundle, c.records)
	require.NoError(t, c.importHome(t, target))
	c.requirePublishedHome(t, target)

	// A new process opens the imported stores with only a transport key,
	// recovers the authenticated activation and serves its committed state.
	keys, err := generateKeys()
	require.NoError(t, err)
	require.NoError(t, writeJSONFile(filepath.Join(target, keyConfFileName), keys))
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	app := New(testobserve.NewFactory(t))
	app.baseCmd.SetArgs([]string{"--home", target, "root-node", "run", "--profile-3", "--q3-lane",
		"--trust-base", c.genesisTrust, "--utb-genesis", c.genesisFile, "--utb-genesis-id", "0x" + c.genesisID,
		"--utb-protocol-config-id", c.configID, "--genesis-identities", c.identities,
		"--shard-conf", c.shardConf + "," + c.extraConf, "--address", "/ip4/127.0.0.1/tcp/0", "--rpc-server-address", addr})
	done := make(chan error, 1)
	go func() { done <- app.Execute(ctx) }()
	var info roundInfoResponse
	client := &http.Client{Timeout: time.Second}
	var startupErr error
	exited := false
	require.Eventually(t, func() bool {
		select {
		case startupErr = <-done:
			exited = true
			return true
		default:
		}
		resp, err := client.Get("http://" + addr + "/api/v1/roundInfo")
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&info) == nil
	}, 10*time.Second, 100*time.Millisecond)
	require.False(t, exited, "root start exited before serving its checkpoint: %v", startupErr)
	require.GreaterOrEqual(t, info.RoundNumber, c.descriptor.OrderedRound)
	peersResp, err := client.Get("http://" + addr + peersPath)
	require.NoError(t, err)
	defer peersResp.Body.Close()
	var links []monitoring.NetworkPeers
	require.NoError(t, json.NewDecoder(peersResp.Body).Decode(&links))
	require.Len(t, links, 1)
	require.Equal(t, "root", links[0].Network)
	cancel()
	select {
	case err := <-done:
		if err != nil {
			require.ErrorIs(t, err, context.Canceled)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("checkpoint follower did not stop")
	}
}

func TestGovernedShardQualityAcrossHandoffAndColdStart(t *testing.T) {
	for _, same := range []bool{false, true} {
		t.Run(map[bool]string{false: "committee-change", true: "unchanged-native-repair"}[same], func(t *testing.T) {
			c := newCheckpointImportFixtureWith(t, 1, q3fixture.Options{Governed: true, Assignment: true, Weights: []uint64{20, 20, 20, 20}, SameCommitteeGenesis: same})
			f := c.fixture
			target := filepath.Join(c.dir, "checkpoint")
			c.export(t, c.bundle, c.records)
			require.NoError(t, c.importHome(t, target))
			// Authentic native successor UC/TR and the exact reset pair
			// whose hash the predecessor committed at H.
			cr, _ := f.SuccessorQualityCertificate(t)
			// Reopen from the completed on-disk journal, with no memoized
			// quality assignment or issuance context.
			db, err := boltdb.New(filepath.Join(target, q3JournalDBFileName))
			require.NoError(t, err)
			defer db.Close()
			rt, err := newRootQ3Runtime(db, f.Old, f.Protocol())
			require.NoError(t, err)
			root := q3process.NewRoot()
			root.Held[f.Claim.Epoch] = f.Claim
			require.NoError(t, rt.Attach(q3active.Participants{Root: root, Safety: rt.Trust(nil), Shard: rt.Trust(nil), Authority: rt.Trust(nil)}))
			require.NoError(t, rt.Recover(t.Context()))
			h, err := newShardQualityHistory(f.ShardConf, f.Old, c.identities, rt)
			require.NoError(t, err)
			require.NoError(t, h.verify(t.Context(), &cr.UC, &cr.Technical, cr.QualityPair))
			old := f.Snapshot.ShardInfo[0]
			hash, err := f.ShardConf.Hash(crypto.SHA256)
			require.NoError(t, err)
			require.NoError(t, old.UC.Verify(f.Old, crypto.SHA256, f.ShardConf.PartitionID, f.ShardConf.ShardID, hash))
			// A cold verifier can also reconstruct an earlier issuance
			// from its authenticated historical committee.
			h, err = newShardQualityHistory(f.ShardConf, f.Old, c.identities, rt)
			require.NoError(t, err)
			require.NoError(t, h.verify(t.Context(), old.UC, old.TR, old.LastQualityPair))
		})
	}
}
