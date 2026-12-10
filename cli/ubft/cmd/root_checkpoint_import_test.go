package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/encoding/word"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestRootCheckpointImportPublishesOnlyVerifiedState(t *testing.T) {
	dir := t.TempDir()
	archive := filepath.Join(dir, "archive")
	require.NoError(t, os.Mkdir(archive, 0o700))
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0o600))
		return path
	}
	jsonData := func(v any) []byte {
		t.Helper()
		b, err := json.Marshal(v)
		require.NoError(t, err)
		return b
	}
	var empty [32]byte
	header, err := rlp.EncodeToBytes([]any{empty, empty, [20]byte{}, bytes.Repeat([]byte{0x37}, 32), empty, empty, [256]byte{},
		uint64(0), uint64(93), uint64(100), uint64(0), uint64(1), []byte(nil), empty, [8]byte{}, uint64(0), empty, uint64(0), uint64(0), empty})
	require.NoError(t, err)
	frozen := word.Keccak(header)
	record := rootrecords.Record{Kind: rootrecords.KindSessionClosed, Progress: 1, UCTime: 1, Data: bytes.Repeat([]byte{1}, 32)}
	record.ID = rootrecords.RecordID(0, empty, record.Kind, record.Progress, record.UCTime, record.Data)
	pos := rootrecords.State{Epoch: 1, First: 1, Count: 1, Tip: record.ID, LastProgress: 1, LastTime: 1}
	f := q3fixture.New(t, q3fixture.Options{Checkpoint: true, Frozen: frozen[:], SourceState: pos.Bytes(), ExtraShards: []q3fixture.ExtraShard{{Partition: 11, TypeID: 1, Validators: 1}}})
	genesis, err := utb.BuildUnsigned(nil, utb.FromProjection(f.Old))
	require.NoError(t, err)
	genesisID, err := genesis.EntryID()
	require.NoError(t, err)
	leaf := f.Snapshot.ShardInfo[0]
	state := checkpoint.State{Record: f.Proof.Record, FrozenParent: frozen[:], Root: f.Proof.CommitQC.LedgerCommitInfo.Hash, Partition: leaf.Partition,
		Shard: leaf.Shard, ConfHash: leaf.ShardConfHash, IR: leaf.IR}
	projection := f.History.Tip().Projection()
	entry, err := checkpoint.Successor(checkpoint.Checkpoint, genesis, utb.FromProjection(projection), &state)
	require.NoError(t, err)
	entry.Signatures = f.Proof.Endorsement.UTB.Signatures
	require.NoError(t, entry.VerifySuccessor(genesis))
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	d, err := state.Descriptor(genesisID)
	require.NoError(t, err)
	descriptor, err := d.Encode()
	require.NoError(t, err)
	sidecar, err := checkpoint.Export(checkpoint.Evidence{Descriptor: descriptor, Body: f.Body.Encode(), Commit: f.Proof, Config: f.ShardConf,
		InputRecord: leaf.IR, TRHash: leaf.UC.TRHash, ShardTree: leaf.UC.ShardTreeCertificate, UnicityTree: leaf.UC.UnicityTreeCertificate, Header: header}, checkpoint.Limits{})
	require.NoError(t, err)
	genesisBytes, err := genesis.MarshalCBOR()
	require.NoError(t, err)
	entryBytes, err := entry.MarshalCBOR()
	require.NoError(t, err)
	archiveHistory, err := types.Cbor.Marshal([][]byte{genesisBytes, entryBytes})
	require.NoError(t, err)
	write("archive/sidecar.cbor", sidecar)
	write("archive/history.cbor", archiveHistory)
	genesisFile := write("genesis.cbor", genesisBytes)
	entryFile := write("successor.cbor", entryBytes)
	genesisTrust := write("genesis.json", jsonData(f.Old))
	shardConf := write("evm.json", jsonData(f.ShardConf))
	extraConf := write("extra.json", jsonData(f.ExtraConfs[0]))
	config := f.Protocol().Identity()
	export := func(t *testing.T, bundle q3active.Bundle, records []rootrecords.Record) {
		t.Helper()
		act, err := q3active.EncodeBundle(bundle)
		require.NoError(t, err)
		page, err := types.Cbor.Marshal(records)
		require.NoError(t, err)
		write("archive/activation.cbor", act)
		write("archive/records.cbor", page)
		_, err = runCLI(t, "root-node", "checkpoint-export", "--dir", archive, "--network", "5", "--utb-genesis-id", fmt.Sprintf("%x", genesisID),
			"--config-id", fmt.Sprintf("%x", config), "--entry-id", fmt.Sprintf("%x", entryID), "--file", "sidecar=sidecar.cbor", "--file", "history=history.cbor",
			"--file", "activation=activation.cbor", "--file", "record-page=records.cbor")
		require.NoError(t, err)
	}
	importArchive := func(t *testing.T, target string) error {
		t.Helper()
		_, err := runCLI(t, "root-node", "checkpoint-import", "--network", "5", "--utb-genesis-id", fmt.Sprintf("%x", genesisID),
			"--config-id", fmt.Sprintf("%x", config), "--confirmed-entry-id", fmt.Sprintf("%x", entryID), "--archive", archive, "--target-home", target,
			"--genesis", genesisTrust, "--genesis-entry", genesisFile, "--history", genesisFile+","+entryFile, "--shard-conf", shardConf+","+extraConf)
		return err
	}
	bundle := q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}
	target := filepath.Join(dir, "follower")
	t.Run("missing shard", func(t *testing.T) {
		head := *f.Snapshot
		head.ShardInfo = head.ShardInfo[:1]
		bad := bundle
		bad.Snapshot = &head
		export(t, bad, []rootrecords.Record{record})
		require.ErrorContains(t, importArchive(t, target), "authenticate root activation")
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
		export(t, bad, []rootrecords.Record{record})
		require.ErrorContains(t, importArchive(t, target), "authenticate root activation")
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
		export(t, bad, []rootrecords.Record{record})
		require.ErrorContains(t, importArchive(t, target), "last certificate")
		_, err := os.Lstat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	t.Run("wrong record prefix", func(t *testing.T) {
		bad := record
		bad.Data = bytes.Repeat([]byte{2}, len(record.Data))
		bad.ID = rootrecords.RecordID(0, empty, bad.Kind, bad.Progress, bad.UCTime, bad.Data)
		export(t, bundle, []rootrecords.Record{bad})
		require.ErrorContains(t, importArchive(t, target), "record prefix differs")
		_, err := os.Lstat(target)
		require.ErrorIs(t, err, os.ErrNotExist)
	})
	export(t, bundle, []rootrecords.Record{record})
	require.NoError(t, importArchive(t, target))
	require.ErrorContains(t, importArchive(t, target), "already exists")
	require.FileExists(t, filepath.Join(target, rootCheckpointProvenanceName))
	db, err := storage.NewBoltStorage(filepath.Join(target, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	marker, err := db.CheckpointFollowerEntry()
	require.NoError(t, err)
	require.Equal(t, entryID, marker)
	anchor, err := db.ReadEpochAnchorSafety()
	require.NoError(t, err)
	require.EqualValues(t, d.NextEpoch, anchor.Epoch)
	require.Equal(t, d.HandoffRoot[:], []byte(anchor.StateRoot))
	records, err := db.Records(0, 1)
	require.NoError(t, err)
	require.Equal(t, []rootrecords.Record{record}, records)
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
