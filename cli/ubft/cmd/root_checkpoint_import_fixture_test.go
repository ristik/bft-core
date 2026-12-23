package cmd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/encoding/word"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// checkpointImportFixture is one exported boundary in a directory of its own, together with the two commands a test drives against it: the
// export that fills its archive, and the import that installs a follower home from it.
type checkpointImportFixture struct {
	dir, archive string
	fixture      *q3fixture.Fixture
	entryID      [32]byte
	descriptor   checkpoint.Descriptor
	bundle       q3active.Bundle
	record       rootrecords.Record
	records      []rootrecords.Record
	genesisID    string
	configID     string
	genesisTrust string
	genesisFile  string
	entryFile    string
	// history is what --history names: the entry files in order, or a page of them.
	history string
	// replay is the archive's duty-input object: historical certified EVM observations the importer stages in the observer's queue.
	replay     []storage.ObservationInput
	shardConf  string
	extraConf  string
	identities string
}

func newCheckpointImportFixture(t *testing.T) *checkpointImportFixture {
	t.Helper()
	return newCheckpointImportFixturePrefix(t, 1)
}

// newCheckpointImportFixturePrefix is the fixture of a boundary whose committed source state already holds prefix records, so a test can
// cross the archive's one-page bound.
func newCheckpointImportFixturePrefix(t *testing.T, prefix int) *checkpointImportFixture {
	t.Helper()
	return newCheckpointImportFixtureWith(t, prefix, q3fixture.Options{Assignment: true, Params: map[string]string{epochtrust.CouplingParam: "true"}})
}

func newCheckpointImportFixtureWith(t *testing.T, prefix int, opts q3fixture.Options) *checkpointImportFixture {
	t.Helper()
	out := &checkpointImportFixture{dir: t.TempDir()}
	out.archive = filepath.Join(out.dir, "archive")
	require.NoError(t, os.Mkdir(out.archive, 0o700))
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(out.dir, name)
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
	prev := empty
	for i := 0; i < prefix; i++ {
		r := rootrecords.Record{Index: uint64(i), Predecessor: prev, Kind: rootrecords.KindSessionClosed, Progress: uint64(i + 1), UCTime: uint64(i + 1),
			Data: bytes.Repeat([]byte{byte(i)}, 32)}
		r.ID = rootrecords.RecordID(r.Index, prev, r.Kind, r.Progress, r.UCTime, r.Data)
		prev = r.ID
		out.records = append(out.records, r)
	}
	out.record = out.records[0]
	pos := rootrecords.State{Epoch: 1, First: 1, Count: uint64(prefix), Tip: prev, LastProgress: uint64(prefix), LastTime: uint64(prefix)}
	opts.Checkpoint, opts.Frozen, opts.SourceState = true, frozen[:], pos.Bytes()
	opts.ExtraShards = []q3fixture.ExtraShard{{Partition: 11, TypeID: 1, Validators: 1}}
	out.fixture = q3fixture.New(t, opts)
	f := out.fixture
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
	out.entryID = entryID
	d, err := state.Descriptor(genesisID)
	require.NoError(t, err)
	out.descriptor = d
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
	out.genesisFile = write("genesis.cbor", genesisBytes)
	out.entryFile = write("successor.cbor", entryBytes)
	out.genesisTrust = write("genesis.json", jsonData(f.Old))
	out.shardConf = write("evm.json", jsonData(f.ShardConf))
	out.extraConf = write("extra.json", jsonData(f.ExtraConfs[0]))
	out.identities = write("identities.json", jsonData(f.Incumbent))
	out.genesisID = fmt.Sprintf("%x", genesisID)
	out.configID = fmt.Sprintf("0x%x", f.Protocol().Identity())
	// the snapshot is H, a block of a chain: it extends the certificate of the round before it, so its parent round is that round
	at := f.Snapshot.Block
	at.Qc = f.CertifyBlock(t, at.Round-1, at.Round-2, at.Timestamp-1, bytes.Repeat([]byte{0x3c}, 32))
	out.bundle = q3active.Bundle{Envelope: f.EnvelopeBytes, Snapshot: f.Snapshot, Candidate: f.Candidate}
	out.history = out.genesisFile + "," + out.entryFile
	return out
}

// inclusionProof is the boundary snapshot's EVM leaf with its paths, as a block that held that shard state carries it, and the unicity tree
// root those paths lead to: the root a block's certificate has to sign for the proof to hold. Every block of these tests that holds the
// boundary's shard state holds the snapshot's tree, so the root is the snapshot's own.
func (c *checkpointImportFixture) inclusionProof(t *testing.T) (*storage.ObservationProof, []byte) {
	t.Helper()
	leaf := c.fixture.Snapshot.ShardInfo[0]
	require.NotNil(t, leaf.UC)
	require.NotNil(t, leaf.UC.UnicitySeal)
	uc := *leaf.UC
	uc.UnicitySeal = nil
	return &storage.ObservationProof{IR: leaf.IR, UC: &uc, TR: leaf.TR}, bytes.Clone(leaf.UC.UnicitySeal.Hash)
}

// export fills the archive with an activation and the record pages of the boundary's prefix, as `root-node checkpoint-export` does: the import
// reads nothing else.
func (c *checkpointImportFixture) export(t *testing.T, bundle q3active.Bundle, records []rootrecords.Record) {
	t.Helper()
	c.exportPaged(t, bundle, records, false)
}

// exportPaged is export with the inventories in the other accepted form: paged history and activation files instead of one of each.
func (c *checkpointImportFixture) exportPaged(t *testing.T, bundle q3active.Bundle, records []rootrecords.Record, paged bool) {
	t.Helper()
	act, err := q3active.EncodeBundle(bundle)
	require.NoError(t, err)
	var files []string
	page := func(name string, v any) {
		t.Helper()
		raw, err := types.Cbor.Marshal(v)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(c.archive, name), raw, 0o600))
	}
	name := func(role, file string) {
		files = append(files, "--file", role+"="+file)
	}
	if paged {
		page("activation-000.cbor", [][]byte{act})
		genesisRaw, err := os.ReadFile(filepath.Join(c.archive, "history.cbor"))
		require.NoError(t, err)
		var encoded [][]byte
		require.NoError(t, types.Cbor.Unmarshal(genesisRaw, &encoded))
		for i, b := range encoded {
			page(fmt.Sprintf("history-%03d.cbor", i), [][]byte{b})
			name("history-page", fmt.Sprintf("history-%03d.cbor", i))
		}
		name("activation-page", "activation-000.cbor")
	} else {
		require.NoError(t, os.WriteFile(filepath.Join(c.archive, "activation.cbor"), act, 0o600))
		name("history", "history.cbor")
		name("activation", "activation.cbor")
	}
	if len(c.replay) > 0 {
		in := storage.ReplayInputs{Inputs: c.replay}
		last := c.replay[len(c.replay)-1]
		in.Epoch, in.Round = last.RootEpoch, last.RootRound
		raw, err := in.Encode()
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(c.archive, "duty-input.cbor"), raw, 0o600))
		name("duty-input", "duty-input.cbor")
	}
	for i, chunk := range recordPages(records) {
		file := fmt.Sprintf("records-%03d.cbor", i)
		page(file, chunk)
		name("record-page", file)
	}
	_, err = runCLI(t, append([]string{"root-node", "checkpoint-export", "--dir", c.archive, "--network", "5", "--utb-genesis-id", c.genesisID,
		"--config-id", c.configID, "--entry-id", fmt.Sprintf("%x", c.entryID), "--file", "sidecar=sidecar.cbor"}, files...)...)
	require.NoError(t, err)
}

// usePagedHistory makes --history a page of the two signed entries instead of two files: the same history in the form an archive uses when a
// lineage is too deep for one file per epoch.
func (c *checkpointImportFixture) usePagedHistory(t *testing.T) {
	t.Helper()
	genesis, err := os.ReadFile(c.genesisFile)
	require.NoError(t, err)
	entry, err := os.ReadFile(c.entryFile)
	require.NoError(t, err)
	page, err := types.Cbor.Marshal([][]byte{genesis, entry})
	require.NoError(t, err)
	path := filepath.Join(c.dir, "history-input.cbor")
	require.NoError(t, os.WriteFile(path, page, 0o600))
	c.history = path
}

// recordPages splits records into the archive's bounded pages (rootArchiveRecordPage per page).
func recordPages(records []rootrecords.Record) [][]rootrecords.Record {
	var pages [][]rootrecords.Record
	for start := 0; start < len(records); start += rootArchiveRecordPage {
		pages = append(pages, records[start:min(start+rootArchiveRecordPage, len(records))])
	}
	return pages
}

// importHome runs the importer for the exported boundary into a follower home that must not exist yet.
func (c *checkpointImportFixture) importHome(t *testing.T, home string) error {
	t.Helper()
	return c.importHomeFrom(t, home, c.archive)
}

// importHomeFrom is importHome with the archive copies named explicitly, in the order selection should try them.
func (c *checkpointImportFixture) importHomeFrom(t *testing.T, home string, dirs ...string) error {
	t.Helper()
	args := []string{"root-node", "checkpoint-import", "--network", "5", "--utb-genesis-id", c.genesisID,
		"--config-id", c.configID, "--confirmed-entry-id", fmt.Sprintf("%x", c.entryID), "--target-home", home,
		"--genesis", c.genesisTrust, "--genesis-entry", c.genesisFile, "--history", c.history,
		"--shard-conf", c.shardConf + "," + c.extraConf}
	if c.identities != "" {
		args = append(args, "--genesis-identities", c.identities)
	}
	for _, dir := range dirs {
		args = append(args, "--archive", dir)
	}
	_, err := runCLI(t, args...)
	return err
}

// requirePublishedHome holds a follower home to hold exactly the verified boundary: the follower marker, the epoch anchor and the one record
// the boundary projected.
func (c *checkpointImportFixture) requirePublishedHome(t *testing.T, home string) {
	t.Helper()
	require.FileExists(t, filepath.Join(home, rootCheckpointProvenanceName))
	db, err := storage.NewBoltStorage(filepath.Join(home, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	marker, err := db.CheckpointFollowerEntry()
	require.NoError(t, err)
	require.Equal(t, c.entryID, marker)
	anchor, err := db.ReadEpochAnchorSafety()
	require.NoError(t, err)
	require.EqualValues(t, c.descriptor.NextEpoch, anchor.Epoch)
	require.Equal(t, c.descriptor.HandoffRoot[:], []byte(anchor.StateRoot))
	records, err := db.Records(0, len(c.records))
	require.NoError(t, err)
	require.Equal(t, c.records, records)
}

// certified gives each observation the certificate of its own root block, signed by the epoch's committee: the position, parent and time
// the observation states, as an incumbent's queue carries them. An observation of the boundary's EVM block also gets that block's inclusion
// proof, and its certificate signs the root the proof leads to; any other observation is left unproven.
func (c *checkpointImportFixture) certified(t *testing.T, set []storage.ObservationInput) []storage.ObservationInput {
	t.Helper()
	proof, root := c.inclusionProof(t)
	for i := range set {
		blockRoot := bytes.Repeat([]byte{byte(set[i].RootRound)}, 32)
		if bytes.Equal(set[i].BlockHash[:], proof.IR.BlockHash) && bytes.Equal(set[i].StateRoot[:], proof.IR.Hash) {
			set[i].Proof, blockRoot = proof, root
		}
		set[i].QC = c.fixture.CertifyBlock(t, set[i].RootRound, set[i].ParentRound, set[i].RootUCTime, blockRoot)
	}
	return set
}

// snapshotObservation is the observation of the boundary's sealed snapshot block, every field from that block: an archive's set ends with it.
func (c *checkpointImportFixture) snapshotObservation() storage.ObservationInput {
	at, ir := c.fixture.Snapshot.Block, c.fixture.Snapshot.ShardInfo[0].IR
	return storage.ObservationInput{RootEpoch: at.Epoch, RootRound: at.Round, ParentRound: at.GetParentRound(), RootUCTime: at.Timestamp,
		BlockHash: [32]byte(ir.BlockHash), StateRoot: [32]byte(ir.Hash), ShardRound: ir.RoundNumber}
}
