package main

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// A prefix longer than the archive's page goes out as successive bounded pages, because the importer reads and reports per page.
func TestWriteRecordPagesSplitsALongPrefix(t *testing.T) {
	records := make([]rootrecords.Record, recordPage+1)
	for i := range records {
		records[i] = rootrecords.Record{Index: uint64(i), Kind: rootrecords.KindSessionClosed, Progress: uint64(i + 1), UCTime: uint64(i + 1)}
	}
	out := filepath.Join(t.TempDir(), "pages")
	require.NoError(t, writeRecordPages(records, out))
	pages, err := filepath.Glob(filepath.Join(out, "records-*.cbor"))
	require.NoError(t, err)
	require.Len(t, pages, 2)
	var got []rootrecords.Record
	for _, path := range pages {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var page []rootrecords.Record
		require.NoError(t, types.Cbor.Unmarshal(raw, &page))
		require.LessOrEqual(t, len(page), recordPage)
		got = append(got, page...)
	}
	require.Equal(t, records, got)
}

// A single page keeps the operator's file name: the short boundary stays one file.
func TestWriteRecordPagesKeepsOnePage(t *testing.T) {
	records := []rootrecords.Record{{Index: 0, Kind: rootrecords.KindSessionClosed, Progress: 1, UCTime: 1}}
	out := filepath.Join(t.TempDir(), "records-000.cbor")
	require.NoError(t, writeRecordPages(records, out))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	var page []rootrecords.Record
	require.NoError(t, types.Cbor.Unmarshal(raw, &page))
	require.Equal(t, records, page)
}

// The activation inventory of a deep boundary is packed into bounded pages: epoch 1,024 needs 1,023 bundles, which single files cannot carry
// within the manifest's file bound.
func TestActivationsWritesBoundedPages(t *testing.T) {
	dir := t.TempDir()
	for epoch := uint64(2); epoch <= 6; epoch++ {
		require.NoError(t, os.WriteFile(filepath.Join(dir, "bundle-"+string(rune('0'+epoch))+".cbor"), []byte{byte(epoch)}, 0o600))
	}
	out := filepath.Join(t.TempDir(), "activations")
	activations(dir, "bundle-%d.cbor", 2, 6, out, 2)
	pages, err := filepath.Glob(out + "-*.cbor")
	require.NoError(t, err)
	require.Len(t, pages, 3)
	var got [][]byte
	for _, path := range pages {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var page [][]byte
		require.NoError(t, types.Cbor.Unmarshal(raw, &page))
		got = append(got, page...)
	}
	require.Equal(t, [][]byte{{2}, {3}, {4}, {5}, {6}}, got)
}

// The signed history pages in epoch order, and the whole of it is what the importer verifies.
func TestHistoryWritesBoundedPages(t *testing.T) {
	dir := t.TempDir()
	entries := make([][]byte, 5)
	out := filepath.Join(t.TempDir(), "history")
	for i := range entries {
		entries[i] = []byte{byte(i + 1)}
		require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("e%02d.cbor", i+1)), entries[i], 0o600))
	}
	history(dir, out, 2)
	pages, err := filepath.Glob(out + "-*.cbor")
	require.NoError(t, err)
	require.Len(t, pages, 3)
	var got [][]byte
	for _, path := range pages {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var page [][]byte
		require.NoError(t, types.Cbor.Unmarshal(raw, &page))
		got = append(got, page...)
	}
	require.Equal(t, entries, got)
}

// chainOf builds a deterministic source log of n records and the state that commits it, so a test can name a prefix by its count and tip.
func chainOf(t *testing.T, n uint64) ([]rootrecords.Record, rootrecords.State) {
	return chainFrom(t, 0, n)
}

// chainFrom is chainOf with a different starting identity, for a log that is not the store's.
func chainFrom(t *testing.T, first, n uint64) ([]rootrecords.Record, rootrecords.State) {
	st := rootrecords.NewState(1, 1)
	records := make([]rootrecords.Record, 0, n)
	for i := first; i < first+n; i++ {
		var id [32]byte
		binary.BigEndian.PutUint64(id[:], i+1)
		next, rec, err := st.SessionClosed(id, 1+(i-first), 1+(i-first))
		require.NoError(t, err)
		st = next
		records = append(records, rec)
	}
	return records, st
}

// storeOf writes the records into a root store and returns its path.
func storeOf(t *testing.T, records ...rootrecords.Record) string {
	path := filepath.Join(t.TempDir(), "rootchain.db")
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	require.NoError(t, db.AppendRecords(records))
	require.NoError(t, db.Close())
	return path
}

// openReadOnly is how the command opens the operator's copy: it never initializes the schema or takes a writer lock.
func openReadOnly(t *testing.T, path string) storage.BoltDB {
	db, err := storage.OpenBoltStorageReadOnly(path)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	return db
}

func recordPages(t *testing.T, dir string) []string {
	pages, err := filepath.Glob(filepath.Join(dir, "records-*.cbor"))
	require.NoError(t, err)
	require.NotEmpty(t, pages)
	return pages
}

func readPages(t *testing.T, dir string) []rootrecords.Record {
	var got []rootrecords.Record
	for _, path := range recordPages(t, dir) {
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		var page []rootrecords.Record
		require.NoError(t, types.Cbor.Unmarshal(raw, &page))
		got = append(got, page...)
	}
	return got
}

// The prefix is exactly the boundary's Count records from index 0, whether the store's head is the boundary or later: the store is ahead
// whenever the bundle and the copy are taken at different moments.
func TestRecordsFromPositionWritesTheExactBoundaryPrefix(t *testing.T) {
	for _, tc := range []struct {
		name            string
		store, boundary uint64
	}{
		{"at the boundary", 3, 3},
		{"ahead of the boundary", 5, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			records, _ := chainOf(t, tc.store)
			_, boundary := chainOf(t, tc.boundary)
			out := t.TempDir()
			require.NoError(t, recordsFromPosition(openReadOnly(t, storeOf(t, records...)), boundary, 0, out))
			require.Equal(t, records[:tc.boundary], readPages(t, out))
		})
	}
}

// A copy taken before the boundary committed is refused with both numbers, never written short.
func TestRecordsFromPositionRefusesAShortStore(t *testing.T) {
	records, _ := chainOf(t, 3)
	_, boundary := chainOf(t, 5)
	err := recordsFromPosition(openReadOnly(t, storeOf(t, records...)), boundary, 0, filepath.Join(t.TempDir(), "records-000.cbor"))
	require.ErrorContains(t, err, "retains 3 records, fewer than the boundary's 5")
}

// A store from another history of the same length is refused on the tip, before any page is written.
func TestRecordsFromPositionRefusesAnotherHistory(t *testing.T) {
	records, _ := chainFrom(t, 0, 3)
	_, foreign := chainFrom(t, 100, 3)
	out := filepath.Join(t.TempDir(), "records-000.cbor")
	err := recordsFromPosition(openReadOnly(t, storeOf(t, records...)), foreign, 0, out)
	require.ErrorContains(t, err, "the store's prefix ends at")
	_, statErr := os.Stat(out)
	require.True(t, os.IsNotExist(statErr))
}

// A hole or a tampered record in the copy is refused by the verification from index 0, even when the count and tip were chosen to match.
func TestRecordsFromPositionRefusesALogThatDoesNotVerify(t *testing.T) {
	bad := rootrecords.Record{Kind: rootrecords.KindSessionClosed}
	bad.ID = rootrecords.RecordID(bad.Index, bad.Predecessor, bad.Kind, bad.Progress, bad.UCTime, bad.Data)
	position := rootrecords.State{Count: 1, Tip: bad.ID}
	err := recordsFromPosition(openReadOnly(t, storeOf(t, bad)), position, 0, filepath.Join(t.TempDir(), "records-000.cbor"))
	require.ErrorContains(t, err, "does not verify")
}

// A boundary that commits no records needs no page; the importer refuses an empty page, so none may be written.
func TestRecordsFromPositionWritesNothingForAnEmptyPrefix(t *testing.T) {
	out := filepath.Join(t.TempDir(), "records-000.cbor")
	require.NoError(t, recordsFromPosition(openReadOnly(t, storeOf(t)), rootrecords.State{}, 0, out))
	_, err := os.Stat(out)
	require.True(t, os.IsNotExist(err))
}

// The optional count is a cross-check against the bundle, never the source of the prefix.
func TestRecordsFromPositionRefusesACountThatIsNotTheBoundarys(t *testing.T) {
	records, boundary := chainOf(t, 3)
	err := recordsFromPosition(openReadOnly(t, storeOf(t, records...)), boundary, 2, filepath.Join(t.TempDir(), "records-000.cbor"))
	require.ErrorContains(t, err, "--count 2 is not the boundary's 3")
}

// An existing directory always gets named pages, so the runbook can glob records-*.cbor even for a one-page prefix.
func TestWriteRecordPagesWritesOnePageIntoADirectory(t *testing.T) {
	dir := t.TempDir()
	records := []rootrecords.Record{{Index: 0, Kind: rootrecords.KindSessionClosed, Progress: 1, UCTime: 1}}
	require.NoError(t, writeRecordPages(records, dir))
	require.FileExists(t, filepath.Join(dir, "records-000.cbor"))
}

// positionOf is the boundary's own Control.Pos: Count is the prefix length, Tip the identifier its last record must have, and an empty
// position is a generation that projects no records (or a genesis boundary), not an error.
func TestPositionOfReadsTheBoundarysControlPos(t *testing.T) {
	_, boundary := chainOf(t, 3)
	got, err := positionOf(&abdrc.CommittedBlock{Control: &handoffstate.ControlState{Pos: boundary.Bytes()}})
	require.NoError(t, err)
	require.Equal(t, boundary.Count, got.Count)
	require.Equal(t, boundary.Tip, got.Tip)
	require.Equal(t, boundary.First, got.First)
}

func TestPositionOfNoPosIsEmpty(t *testing.T) {
	got, err := positionOf(&abdrc.CommittedBlock{Control: &handoffstate.ControlState{}})
	require.NoError(t, err)
	require.Zero(t, got.Count)
}

func TestPositionOfRefusesANilSnapshot(t *testing.T) {
	_, err := positionOf(nil)
	require.Error(t, err)
}

func TestPositionOfRefusesAnInvalidState(t *testing.T) {
	_, err := positionOf(&abdrc.CommittedBlock{Control: &handoffstate.ControlState{Pos: []byte{0x01}}})
	require.Error(t, err)
}
