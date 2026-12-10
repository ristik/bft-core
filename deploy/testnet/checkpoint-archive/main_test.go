package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// A prefix longer than the archive's page goes out as successive bounded pages, because the importer reads and reports per page.
func TestWriteRecordPagesSplitsALongPrefix(t *testing.T) {
	records := make([]rootrecords.Record, recordPage+1)
	for i := range records {
		records[i] = rootrecords.Record{Index: uint64(i), Kind: rootrecords.KindSessionClosed, Progress: uint64(i + 1), UCTime: uint64(i + 1)}
	}
	out := filepath.Join(t.TempDir(), "pages")
	writeRecordPages(records, out)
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
	writeRecordPages(records, out)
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
