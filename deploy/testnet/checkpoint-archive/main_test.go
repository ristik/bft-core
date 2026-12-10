package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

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

// The export is the archive's own object: what the root serves is decoded, validated and written unchanged, and a root that refuses the
// range (or serves something its own validator would refuse) fails here rather than in the import.
func TestExportObservationsValidatesWhatTheRootServes(t *testing.T) {
	inputs := []storage.ObservationInput{
		{RootEpoch: 2, RootRound: 448, ParentRound: 447, RootUCTime: 1_001, BlockHash: [32]byte{1}, StateRoot: [32]byte{2}, ShardRound: 88},
		{RootEpoch: 2, RootRound: 449, ParentRound: 448, RootUCTime: 1_002, BlockHash: [32]byte{3}, StateRoot: [32]byte{4}, ShardRound: 89},
	}
	set := storage.ReplayInputs{Epoch: 2, Round: 449, Inputs: inputs}
	raw, err := set.Encode()
	require.NoError(t, err)

	var refused bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/api/v1/checkpoint/observations", r.URL.Path)
		require.Equal(t, http.MethodPost, r.Method)
		require.Equal(t, "application/json", r.Header.Get("Content-Type"))
		if refused {
			http.Error(w, "the store does not retain that observation history", http.StatusUnprocessableEntity)
			return
		}
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"epoch": 2, "round": 449, "count": len(inputs),
			"cbor": base64.StdEncoding.EncodeToString(raw)}))
	}))
	defer srv.Close()

	got, err := exportObservations(srv.URL, 2, 448, 2, 449)
	require.NoError(t, err)
	require.Equal(t, set, got)

	refused = true
	_, err = exportObservations(srv.URL, 2, 448, 2, 449)
	require.ErrorContains(t, err, "does not retain")
}

// A set the client cannot validate is refused even though the root served it: the tool never writes an object the importer would reject.
func TestExportObservationsRefusesASetWithAGap(t *testing.T) {
	inputs := []storage.ObservationInput{
		{RootEpoch: 2, RootRound: 448, ParentRound: 447, RootUCTime: 1_001, BlockHash: [32]byte{1}, StateRoot: [32]byte{2}, ShardRound: 88},
		{RootEpoch: 2, RootRound: 450, ParentRound: 449, RootUCTime: 1_003, BlockHash: [32]byte{3}, StateRoot: [32]byte{4}, ShardRound: 90},
	}
	set := storage.ReplayInputs{Epoch: 2, Round: 450, Inputs: inputs}
	raw, err := types.Cbor.Marshal(set)
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		require.NoError(t, json.NewEncoder(w).Encode(map[string]any{"epoch": 2, "round": 450, "count": len(inputs),
			"cbor": base64.StdEncoding.EncodeToString(raw)}))
	}))
	defer srv.Close()

	_, err = exportObservations(srv.URL, 2, 448, 2, 450)
	require.ErrorIs(t, err, storage.ErrReplayGap)
}

func TestParsePosition(t *testing.T) {
	epoch, round, err := parsePosition("2:449")
	require.NoError(t, err)
	require.EqualValues(t, 2, epoch)
	require.EqualValues(t, 449, round)
	for _, bad := range []string{"2", "2:449:1", "x:1", "2:y"} {
		_, _, err := parsePosition(bad)
		require.Error(t, err, bad)
	}
}
