package cmd

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// serveObservations posts one export request to the handler as a local operator would, and returns the response.
func serveObservations(t *testing.T, export func(uint64, uint64, uint64, uint64) (storage.ReplayInputs, error), body string) *httptest.ResponseRecorder {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/checkpoint/observations", checkpointObservationsHandler(export))
	req := httptest.NewRequest(http.MethodPost, "/api/v1/checkpoint/observations", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:4242"
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec
}

// The export endpoint serves the archive object itself, base64, plus the position and count so an operator can read it without decoding.
func TestCheckpointObservationsServesTheEncodedSet(t *testing.T) {
	inputs := []storage.ObservationInput{
		{RootEpoch: 2, RootRound: 448, ParentRound: 447, RootUCTime: 1_001, BlockHash: [32]byte{1}, StateRoot: [32]byte{2}, ShardRound: 88},
		{RootEpoch: 2, RootRound: 449, ParentRound: 448, RootUCTime: 1_002, BlockHash: [32]byte{3}, StateRoot: [32]byte{4}, ShardRound: 89},
	}
	set := storage.ReplayInputs{Epoch: 2, Round: 449, Inputs: inputs}
	var asked [4]uint64
	rec := serveObservations(t, func(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
		asked = [4]uint64{fromEpoch, fromRound, toEpoch, toRound}
		return set, nil
	}, `{"fromEpoch":2,"fromRound":448,"toEpoch":2,"toRound":449}`)

	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, [4]uint64{2, 448, 2, 449}, asked)
	var got struct {
		Epoch uint64 `json:"epoch"`
		Round uint64 `json:"round"`
		Count int    `json:"count"`
		Cbor  string `json:"cbor"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.EqualValues(t, 2, got.Epoch)
	require.EqualValues(t, 449, got.Round)
	require.Equal(t, len(inputs), got.Count)
	raw, err := base64.StdEncoding.DecodeString(got.Cbor)
	require.NoError(t, err)
	decoded, err := storage.DecodeReplayInputs(raw)
	require.NoError(t, err)
	require.Equal(t, set, decoded)
}

// A request the endpoint cannot read is a bad request, not a lookup that found nothing; and a range the root cannot serve keeps the export's
// own error, so the operator sees why.
func TestCheckpointObservationsRefusesWhatItCannotRead(t *testing.T) {
	for _, body := range []string{`nonsense`, `{"fromEpoch":0,"toEpoch":2,"toRound":449}`, `{"fromEpoch":1,"fromRound":1,"toEpoch":2,"toRound":449} trailing`} {
		rec := serveObservations(t, func(uint64, uint64, uint64, uint64) (storage.ReplayInputs, error) {
			t.Fatal("an unreadable request reached the export")
			return storage.ReplayInputs{}, nil
		}, body)
		require.Equal(t, http.StatusBadRequest, rec.Code, body)
	}

	rec := serveObservations(t, func(uint64, uint64, uint64, uint64) (storage.ReplayInputs, error) {
		return storage.ReplayInputs{}, storage.ErrObservationHistory
	}, `{"fromEpoch":1,"fromRound":1,"toEpoch":2,"toRound":449}`)
	require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	require.Contains(t, rec.Body.String(), storage.ErrObservationHistory.Error())
}
