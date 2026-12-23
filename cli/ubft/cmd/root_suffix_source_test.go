package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

// observation is one proved observation of the set a source serves: the certificate is structural (the CLI client does not verify it, the
// follower's manager does), but it is a complete proof so the set passes the client's own "carries its certificate" check.
func provedObservation(round uint64, block, state byte) storage.ObservationInput {
	var blockHash, stateRoot [32]byte
	blockHash[0], stateRoot[0] = block, state
	ir := &types.InputRecord{BlockHash: blockHash[:], Hash: stateRoot[:], RoundNumber: round}
	tr := &certification.TechnicalRecord{Round: round, Epoch: 2, Leader: "root1", StatHash: []byte{0x01}, FeeHash: []byte{0x02}}
	trHash, err := tr.Hash()
	if err != nil {
		panic(err)
	}
	return storage.ObservationInput{RootEpoch: 2, RootRound: round, ParentRound: round - 1, RootUCTime: 1000 + round,
		BlockHash: blockHash, StateRoot: stateRoot, ShardRound: round,
		Proof: &storage.ObservationProof{IR: ir, TR: tr,
			UC: &types.UnicityCertificate{Version: 1, InputRecord: ir, TRHash: trHash, UnicitySeal: &types.UnicitySeal{Version: 1, Epoch: 2, RootChainRoundNumber: round}}}}
}

// rpc serves one export the way a root's operator listener does, and returns a source that talks to it.
func suffixRPC(t *testing.T, export func(uint64, uint64, uint64, uint64) (storage.ReplayInputs, error)) suffixObservationSource {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("POST /api/v1/checkpoint/observations", checkpointObservationsHandler(export))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return suffixObservationSource{url: srv.URL, client: srv.Client()}
}

// The client reads the operator's export as the archive object it is: same range, same observations, in order.
func TestSuffixSourceReadsTheExportOfOneRange(t *testing.T) {
	set := storage.ReplayInputs{Epoch: 2, Round: 449, Inputs: []storage.ObservationInput{provedObservation(448, 0xaa, 0xbb), provedObservation(449, 0xcc, 0xdd)}}
	var asked [4]uint64
	source := suffixRPC(t, func(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
		asked = [4]uint64{fromEpoch, fromRound, toEpoch, toRound}
		return set, nil
	})
	got, err := source.SuffixObservations(t.Context(), 2, 448, 2, 449)
	require.NoError(t, err)
	require.Equal(t, [4]uint64{2, 448, 2, 449}, asked, "exactly the range the jump left unexecuted")
	require.Equal(t, set.Round, got.Round)
	require.Len(t, got.Inputs, 2)
	require.EqualValues(t, 448, got.Inputs[0].RootRound)
	require.EqualValues(t, 449, got.Inputs[1].RootRound)
	require.NotNil(t, got.Inputs[1].Proof)
}

// An answer that does not describe the object it carries is refused: an operator's log must not name one range while the follower stages
// another.
func TestSuffixSourceRefusesAnAnswerThatMismatchesItsObject(t *testing.T) {
	for name, set := range map[string]storage.ReplayInputs{
		"another position": {Epoch: 2, Round: 450, Inputs: []storage.ObservationInput{provedObservation(448, 1, 2), provedObservation(449, 3, 4)}},
		"another epoch":    {Epoch: 3, Round: 449, Inputs: []storage.ObservationInput{provedObservation(448, 1, 2), provedObservation(449, 3, 4)}},
		"fewer observations than it says": func() storage.ReplayInputs {
			s := storage.ReplayInputs{Epoch: 2, Round: 449, Inputs: []storage.ObservationInput{provedObservation(448, 1, 2), provedObservation(449, 3, 4)}}
			s.Inputs = s.Inputs[:1]
			return s
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := suffixRPC(t, func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return set, nil }).SuffixObservations(t.Context(), 2, 448, 2, 449)
			require.Error(t, err)
		})
	}
}

// A set that carries an observation without its certificate is refused here rather than staged: the follower would find nothing to verify it
// against and the queue would hold a round no authenticated evidence shows.
func TestSuffixSourceRefusesAnUnprovedSet(t *testing.T) {
	unproved := provedObservation(449, 1, 2)
	unproved.Proof = nil
	set := storage.ReplayInputs{Epoch: 2, Round: 449, Inputs: []storage.ObservationInput{{RootEpoch: 2, RootRound: 448, ParentRound: 447,
		BlockHash: [32]byte{9}, StateRoot: [32]byte{8}, ShardRound: 1}, unproved}}
	_, err := suffixRPC(t, func(_, _, _, _ uint64) (storage.ReplayInputs, error) { return set, nil }).SuffixObservations(t.Context(), 2, 448, 2, 449)
	require.ErrorIs(t, err, storage.ErrObservationUnproven)
}

// A source that answers with a refusal is refused with its reason, so the operator's log carries the source's own words.
func TestSuffixSourceReportsTheSourcesRefusal(t *testing.T) {
	_, err := suffixRPC(t, func(_, _, _, _ uint64) (storage.ReplayInputs, error) {
		return storage.ReplayInputs{}, storage.ErrObservationHistory
	}).
		SuffixObservations(t.Context(), 2, 448, 2, 449)
	require.ErrorContains(t, err, "the store does not retain that observation history")
}

// The flag builds locators only: a malformed one is refused at startup, a blank one is skipped, and an empty list is the default of a
// follower that reports the gap.
func TestSuffixSourcesComeFromOperatorRPCURLs(t *testing.T) {
	sources, err := suffixSourcesOf([]string{"http://127.0.0.1:8002/", "https://root2:8002", " "})
	require.NoError(t, err)
	require.Len(t, sources, 2)
	first, ok := sources[0].(suffixObservationSource)
	require.True(t, ok)
	require.Equal(t, "http://127.0.0.1:8002", first.Name())
	second, ok := sources[1].(suffixObservationSource)
	require.True(t, ok)
	require.Equal(t, "https://root2:8002", second.Name())

	empty, err := suffixSourcesOf(nil)
	require.NoError(t, err)
	require.Empty(t, empty)

	_, err = suffixSourcesOf([]string{"localhost:8002"})
	require.ErrorContains(t, err, "an operator RPC URL is http(s)://host:port")
	_, err = suffixSourcesOf([]string{"http://"})
	require.Error(t, err)
	_, err = checkSuffixSources([]string{""}, false)
	require.Error(t, err, "a list that names no source is refused rather than silently empty")
}

// A source is a locator this operator configured: a redirect is not followed, because it would let the source point the follower at a host nobody
// named, and a refusal's text and URL are what the local status endpoint and the log show, so credentials in the URL are stripped and a long
// answer is cut.
func TestSuffixSourceDoesNotFollowRedirectsAndRedactsItsLocator(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "this should never be reached", http.StatusTeapot)
	}))
	t.Cleanup(target.Close)
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/elsewhere", http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redirector.Close)

	sources, err := suffixSourcesOf([]string{redirector.URL})
	require.NoError(t, err)
	require.Len(t, sources, 1)
	plain := sources[0].(suffixObservationSource)
	_, err = plain.SuffixObservations(t.Context(), 2, 448, 2, 449)
	require.ErrorContains(t, err, "307")

	sources, err = suffixSourcesOf([]string{"http://operator:secret@" + redirector.Listener.Addr().String()})
	require.NoError(t, err)
	withCredentials := sources[0].(suffixObservationSource)
	require.NotContains(t, withCredentials.Name(), "secret")
	require.Contains(t, withCredentials.Name(), "redacted")
	_, err = withCredentials.SuffixObservations(t.Context(), 2, 448, 2, 449)
	require.NotContains(t, err.Error(), "secret", "the status endpoint must not carry the source's credentials")

	long := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(strings.Repeat("x", 4096)))
	})
	noisy := httptest.NewServer(long)
	t.Cleanup(noisy.Close)
	sources, err = suffixSourcesOf([]string{noisy.URL})
	require.NoError(t, err)
	_, err = sources[0].(suffixObservationSource).SuffixObservations(t.Context(), 2, 448, 2, 449)
	require.Error(t, err)
	require.Less(t, len(err.Error()), 400, "an answer's error text is an excerpt, not the whole body")
}
