package cmd

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/monitoring"
)

// peerNodes serves the missing connections of a root node (under /root) and of a shard node (under /shard).
func peerNodes(t *testing.T, root, shard []string) string {
	t.Helper()
	mux := http.NewServeMux()
	for network, missing := range map[string][]string{"root": root, "shard": shard} {
		mux.HandleFunc("GET /"+network+peersPath, func(w http.ResponseWriter, r *http.Request) {
			require.Equal(t, "1", r.URL.Query().Get("dial"))
			set := monitoring.NetworkPeers{Network: network, Expected: 4}
			for _, id := range missing {
				set.Missing = append(set.Missing, monitoring.MissingPeer{PeerID: id, Since: time.Now().Add(-12 * time.Minute)})
			}
			_ = json.NewEncoder(w).Encode([]monitoring.NetworkPeers{set})
		})
	}
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// status, doctor and apply name a committee member this validator's nodes cannot reach, and are not "ok" about it (#1828).
func TestValidatorNamesAnUnreachableCommitteeMember(t *testing.T) {
	chain, url := fakeNetwork(t)
	chain.Mu.Lock()
	chain.HeadTime = uint64(time.Now().Unix()) // #nosec G115
	chain.Mu.Unlock()
	nodes := peerNodes(t, []string{"genesis-root-2", "left-the-committee"}, []string{"genesis-evm-2"})
	home := initHome(t, url, "--shard-rpc", nodes+"/shard")

	out, err := runValidator(t, home, "status", "--json", "--sample", "0", "--root-rpc", nodes+"/root")
	require.NoError(t, err, out)
	var report validatorStatusReport
	require.NoError(t, json.Unmarshal([]byte(out), &report), out)
	require.Equal(t, "warning", report.Verdict, out)
	require.Equal(t, []string{"root", "shard"}, report.Links.Checked)
	require.Len(t, report.Links.Missing, 1, "one member on two networks; a peer outside the committee is not reported")
	missing := report.Links.Missing[0]
	require.EqualValues(t, 2, missing.Validator)
	require.Equal(t, []string{"root", "shard"}, missing.Networks)
	require.Nil(t, missing.SignedRecently, "no certificate could be read")
	require.Len(t, report.Findings, 1)
	require.Equal(t, "peer_unreachable", report.Findings[0].Code)
	for _, want := range []string{"validator 2", "not reachable from here", "for 12m", "last-signed-uc", "genesis-root-2"} {
		require.Contains(t, report.Findings[0].Message, want)
	}

	out, err = runValidator(t, home, "doctor", "--root-rpc", nodes+"/root")
	require.Contains(t, out, "[WARN] direct links", "%v", err)
	require.Contains(t, out, "validator 2")

	out, err = runValidator(t, initHome(t, url), "apply", "--dry-run", "--root-rpc", nodes+"/root")
	require.NoError(t, err, "a warning does not stop apply: %s", out)
	require.Contains(t, out, "WARNING: validator 2")

	// a node that does not answer, or predates the endpoint, is said to be unchecked and does not change the verdict
	gone := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(gone.Close)
	out, err = runValidator(t, initHome(t, url, "--shard-rpc", gone.URL), "status", "--sample", "0")
	require.NoError(t, err, out)
	require.Contains(t, out, "direct connections not checked, shard: answered 404")
	require.Contains(t, out, "verdict: ok")
}

func TestMissingLinkSaysWhetherTheMemberRuns(t *testing.T) {
	l := missingLink{Validator: 5, PeerIDs: []string{"p"}, Networks: []string{"root"}, Since: time.Now()}
	for signed, want := range map[bool]string{true: "it is running", false: "may be down for everybody"} {
		l.SignedRecently = &signed
		require.Contains(t, l.message(time.Now()), want)
	}
}

func TestLinkVerdict(t *testing.T) {
	ok, detail, fix := linkVerdict(&linkReport{Checked: []string{"root"}})
	require.True(t, ok)
	require.Empty(t, fix)
	require.Contains(t, detail, "reachable")
	_, _, fix = linkVerdict(&linkReport{NotChecked: []string{"root: x"}})
	require.NotEmpty(t, fix)
}
