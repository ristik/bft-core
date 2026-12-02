package engineapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

func TestTheExecutionClientMustAttestTheGenerationsBridgeProfile(t *testing.T) {
	pins := &bridgereceipts.Pins{ReleaseDigest: vrschema.Word{1}, NotBeforeUcTime: 0, TableDigest: vrschema.Word{2}}
	id := bridgereceipts.RuleID()
	view := func(release, table string, limit uint64) json.RawMessage {
		return json.RawMessage(fmt.Sprintf(`{"genesisSpec":"Cancun","bridgeReceipts":{"ruleId":"0x%x","releaseDigest":"%s","notBeforeUcTime":0,"tableDigest":"%s","limit":%d}}`,
			id[:], release, table, limit))
	}
	p := pins.Params()
	require.NoError(t, checkBridgeReceiptAttestation(view(p[bridgereceipts.ParamRelease], p[bridgereceipts.ParamDigest], 4083), pins))
	require.Error(t, checkBridgeReceiptAttestation(view(p[bridgereceipts.ParamRelease], "0x"+fmt.Sprintf("%064x", 3), 4083), pins), "table")
	require.Error(t, checkBridgeReceiptAttestation(view(p[bridgereceipts.ParamRelease], p[bridgereceipts.ParamDigest], 4084), pins), "limit")
	require.Error(t, checkBridgeReceiptAttestation(json.RawMessage(`{"bridgeReceipts":null}`), pins), "missing")
	require.NoError(t, checkBridgeReceiptAttestation(json.RawMessage(`{"bridgeReceipts":null}`), nil))
	require.Error(t, checkBridgeReceiptAttestation(view(p[bridgereceipts.ParamRelease], p[bridgereceipts.ParamDigest], 4083), nil), "unpinned")
}

// A present attestation must carry every field: a missing notBeforeUcTime is not the expected zero.
func TestAnAttestationWithAMissingFieldIsRefused(t *testing.T) {
	pins := &bridgereceipts.Pins{ReleaseDigest: vrschema.Word{1}, NotBeforeUcTime: 0, TableDigest: vrschema.Word{2}}
	id := bridgereceipts.RuleID()
	p := pins.Params()
	fields := map[string]string{"ruleId": fmt.Sprintf(`"0x%x"`, id[:]), "releaseDigest": `"` + p[bridgereceipts.ParamRelease] + `"`,
		"notBeforeUcTime": "0", "tableDigest": `"` + p[bridgereceipts.ParamDigest] + `"`, "limit": "4083"}
	view := func(skip string) json.RawMessage {
		parts := []string{}
		for k, v := range fields {
			if k != skip {
				parts = append(parts, fmt.Sprintf("%q:%s", k, v))
			}
		}
		return json.RawMessage(`{"bridgeReceipts":{` + strings.Join(parts, ",") + `}}`)
	}
	require.NoError(t, checkBridgeReceiptAttestation(view(""), pins))
	for k := range fields {
		require.Error(t, checkBridgeReceiptAttestation(view(k), pins), k)
	}
}

// Through the adapter entry point: only an explicit method-not-found reads as an execution client without the rule view; an HTTP
// failure, a timeout or another RPC error fails closed even for an unpinned generation.
func TestTheAttestationReadFailsClosedExceptOnMethodNotFound(t *testing.T) {
	serve := func(answer func(w http.ResponseWriter, id any)) string {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var req struct {
				ID any `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			w.Header().Set("Content-Type", "application/json")
			answer(w, req.ID)
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	rpcErr := func(code int) func(w http.ResponseWriter, id any) {
		return func(w http.ResponseWriter, id any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": "x"}})
		}
	}
	empty := func(w http.ResponseWriter, id any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": map[string]any{"bridgeReceipts": nil}})
	}
	httpFailure := func(w http.ResponseWriter, _ any) { w.WriteHeader(http.StatusBadGateway) }
	stall := func(w http.ResponseWriter, id any) { time.Sleep(300 * time.Millisecond); empty(w, id) }
	pins := &bridgereceipts.Pins{ReleaseDigest: vrschema.Word{1}, TableDigest: vrschema.Word{2}}
	check := func(answer func(w http.ResponseWriter, id any), want *bridgereceipts.Pins, timeout time.Duration) error {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		return adapterFor(serve(rpcErr(-32601)), serve(answer)).CheckBridgeReceiptAttestation(ctx, want)
	}
	nullResult := func(w http.ResponseWriter, id any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": nil})
	}
	require.NoError(t, check(rpcErr(-32601), nil, time.Second), "a client without unicity_rulesV1 has no profile")
	require.Error(t, check(nullResult, nil, time.Second), "result null is not a rule view, even for an unpinned generation")
	require.Error(t, check(nullResult, pins, time.Second))
	require.NoError(t, check(empty, nil, time.Second))
	require.Error(t, check(rpcErr(-32601), pins, time.Second), "a pinned generation needs the attestation")
	require.Error(t, check(rpcErr(-32603), nil, time.Second), "another RPC error is no evidence")
	require.Error(t, check(httpFailure, nil, time.Second), "an HTTP failure is no evidence")
	require.Error(t, check(stall, nil, 50*time.Millisecond), "a timeout is no evidence")
}
