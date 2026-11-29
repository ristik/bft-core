package engineapi

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/bridgereceipts"
	"github.com/unicitynetwork/bft-core/vrschema"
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
