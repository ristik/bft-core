package engineapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
)

// The paired execution node's bridge-receipt attestation (ristik/bft-core#1355): ureth publishes, in unicity_rulesV1, the bridge-receipt
// profile it verified against its genesis at startup and enforces at every parent. The shard node compares it with the tuple its own
// generation profile (the coupled EVM PDR) pins before it seals, so a pair whose execution node runs without the rule, or with another
// table, never certifies a block.

type rulesV1 struct {
	BridgeReceipts *struct {
		// pointers: a present attestation must carry every field; a missing one is never read as zero
		RuleID          *string `json:"ruleId"`
		ReleaseDigest   *string `json:"releaseDigest"`
		NotBeforeUcTime *uint64 `json:"notBeforeUcTime"`
		TableDigest     *string `json:"tableDigest"`
		Limit           *uint64 `json:"limit"`
	} `json:"bridgeReceipts"`
}

// RulesV1 calls unicity_rulesV1 on the plain endpoint.
func (c *EthClient) RulesV1(ctx context.Context) (json.RawMessage, error) {
	var raw json.RawMessage
	if err := c.call(ctx, "unicity_rulesV1", nil, &raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// CheckBridgeReceiptAttestation refuses an execution client whose verified bridge-receipt profile differs from want (nil: the generation
// pins no rule, and the client must report none).
func (a *Adapter) CheckBridgeReceiptAttestation(ctx context.Context, want *bridgereceipts.Pins) error {
	raw, err := a.eth.RulesV1(ctx)
	if err != nil {
		// only an explicit JSON-RPC method-not-found is an execution client without the Unicity rule view (and so without a
		// bridge-receipt profile); a timeout, an HTTP failure or any other error is no evidence either way and fails closed
		var rpcErr *rpcError
		if want == nil && errors.As(err, &rpcErr) && rpcErr.Code == methodNotFoundCode {
			return nil
		}
		return fmt.Errorf("engineapi: reading unicity_rulesV1: %w", err)
	}
	return checkBridgeReceiptAttestation(raw, want)
}

// methodNotFoundCode is JSON-RPC 2.0's "Method not found".
const methodNotFoundCode = -32601

func checkBridgeReceiptAttestation(raw json.RawMessage, want *bridgereceipts.Pins) error {
	// a successful call must answer with the rule-view object: `result: null` (or any non-object) decodes as a zero view, which would read as
	// an execution client without a bridge-receipt profile
	if trimmed := bytes.TrimSpace(raw); len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("engineapi: unicity_rulesV1 answered %q, not a rule-view object", string(trimmed))
	}
	var v rulesV1
	if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("engineapi: decoding unicity_rulesV1: %w", err)
	}
	got := v.BridgeReceipts
	switch {
	case want == nil && got == nil:
		return nil
	case want == nil:
		return fmt.Errorf("engineapi: the execution client enforces a bridge-receipt profile the generation does not pin")
	case got == nil:
		return fmt.Errorf("engineapi: the generation pins the bridge-receipt rule but the execution client reports no verified profile")
	}
	if got.RuleID == nil || got.ReleaseDigest == nil || got.NotBeforeUcTime == nil || got.TableDigest == nil || got.Limit == nil {
		return fmt.Errorf("engineapi: the execution client's bridge-receipt attestation lacks a field (ruleId, releaseDigest, notBeforeUcTime, " +
			"tableDigest and limit are all required)")
	}
	id := bridgereceipts.RuleID()
	p := want.Params()
	if !strings.EqualFold(*got.RuleID, fmt.Sprintf("0x%x", id[:])) || !strings.EqualFold(*got.ReleaseDigest, p[bridgereceipts.ParamRelease]) ||
		*got.NotBeforeUcTime != want.NotBeforeUcTime || !strings.EqualFold(*got.TableDigest, p[bridgereceipts.ParamDigest]) ||
		*got.Limit != bridgereceipts.MaxReceiptBytes {
		return fmt.Errorf("engineapi: the execution client's bridge-receipt profile (%s, %s, %d, %d B) is not the generation's", *got.ReleaseDigest,
			*got.TableDigest, *got.NotBeforeUcTime, *got.Limit)
	}
	return nil
}
