package engineapi

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/unicitynetwork/bft-core/bridgereceipts"
)

// The paired execution node's bridge-receipt attestation (ristik/bft-core#1355): ureth publishes, in unicity_rulesV1, the bridge-receipt
// profile it verified against its genesis at startup and enforces at every parent. The shard node compares it with the tuple its own
// generation profile (the coupled EVM PDR) pins before it seals, so a pair whose execution node runs without the rule, or with another
// table, never certifies a block.

type rulesV1 struct {
	BridgeReceipts *struct {
		RuleID          string `json:"ruleId"`
		ReleaseDigest   string `json:"releaseDigest"`
		NotBeforeUcTime uint64 `json:"notBeforeUcTime"`
		TableDigest     string `json:"tableDigest"`
		Limit           uint64 `json:"limit"`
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
		if want == nil {
			return nil // an execution client without the Unicity rule view has no bridge-receipt profile either
		}
		return fmt.Errorf("engineapi: reading unicity_rulesV1: %w", err)
	}
	return checkBridgeReceiptAttestation(raw, want)
}

func checkBridgeReceiptAttestation(raw json.RawMessage, want *bridgereceipts.Pins) error {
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
	id := bridgereceipts.RuleID()
	p := want.Params()
	if !strings.EqualFold(got.RuleID, fmt.Sprintf("0x%x", id[:])) || !strings.EqualFold(got.ReleaseDigest, p[bridgereceipts.ParamRelease]) ||
		got.NotBeforeUcTime != want.NotBeforeUcTime || !strings.EqualFold(got.TableDigest, p[bridgereceipts.ParamDigest]) ||
		got.Limit != bridgereceipts.MaxReceiptBytes {
		return fmt.Errorf("engineapi: the execution client's bridge-receipt profile (%s, %s, %d, %d B) is not the generation's", got.ReleaseDigest,
			got.TableDigest, got.NotBeforeUcTime, got.Limit)
	}
	return nil
}
