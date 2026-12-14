package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// ErrShardFollowOnly is the refusal to register or stage a shard node that is running in certified-base follower mode.
var ErrShardFollowOnly = errors.New("this shard node started from a certified base: it is still running in follower mode")

// followOnlyRemedy is what the operator of such a node can do.
const followOnlyRemedy = "run the validator readiness check and start the shard with its signing authority, or use full replay in a new volume"

// ErrShardDutyUnknown is returned when the paired shard node could not be asked.
var ErrShardDutyUnknown = errors.New("the paired shard node did not say whether it can take up validator duty")

// shardDutyTimeout bounds one question to the co-hosted shard node.
const shardDutyTimeout = 3 * time.Second

// checkShardDuty asks the paired shard whether it can take validator duties. A certified-base shard
// must also supply live admission for its installed scope.
func checkShardDuty(ctx context.Context, base string) error {
	return checkShardDutyFor(ctx, base, "", false)
}

func checkShardDutyFor(ctx context.Context, base, evmNodeID string, requireCheckpoint bool) error {
	healthCtx, cancel := context.WithTimeout(ctx, shardDutyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(healthCtx, http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/health", nil)
	if err != nil {
		return errors.Join(ErrShardDutyUnknown, err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return errors.Join(ErrShardDutyUnknown, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s answered %s", ErrShardDutyUnknown, req.URL, resp.Status)
	}
	// voting is in every answer of a shard node, so its absence means that something else answered
	var health struct {
		Voting        *bool              `json:"voting"`
		FollowOnly    bool               `json:"followOnly"`
		CertifiedBase bool               `json:"certifiedBase"`
		Binding       *shardnode.Binding `json:"binding"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&health); err != nil {
		return errors.Join(ErrShardDutyUnknown, err)
	}
	if health.Voting == nil {
		return fmt.Errorf("%w: %s is not a shard node's health report", ErrShardDutyUnknown, req.URL)
	}
	if health.FollowOnly {
		return fmt.Errorf("%w; %s", ErrShardFollowOnly, followOnlyRemedy)
	}
	if requireCheckpoint || health.CertifiedBase {
		binding := health.Binding
		if !health.CertifiedBase || binding == nil || len(binding.History) == 0 ||
			(evmNodeID != "" && binding.NodeID != evmNodeID) {
			return errCheckpointDuty
		}
		report, err := fetchCheckpointDuty(ctx, base, "/api/v1/checkpoint-duty")
		if err != nil {
			return err
		}
		if !report.matches(*binding, binding.History[len(binding.History)-1].Epoch) {
			return errCheckpointDuty
		}
	}
	return nil
}

// vrShardDuty is the root member's question before it gives a possession proof or a readiness: can the paired shard node vote? The shard node's own
// answer (--vr-shard-rpc) decides when there is one. While it doesn't answer, its validator's note beside the signing authority does
// (shardReplayed, beside --vr-evm-authority-socket): a full shard node that is down until a handoff's cutoff then costs the validator no seat,
// and one that started from a base has withdrawn the note. Without either the member declares nothing, because nothing shows that the weight it
// would add has a vote behind it.
func vrShardDuty(ctx context.Context, shardRPC, authoritySocket string, chain shardReplayed) func(evmNodeID string) error {
	return pairedShardDuty(ctx, shardRPC, authoritySocket, chain, false)
}

func pairedShardDuty(ctx context.Context, shardRPC, authoritySocket string, chain shardReplayed, checkpoint bool) func(evmNodeID string) error {
	return func(evmNodeID string) error {
		live := fmt.Errorf("%w: give the root node --vr-shard-rpc", ErrShardDutyUnknown)
		if shardRPC != "" {
			live = checkShardDutyFor(ctx, shardRPC, evmNodeID, checkpoint)
		}
		if live == nil || checkpoint || errors.Is(live, ErrShardFollowOnly) || errors.Is(live, errCheckpointDuty) {
			return live
		}
		if authoritySocket == "" {
			return live
		}
		want := chain
		want.Node = evmNodeID
		if err := checkShardReplayed(filepath.Join(filepath.Dir(authoritySocket), shardReplayedFile), want); err != nil {
			return fmt.Errorf("%w; %w", live, err)
		}
		return nil
	}
}
