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
)

// ErrShardFollowOnly is the refusal to make a validator of a shard node that started from a certified base. Its weight would count from the
// activation on and its vote would be missing for the whole epoch.
var ErrShardFollowOnly = errors.New("this shard node started from a certified base: it follows the chain and cannot take up validator duty")

// followOnlyRemedy is what the operator of such a node can do.
const followOnlyRemedy = "to validate, restore the shard node by a replay (`shard-node restore` without --certified-base) with a new execution journal, " +
	"a new archive store and a new execution client data directory, then repeat this step; it can go on following as it is"

// ErrShardDutyUnknown is returned when the paired shard node could not be asked.
var ErrShardDutyUnknown = errors.New("the paired shard node did not say whether it can take up validator duty")

// shardDutyTimeout bounds one question to the co-hosted shard node.
const shardDutyTimeout = 3 * time.Second

// checkShardDuty asks the shard node at base (its --rpc-server-address) whether it can ever vote. The answer is the process's own, taken from
// its journal at startup, so it is asked anew each time and never remembered here. A node that does not answer is ErrShardDutyUnknown.
func checkShardDuty(ctx context.Context, base string) error {
	ctx, cancel := context.WithTimeout(ctx, shardDutyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/health", nil)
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
		Voting     *bool `json:"voting"`
		FollowOnly bool  `json:"followOnly"`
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
	return nil
}

// vrShardDuty is the root member's question before it gives a possession proof or a readiness: can the paired shard node vote? The shard node's own
// answer (--vr-shard-rpc) decides when there is one. While it doesn't answer, its validator's note beside the signing authority does
// (shardReplayed, beside --vr-evm-authority-socket): a full shard node that is down until a handoff's cutoff then costs the validator no seat,
// and one that started from a base has withdrawn the note. Without either the member declares nothing, because nothing shows that the weight it
// would add has a vote behind it.
func vrShardDuty(ctx context.Context, shardRPC, authoritySocket string, chain shardReplayed) func(evmNodeID string) error {
	return func(evmNodeID string) error {
		live := fmt.Errorf("%w: give the root node --vr-shard-rpc", ErrShardDutyUnknown)
		if shardRPC != "" {
			live = checkShardDuty(ctx, shardRPC)
		}
		if live == nil || errors.Is(live, ErrShardFollowOnly) {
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
