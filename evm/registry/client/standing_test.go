package vrclient

import (
	"context"
	"testing"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
)

// logRPC is an endpoint with head block head and one log, at block at.
type logRPC struct {
	head, at uint64
	log      Log
	windows  int
}

func (r *logRPC) CallContext(_ context.Context, out any, method string, args ...any) error {
	if method == "eth_blockNumber" {
		*out.(*hexutil.Uint64) = hexutil.Uint64(r.head)
		return nil
	}
	r.windows++
	q := args[0].(map[string]any)
	logs := []Log{}
	if from, to := uint64(q["fromBlock"].(hexutil.Uint64)), uint64(q["toBlock"].(hexutil.Uint64)); r.at >= from && r.at <= to {
		logs = append(logs, r.log)
	}
	*out.(*[]Log) = logs
	return nil
}

// The search for a pause goes back window by window to the offer, and gives up after a fixed number of windows.
func TestStandingPausedSearchIsBounded(t *testing.T) {
	windows, pause := standingLogWindows, standingLogPause
	standingLogWindows, standingLogPause = 3, 0
	defer func() { standingLogWindows, standingLogPause = windows, pause }()
	registry, st := ethcommon.Address{1}, StandingState{Version: 2, Current: 2, FirstEligible: 3}
	word := func(v byte) ethcommon.Hash { return ethcommon.Hash{31: v} }
	for _, tc := range []struct {
		event   string
		at      uint64
		windows int
		paused  bool
		err     string
	}{
		{event: "StandingBindingOffered", at: 100_000, windows: 1},
		{event: "StandingBindingOffered", at: 90_000, windows: 2},
		{event: "StandingBindingPaused", at: 85_000, windows: 2, paused: true},
		{event: "StandingBindingOffered", at: 70_001, windows: 3},
		{event: "StandingBindingOffered", at: 70_000, windows: 3, err: "in the last 30000 blocks"},
	} {
		rpc := &logRPC{head: 100_000, at: tc.at, log: Log{Address: registry, Topics: []ethcommon.Hash{StandingABI.Events[tc.event].ID, word(5), word(2)}}}
		paused, err := (&Client{RPC: rpc, Registry: registry}).StandingPaused(t.Context(), 5, st)
		if tc.err == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, tc.err)
		}
		require.Equal(t, tc.paused, paused)
		require.Equal(t, tc.windows, rpc.windows)
	}
}
