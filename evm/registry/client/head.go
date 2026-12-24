package vrclient

import (
	"context"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
)

// headWait bounds AwaitHead.
const headWait = 30 * time.Second

// AwaitHead waits until the node's head has reached block, so that its reads of "latest" include it: a node can serve a receipt before that,
// and the next step of a command would be decided on the state before the transaction. Both transaction senders call it after a receipt. It
// gives up silently when the node does not say or after headWait: the transaction is mined either way, and a stale read after that fails at
// its own check.
func AwaitHead(ctx context.Context, rpc RPC, block uint64, poll time.Duration) {
	if block == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, headWait)
	defer cancel()
	for {
		var head hexutil.Uint64
		if err := rpc.CallContext(ctx, &head, "eth_blockNumber"); err != nil || uint64(head) >= block {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}
