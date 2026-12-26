package vrclient

import (
	"context"
	"fmt"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
)

// HeadWait bounds AwaitHead. A variable for tests.
var HeadWait = 30 * time.Second

// UnconfirmedError is returned with a successful outcome: the transaction is mined, but the node did not confirm that its state includes it.
// A command must not decide anything further on that node's state.
type UnconfirmedError struct {
	Hash  ethcommon.Hash
	Block uint64
	Cause error
}

func (e *UnconfirmedError) Error() string {
	return fmt.Sprintf("transaction %s is mined in block %d, but the node's state is not confirmed to include it: %v", e.Hash, e.Block, e.Cause)
}

func (e *UnconfirmedError) Unwrap() error { return e.Cause }

// AwaitHead waits until the node's head has reached the block of a mined transaction, so that its reads of "latest" include it: a node can
// serve a receipt before that, and the next step of a command would be decided on the state before the transaction. Both transaction senders
// call it after a successful receipt. The error is an UnconfirmedError: the node did not say its head, or did not get there within HeadWait.
func AwaitHead(ctx context.Context, rpc RPC, hash ethcommon.Hash, block uint64, poll time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, HeadWait)
	defer cancel()
	for {
		var head hexutil.Uint64
		if err := rpc.CallContext(ctx, &head, "eth_blockNumber"); err != nil {
			return &UnconfirmedError{Hash: hash, Block: block, Cause: fmt.Errorf("reading its head: %w", err)}
		}
		if uint64(head) >= block {
			return nil
		}
		select {
		case <-ctx.Done():
			return &UnconfirmedError{Hash: hash, Block: block, Cause: fmt.Errorf("its head is still %d: %w", uint64(head), ctx.Err())}
		case <-time.After(poll):
		}
	}
}
