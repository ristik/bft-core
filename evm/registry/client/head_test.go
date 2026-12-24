package vrclient

import (
	"context"
	"testing"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
)

// laggingHead has the receipt of block 5 while its head is still behind it.
type laggingHead struct{ head, reads int }

func (l *laggingHead) CallContext(_ context.Context, result any, method string, _ ...any) error {
	switch method {
	case "eth_getTransactionReceipt":
		*result.(**Receipt) = &Receipt{Status: 1, BlockNumber: 5}
	case "eth_blockNumber":
		l.reads++
		l.head++
		*result.(*hexutil.Uint64) = hexutil.Uint64(l.head)
	}
	return nil
}

// The next step of a command reads "latest": a sender returns only when that includes its transaction.
func TestSenderWaitsForTheHeadToReachTheReceipt(t *testing.T) {
	node := &laggingHead{head: 2}
	_, r, err := Sender{RPC: node, Poll: time.Millisecond}.waitForReceipt(context.Background(), []ethcommon.Hash{{1}})
	require.NoError(t, err)
	require.EqualValues(t, 5, r.BlockNumber)
	require.Equal(t, 5, node.head)
	require.Equal(t, 3, node.reads)
}
