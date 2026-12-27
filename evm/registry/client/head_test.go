package vrclient

import (
	"context"
	"errors"
	"testing"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
)

// The next step of a command reads "latest": Send returns a success only when that includes the transaction, and says so when it cannot.
// Both journaled ways to a receipt are covered: after an accepted broadcast, and after a broadcast error when the receipt is already there.
func TestSendConfirmsTheHeadHasTheReceipt(t *testing.T) {
	defer func(d time.Duration) { HeadWait = d }(HeadWait)
	HeadWait = 50 * time.Millisecond
	for _, journaled := range []bool{false, true} {
		for _, broadcastErr := range []error{nil, errors.New("connection reset")} {
			if broadcastErr != nil && !journaled {
				continue // without a journal a broadcast error ends the send
			}
			send := func(t *testing.T, head func() (uint64, error)) (*Receipt, error) {
				s, p, rpc := retrySender(t)
				s.Wait = time.Second
				if journaled {
					var err error
					s, err = s.WithJournal(t.TempDir())
					require.NoError(t, err)
					t.Cleanup(s.CloseJournal)
				}
				rpc.sendErr, rpc.head = broadcastErr, head
				rpc.receipt = func(ethcommon.Hash) *Receipt { return &Receipt{Status: 1, BlockNumber: 5} }
				_, r, err := s.Send(context.Background(), p)
				return r, err
			}
			name := "plain"
			if journaled {
				name = "journaled"
			}
			if broadcastErr != nil {
				name += " after a broadcast error"
			}
			t.Run(name, func(t *testing.T) {
				var head uint64 = 2
				r, err := send(t, func() (uint64, error) { head++; return head, nil })
				require.NoError(t, err)
				require.EqualValues(t, 5, r.BlockNumber)
				require.EqualValues(t, 5, head, "waited for the receipt's block")

				for what, head := range map[string]func() (uint64, error){
					"never catches up": func() (uint64, error) { return 4, nil },
					"cannot say":       func() (uint64, error) { return 0, errors.New("method not found") },
				} {
					r, err := send(t, head)
					var unconfirmed *UnconfirmedError
					require.ErrorAs(t, err, &unconfirmed, what)
					require.EqualValues(t, 5, unconfirmed.Block, what)
					require.NotNil(t, r, "it still counts as mined")
				}
			})
		}
	}
}
