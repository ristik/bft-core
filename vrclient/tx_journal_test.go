package vrclient

import (
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

type retryRPC struct {
	t             *testing.T
	sent          []*types.Transaction
	nonceReads    int
	planningReads int
	receipt       func(ethcommon.Hash) *Receipt
	sendErr       error
}

func (s *retryRPC) CallContext(_ context.Context, result any, method string, args ...any) error {
	switch method {
	case "eth_getTransactionCount":
		// The pool moved its pending nonce as soon as it got the original.
		*result.(*hexutil.Uint64) = hexutil.Uint64(7 + len(s.sent))
		s.nonceReads++
	case "eth_sendRawTransaction":
		tx := new(types.Transaction)
		require.NoError(s.t, tx.UnmarshalBinary(args[0].(hexutil.Bytes)))
		s.sent = append(s.sent, tx)
		return s.sendErr
	case "eth_getTransactionReceipt":
		if s.receipt != nil {
			*result.(**Receipt) = s.receipt(args[0].(ethcommon.Hash))
		}
	case "eth_getBlockByNumber", "eth_estimateGas":
		s.planningReads++
		return errors.New("operation must reconcile before planning")
	default:
		s.t.Fatalf("unexpected RPC %s", method)
	}
	return nil
}

func retrySender(t *testing.T) (Sender, Plan, *retryRPC) {
	t.Helper()
	key, err := ethcrypto.GenerateKey()
	require.NoError(t, err)
	rpc := &retryRPC{t: t}
	s := Sender{RPC: rpc, Key: key, ChainID: big.NewInt(3), Wait: 10 * time.Millisecond, Poll: time.Millisecond}
	data, err := PosCalldata(PosPublishABI, "finalizeCandidate", [32]byte{1})
	require.NoError(t, err)
	plan := Plan{From: s.From(), Tx: Tx{To: ethcommon.Address{1}, Data: data}, Gas: 24_000, Tip: big.NewInt(8), FeeCap: big.NewInt(16)}
	return s, plan, rpc
}

func TestReceiptTimeoutWaitsAcrossInvocations(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	dir := t.TempDir()
	first, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(first.CloseJournal)
	original, _, err := first.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	_, err = s.WithJournal(dir)
	require.ErrorContains(t, err, "another validator command")
	first.CloseJournal()

	retry, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(retry.CloseJournal)
	require.ErrorContains(t, retry.Resume(ctx), "was not mined")
	require.Len(t, rpc.sent, 1, "the accepted transaction is only polled")

	checks := 0
	rpc.receipt = func(h ethcommon.Hash) *Receipt {
		require.Equal(t, original, h)
		checks++
		if checks < 2 {
			return nil
		}
		return &Receipt{Status: 1, BlockNumber: 75}
	}
	hash, receipt, err := retry.Send(ctx, p)
	require.NoError(t, err)
	require.Equal(t, original, hash)
	require.EqualValues(t, 75, receipt.BlockNumber)
	require.Len(t, rpc.sent, 1)
	require.Equal(t, 1, rpc.nonceReads)
}

func TestReceiptTimeoutReplacementKeepsNonceAndHonorsCap(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	dir := t.TempDir()
	first, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(first.CloseJournal)
	_, _, err = first.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	first.CloseJournal()

	s.ReplacementFeeCap = 17 // rounding the 12.5% bump on 16 needs 18
	retry, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(retry.CloseJournal)
	require.ErrorContains(t, retry.Resume(ctx), "was not mined")
	require.Len(t, rpc.sent, 1)
	retry.CloseJournal()

	s.ReplacementFeeCap = 18
	rpc.receipt = func(hash ethcommon.Hash) *Receipt {
		if len(rpc.sent) == 2 && hash == rpc.sent[1].Hash() {
			return &Receipt{Status: 1, BlockNumber: 75}
		}
		return nil
	}
	retry, err = s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(retry.CloseJournal)
	hash, _, err := retry.Send(ctx, p)
	require.NoError(t, err)
	require.Len(t, rpc.sent, 2)
	old, replacement := rpc.sent[0], rpc.sent[1]
	require.Equal(t, replacement.Hash(), hash)
	require.NotEqual(t, old.Hash(), replacement.Hash())
	require.Equal(t, old.Nonce(), replacement.Nonce())
	require.Equal(t, old.To(), replacement.To())
	require.Equal(t, old.Data(), replacement.Data())
	require.Equal(t, old.Value(), replacement.Value())
	require.Equal(t, old.Gas(), replacement.Gas())
	require.Equal(t, big.NewInt(9), replacement.GasTipCap())
	require.Equal(t, big.NewInt(18), replacement.GasFeeCap())
	require.Equal(t, 1, rpc.nonceReads)
}

func TestMinedOriginalWinsBeforeReplacementOrReplanning(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	dir := t.TempDir()
	first, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(first.CloseJournal)
	original, _, err := first.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	first.CloseJournal()

	s.ReplacementFeeCap = 18
	checks := 0
	rpc.receipt = func(h ethcommon.Hash) *Receipt {
		require.Equal(t, original, h)
		checks++
		if checks == 1 {
			return nil // mines just after the first check while the replacement is prepared
		}
		return &Receipt{Status: 1, BlockNumber: 75}
	}
	retry, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(retry.CloseJournal)
	plan, err := retry.Plan(ctx, p.Tx)
	require.NoError(t, err)
	require.Contains(t, plan.String(), "already mined")
	hash, _, err := retry.Send(ctx, plan)
	require.NoError(t, err)
	require.Equal(t, original, hash)
	require.Equal(t, 2, checks)
	require.Zero(t, rpc.planningReads)
	require.Len(t, rpc.sent, 1)
}

func TestAmbiguousSendReusesSignedBytes(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	dir := t.TempDir()
	first, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(first.CloseJournal)
	rpc.sendErr = errors.New("connection lost after broadcast")
	original, _, err := first.Send(ctx, p)
	require.ErrorIs(t, err, rpc.sendErr)
	first.CloseJournal()

	rpc.sendErr = errors.New("already known")
	rpc.receipt = func(h ethcommon.Hash) *Receipt {
		require.Equal(t, original, h)
		if len(rpc.sent) == 2 {
			return &Receipt{Status: 1, BlockNumber: 75}
		}
		return nil
	}
	retry, err := s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(retry.CloseJournal)
	require.NoError(t, retry.Resume(ctx))
	require.Len(t, rpc.sent, 2)
	require.Equal(t, original, rpc.sent[1].Hash())
	require.Equal(t, 1, rpc.nonceReads)
}
