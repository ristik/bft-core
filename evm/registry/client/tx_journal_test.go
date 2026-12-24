package vrclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

type retryRPC struct {
	head           func() (uint64, error) // the node's head; nil: ahead of every block
	t              *testing.T
	sent           []*types.Transaction
	nonceReads     int
	finalizedNonce uint64
	finalizedReads int
	finalizedBlock uint64
	blockHashes    map[uint64]ethcommon.Hash
	raw            [][]byte
	planningReads  int
	receipt        func(ethcommon.Hash) *Receipt
	publication    func(context.Context, ethcommon.Hash) (PublicationRecord, error)
	sendErr        error
}

func (s *retryRPC) CallContext(ctx context.Context, result any, method string, args ...any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch method {
	case "eth_getTransactionCount":
		switch args[1].(type) {
		case map[string]any:
			s.finalizedReads++
			*result.(*hexutil.Uint64) = hexutil.Uint64(s.finalizedNonce)
		case string:
			require.Equal(s.t, "pending", args[1])
			s.nonceReads++
			*result.(*hexutil.Uint64) = hexutil.Uint64(max(s.finalizedNonce, uint64(7+len(s.sent))))
		default:
			s.t.Fatalf("unexpected nonce lookup %v", args)
		}
	case "eth_sendRawTransaction":
		tx := new(types.Transaction)
		require.NoError(s.t, tx.UnmarshalBinary(args[0].(hexutil.Bytes)))
		s.sent = append(s.sent, tx)
		s.raw = append(s.raw, bytes.Clone(args[0].(hexutil.Bytes)))
		return s.sendErr
	case "eth_getTransactionReceipt":
		if s.receipt != nil {
			hash := args[0].(ethcommon.Hash)
			if r := s.receipt(hash); r != nil {
				r.TxHash = hash
				r.BlockHash = ethcommon.BigToHash(new(big.Int).SetUint64(uint64(r.BlockNumber) + 1))
				*result.(**Receipt) = r
			}
		}
	case "eth_blockNumber": // the head has every mined block (see AwaitHead)
		*result.(*hexutil.Uint64) = 1 << 62
		if s.head != nil {
			head, err := s.head()
			*result.(*hexutil.Uint64) = hexutil.Uint64(head)
			return err
		}
	case "eth_getBlockByNumber":
		tag := args[0].(string)
		if tag == "latest" {
			s.planningReads++
			return errors.New("operation must reconcile before planning")
		}
		height := s.finalizedBlock
		if tag != "finalized" {
			var err error
			height, err = hexutil.DecodeUint64(tag)
			require.NoError(s.t, err)
		}
		number := hexutil.Uint64(height)
		hash := ethcommon.BigToHash(new(big.Int).SetUint64(height + 1))
		if override, ok := s.blockHashes[height]; ok {
			hash = override
		}
		*result.(**canonicalBlock) = &canonicalBlock{Number: &number, Hash: hash, Transactions: txHashes(s.sent)}
	case "eth_call":
		var publication PublicationRecord
		if s.publication != nil {
			var err error
			block := args[1].(map[string]any)["blockHash"].(string)
			publication, err = s.publication(ctx, ethcommon.HexToHash(block))
			if err != nil {
				return err
			}
		}
		encoded, err := PosPublishABI.Methods["publication"].Outputs.Pack(publication)
		require.NoError(s.t, err)
		*result.(*hexutil.Bytes) = encoded
	case "eth_estimateGas":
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
	rpc := &retryRPC{t: t, finalizedBlock: 100}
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
	require.NoError(t, retry.Reconcile(ctx))
	_, _, err = retry.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	require.Len(t, rpc.sent, 1, "ordinary commands only poll the journaled transaction")

	checks := 0
	rpc.receipt = func(h ethcommon.Hash) *Receipt {
		require.Equal(t, original, h)
		checks++
		if checks < 2 {
			return nil
		}
		return &Receipt{Status: 1, BlockNumber: 75, Logs: []Log{{Address: ethcommon.Address{4}, Data: hexutil.Bytes{1, 2}}}}
	}
	hash, receipt, err := retry.Send(ctx, p)
	require.NoError(t, err)
	require.Equal(t, original, hash)
	require.EqualValues(t, 75, receipt.BlockNumber)
	require.Len(t, rpc.sent, 1)
	require.Equal(t, 1, rpc.nonceReads)
	retry.CloseJournal()

	// The second run exited before confirming the effect. Even if the endpoint can
	// no longer serve the receipt, the third run recovers it from disk, including logs.
	rpc.receipt = func(ethcommon.Hash) *Receipt { t.Fatal("receipt was already journaled"); return nil }
	third, err := s.WithJournal(dir)
	require.NoError(t, err)
	defer third.CloseJournal()
	plan, err := third.Plan(ctx, p.Tx)
	require.NoError(t, err)
	h, r, err := third.Send(ctx, plan)
	require.NoError(t, err)
	require.Equal(t, original, h)
	require.Equal(t, receipt, r)
	require.Equal(t, []Log{{Address: ethcommon.Address{4}, Data: hexutil.Bytes{1, 2}}}, r.Logs)
	require.Len(t, rpc.sent, 1, "must never send at nonce 8")
	require.Equal(t, uint64(7), rpc.sent[0].Nonce())
	require.Equal(t, 1, rpc.nonceReads)
	require.NoError(t, third.Confirm(ctx, p.Tx))
	view, err := third.JournalStatus()
	require.NoError(t, err)
	require.Contains(t, view, "no outstanding transaction")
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
	_, err = retry.ResolveJournal(ctx)
	require.ErrorContains(t, err, "was not mined")
	require.Len(t, rpc.sent, 2)
	require.Equal(t, rpc.raw[0], rpc.raw[1], "the cap at 17 can't authorize new bytes")
	retry.CloseJournal()

	s.ReplacementFeeCap = 18
	rpc.receipt = func(hash ethcommon.Hash) *Receipt {
		if len(rpc.sent) == 3 && hash == rpc.sent[2].Hash() {
			return &Receipt{Status: 1, BlockNumber: 75}
		}
		return nil
	}
	retry, err = s.WithJournal(dir)
	require.NoError(t, err)
	t.Cleanup(retry.CloseJournal)
	view, err := retry.ResolveJournal(ctx)
	require.NoError(t, err)
	require.Len(t, rpc.sent, 3)
	old, replacement := rpc.sent[0], rpc.sent[2]
	require.Contains(t, view, replacement.Hash().Hex()+" mined")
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

// stalledRPC answers nothing for one block tag's nonce or for a method, until the caller gives up.
type stalledRPC struct{ at string }

func (r stalledRPC) CallContext(ctx context.Context, result any, method string, args ...any) error {
	if method == r.at || slices.Contains(args, any(r.at)) {
		<-ctx.Done()
		return ctx.Err()
	}
	if n, ok := result.(*hexutil.Uint64); ok && args[1] == "pending" {
		*n = 8
	} else if ok && r.at != "never mined" {
		*n = 8
	}
	return nil
}

// Wait bounds the whole wait for earlier transactions, also when the node stops answering.
func TestWaitSentEndsAtItsWait(t *testing.T) {
	for _, at := range []string{"pending", "latest", "eth_getTransactionReceipt", "never mined"} {
		s, p, _ := retrySender(t)
		s, err := s.WithJournal(t.TempDir())
		require.NoError(t, err)
		_, _, err = s.Send(t.Context(), p)
		require.ErrorContains(t, err, "was not mined")
		s.RPC = stalledRPC{at}
		start := time.Now()
		err = s.WaitSent(t.Context(), io.Discard)
		require.ErrorContains(t, err, "within 10ms, or the node did not answer", at)
		require.Less(t, time.Since(start), 5*time.Second, at)
		s.CloseJournal()
	}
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
	view, err := retry.ResolveJournal(ctx)
	require.NoError(t, err)
	require.Contains(t, view, original.Hex()+" mined")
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
	_, err = retry.ResolveJournal(ctx)
	require.NoError(t, err)
	require.Len(t, rpc.sent, 2)
	require.Equal(t, original, rpc.sent[1].Hash())
	require.Equal(t, 1, rpc.nonceReads)
}

func TestResolveRebroadcastsEvictedAcceptedBytes(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	dir := t.TempDir()
	first, err := s.WithJournal(dir)
	require.NoError(t, err)
	defer first.CloseJournal()
	h, _, err := first.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	first.CloseJournal()

	retry, err := s.WithJournal(dir)
	require.NoError(t, err)
	defer retry.CloseJournal()
	view, err := retry.JournalStatus()
	require.NoError(t, err)
	require.Contains(t, view, "nonce 7")
	require.Contains(t, view, "broadcast acknowledged: true")
	rpc.receipt = func(hash ethcommon.Hash) *Receipt {
		if len(rpc.sent) == 2 && hash == h {
			return &Receipt{Status: 1, BlockNumber: 75}
		}
		return nil
	}
	view, err = retry.ResolveJournal(ctx)
	require.NoError(t, err)
	require.Contains(t, view, h.Hex()+" mined")
	require.Len(t, rpc.sent, 2)
	require.Equal(t, rpc.raw[0], rpc.raw[1])
	require.ErrorContains(t, retry.ConfirmJournalEffect(ctx, ethcommon.Hash{99}), "no successful canonical receipt")
	require.True(t, retry.Reconciled(p.Tx))
	require.NoError(t, retry.ConfirmJournalEffect(ctx, h))
	require.False(t, retry.Reconciled(p.Tx))
}

func TestResolveCanReplaceAgainAfterRejectionOrEviction(t *testing.T) {
	for _, rejected := range []bool{true, false} {
		name := "evicted"
		if rejected {
			name = "rejected"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, p, rpc := retrySender(t)
			dir := t.TempDir()
			first, err := s.WithJournal(dir)
			require.NoError(t, err)
			defer first.CloseJournal()
			_, _, err = first.Send(ctx, p)
			require.ErrorContains(t, err, "was not mined")
			first.CloseJournal()

			s.ReplacementFeeCap = 18
			second, err := s.WithJournal(dir)
			require.NoError(t, err)
			defer second.CloseJournal()
			if rejected {
				rpc.sendErr = errors.New("replacement transaction underpriced")
			}
			_, err = second.ResolveJournal(ctx)
			if rejected {
				require.ErrorIs(t, err, rpc.sendErr)
			} else {
				require.ErrorContains(t, err, "was not mined")
			}
			second.CloseJournal()

			s.ReplacementFeeCap, rpc.sendErr = 21, nil
			third, err := s.WithJournal(dir)
			require.NoError(t, err)
			defer third.CloseJournal()
			rpc.receipt = func(hash ethcommon.Hash) *Receipt {
				if len(rpc.sent) == 3 && hash == rpc.sent[2].Hash() {
					return &Receipt{Status: 1, BlockNumber: 75}
				}
				return nil
			}
			_, err = third.ResolveJournal(ctx)
			require.NoError(t, err)
			require.Len(t, rpc.sent, 3)
			for _, tx := range rpc.sent {
				require.Equal(t, uint64(7), tx.Nonce())
				require.Equal(t, p.Tx.Data, tx.Data())
			}
			require.Equal(t, big.NewInt(18), rpc.sent[1].GasFeeCap())
			require.Equal(t, big.NewInt(21), rpc.sent[2].GasFeeCap())
			require.Equal(t, big.NewInt(11), rpc.sent[2].GasTipCap())
		})
	}
}

func TestResolveArchivesOnlyAfterFinalizedNonceConsumption(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	dir := t.TempDir()
	first, err := s.WithJournal(dir)
	require.NoError(t, err)
	defer first.CloseJournal()
	_, _, err = first.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	rpc.finalizedNonce = 7 // pending already reports 8, which is no proof of consumption
	_, err = first.ResolveJournal(ctx)
	require.ErrorContains(t, err, "was not mined")
	require.Len(t, rpc.sent, 2)
	require.Equal(t, rpc.raw[0], rpc.raw[1])
	rpc.finalizedNonce = 8
	view, err := first.ResolveJournal(ctx)
	require.NoError(t, err)
	require.Contains(t, view, "finalized nonce 8 consumed journal nonce 7")
	require.Contains(t, view, "outcome unknown")
	require.FileExists(t, first.journal.consumedPath(rpc.sent[0].Hash()))
	require.NoFileExists(t, first.journal.path)
	require.Len(t, rpc.sent, 2, "finalized consumption does not broadcast")
	require.Equal(t, 1, rpc.nonceReads)
	require.GreaterOrEqual(t, rpc.finalizedReads, 2)
	first.CloseJournal()

	retry, err := s.WithJournal(dir)
	require.NoError(t, err)
	defer retry.CloseJournal()
	_, _, err = retry.Send(ctx, p)
	require.ErrorContains(t, err, "consumed without a tracked receipt")
	unrelated := p
	unrelated.Tx.Purpose = "different operation"
	rpc.receipt = func(ethcommon.Hash) *Receipt { return &Receipt{Status: 1, BlockNumber: 90} }
	_, _, err = retry.Send(ctx, unrelated)
	require.NoError(t, err)
	require.Len(t, rpc.sent, 3)
	require.Greater(t, rpc.sent[2].Nonce(), uint64(7))
}

func TestResolveChecksAllAttemptsInALegacyArchive(t *testing.T) {
	ctx := context.Background()
	s, p, rpc := retrySender(t)
	s.ReplacementFeeCap = 18
	s, err := s.WithJournal(t.TempDir())
	require.NoError(t, err)
	defer s.CloseJournal()
	original, _, err := s.Send(ctx, p)
	require.ErrorContains(t, err, "was not mined")
	rpc.finalizedNonce = 7
	_, err = s.ResolveJournal(ctx)
	require.ErrorContains(t, err, "was not mined")
	require.Len(t, rpc.sent, 2)
	replacement := rpc.sent[1].Hash()
	rpc.finalizedNonce = 8
	_, err = s.ResolveJournal(ctx)
	require.NoError(t, err)

	path := s.journal.consumedPath(original)
	var entry pendingTx
	require.NoError(t, readJournalJSON(path, &entry))
	entry.Family, entry.Intent, entry.ConsumedAt = "", nil, nil
	entry.Purpose = legacyTxPurpose(p.Tx)
	require.NoError(t, writePending(path, &entry))

	var reads []ethcommon.Hash
	rpc.receipt = func(hash ethcommon.Hash) *Receipt {
		reads = append(reads, hash)
		if hash == original {
			return &Receipt{Status: 1, BlockNumber: 75}
		}
		return nil
	}
	require.NoError(t, s.ConfirmJournalEffect(ctx, original))
	require.Equal(t, []ethcommon.Hash{original, replacement}, reads)
	require.NoError(t, s.checkConsumed(p.Tx))
	require.NoError(t, readJournalJSON(path, &entry))
	require.Len(t, entry.Attempts, 2)
	require.Equal(t, original, entry.Mined.Hash)
	require.NotEmpty(t, entry.Mined.Receipt.BlockHash)

	reads = nil
	_, err = s.ResolveJournal(ctx)
	require.NoError(t, err)
	require.Equal(t, []ethcommon.Hash{original, replacement}, reads, "a resolved archive still rechecks every hash")
}

func TestResolveIsolatesAnArchiveFailureFromAnActiveAttempt(t *testing.T) {
	for _, mode := range []string{"pruned history", "invalid archive", "stalled history"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			s, old, rpc := retrySender(t)
			s, err := s.WithJournal(t.TempDir())
			require.NoError(t, err)
			defer s.CloseJournal()
			archived, _, err := s.Send(ctx, old)
			require.ErrorContains(t, err, "was not mined")
			rpc.finalizedNonce = 8
			_, err = s.ResolveJournal(ctx)
			require.NoError(t, err)
			path := s.journal.consumedPath(archived)
			require.FileExists(t, path)

			active := old
			active.Tx.Purpose = "another operation"
			hash, _, err := s.Send(ctx, active)
			require.ErrorContains(t, err, "was not mined")
			require.Len(t, rpc.sent, 2)

			want := "historical state pruned"
			if mode == "invalid archive" {
				require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
				want = "unexpected end of JSON input"
			} else if mode == "stalled history" {
				want = context.DeadlineExceeded.Error()
			}
			rpc.receipt = func(h ethcommon.Hash) *Receipt {
				if h == archived {
					return &Receipt{Status: 1, BlockNumber: 75}
				}
				if h == hash && len(rpc.sent) >= 3 {
					return &Receipt{Status: 1, BlockNumber: 85}
				}
				return nil
			}
			rpc.publication = func(ctx context.Context, block ethcommon.Hash) (PublicationRecord, error) {
				if block == ethcommon.HexToHash("0x4c") { // the old receipt block's hash
					if mode == "stalled history" {
						<-ctx.Done()
						return PublicationRecord{}, ctx.Err()
					}
					return PublicationRecord{}, errors.New("historical state pruned")
				}
				return PublicationRecord{Published: true}, nil
			}
			resolve := func() (string, error) {
				if mode != "stalled history" {
					return s.ResolveJournal(ctx)
				}
				bounded, cancel := context.WithTimeout(ctx, time.Second)
				defer cancel()
				return s.ResolveJournal(bounded)
			}
			view, err := resolve()
			require.NoError(t, err, view)
			require.Contains(t, view, want)
			require.Contains(t, view, path)
			require.Contains(t, view, hash.Hex()+" mined")
			require.Len(t, rpc.sent, 3)
			require.Equal(t, rpc.raw[1], rpc.raw[2], "retry uses exactly the active signed bytes")

			view, err = resolve()
			require.NoError(t, err, view)
			require.Contains(t, view, want)
			require.Contains(t, view, "confirmed finalized candidate")
			require.NoFileExists(t, s.journal.path)
			require.Len(t, rpc.sent, 3)
			require.Error(t, s.checkConsumed(old.Tx), "the unreadable archive's operation stays fenced")
		})
	}
}

func TestResolveRebroadcastRevertsAlreadyFinal(t *testing.T) {
	s, plan, rpc := retrySender(t)
	s, err := s.WithJournal(t.TempDir())
	require.NoError(t, err)
	defer s.CloseJournal()
	rpc.finalizedNonce = 7
	rpc.sendErr = errors.New("connection lost")
	_, _, err = s.Send(t.Context(), plan)
	require.ErrorIs(t, err, rpc.sendErr)
	rpc.sendErr = nil
	rpc.receipt = func(ethcommon.Hash) *Receipt {
		if len(rpc.sent) == 2 {
			return &Receipt{Status: 0, BlockNumber: 75}
		}
		return nil
	}
	_, err = s.ResolveJournal(t.Context())
	require.ErrorContains(t, err, "reverted in block 75")
	require.Nil(t, s.journal.pending)
}

func TestResolveRetainsRevertedAttemptUntilFinality(t *testing.T) {
	for _, replaced := range []bool{false, true} {
		name := "finalized revert"
		if replaced {
			name = "replaced revert"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			s, plan, rpc := retrySender(t)
			s, err := s.WithJournal(t.TempDir())
			require.NoError(t, err)
			defer s.CloseJournal()
			rpc.finalizedNonce, rpc.finalizedBlock = 7, 74
			rpc.receipt = func(ethcommon.Hash) *Receipt { return &Receipt{Status: 0, BlockNumber: 75} }
			hash, _, err := s.Send(ctx, plan)
			require.ErrorContains(t, err, "reverted in block 75")
			require.FileExists(t, s.journal.path)
			view, err := s.ResolveJournal(ctx)
			require.NoError(t, err)
			require.Contains(t, view, "waiting for a finalized view")
			require.Contains(t, view, hash.Hex()+" reverted")
			other := plan
			other.Tx.Purpose = "another operation"
			_, _, err = s.Send(ctx, other)
			require.ErrorContains(t, err, "transaction journal holds operation")
			require.Len(t, rpc.sent, 1)

			rpc.finalizedBlock = 75
			if replaced {
				rpc.blockHashes = map[uint64]ethcommon.Hash{75: {0xab}}
				rpc.receipt = func(ethcommon.Hash) *Receipt {
					if len(rpc.sent) == 2 {
						return &Receipt{Status: 1, BlockNumber: 76}
					}
					return &Receipt{Status: 0, BlockNumber: 75}
				}
				view, err = s.ResolveJournal(ctx)
				require.NoError(t, err)
				require.Contains(t, view, hash.Hex()+" mined")
				require.Len(t, rpc.sent, 2)
				require.Equal(t, rpc.raw[0], rpc.raw[1])
			} else {
				view, err = s.ResolveJournal(ctx)
				require.NoError(t, err)
				require.Contains(t, view, hash.Hex()+" reverted")
				require.NoFileExists(t, s.journal.path)
				require.FileExists(t, s.journal.consumedPath(hash))
				require.Len(t, rpc.sent, 1)
			}
		})
	}
}

func TestReconciledCallPreservesExplicitPurposeAndGeneration(t *testing.T) {
	s, plan, rpc := retrySender(t)
	plan.Tx.Purpose = "explicit-operation"
	plan.Tx.Generation = &TxGeneration{Contract: ethcommon.Address{1}, ID: 5, Number: 2}
	tracked, err := s.WithJournal(t.TempDir())
	require.NoError(t, err)
	defer tracked.CloseJournal()
	rpc.receipt = func(ethcommon.Hash) *Receipt { return &Receipt{Status: 1, BlockNumber: 90} }
	_, _, err = tracked.Send(context.Background(), plan)
	require.NoError(t, err)
	tx, _, ok := tracked.ReconciledCall(plan.Tx.To)
	require.True(t, ok)
	require.Equal(t, plan.Tx.Purpose, tx.Purpose)
	require.Equal(t, plan.Tx.Generation, tx.Generation)
	require.NoError(t, tracked.Confirm(context.Background(), tx))
	require.NoFileExists(t, tracked.journal.path)
}

func TestJournalDirectoryParentsAreSyncedOnFirstUse(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	transactions := filepath.Join(data, "vr-transactions")
	network := filepath.Join(transactions, "network")
	require.NoError(t, os.Mkdir(data, 0o700))
	var synced []string
	syncParent := func(path string) error {
		synced = append(synced, path)
		_, err := os.Stat(path)
		return err
	}
	require.NoError(t, makeJournalDir(data, network, syncParent))
	require.Equal(t, []string{data, transactions}, synced)
	require.DirExists(t, network)
	synced = nil
	require.NoError(t, makeJournalDir(data, network, syncParent))
	require.Equal(t, []string{data, transactions}, synced, "pre-existing journal parents are also synced")
	require.ErrorContains(t, makeJournalDir(data, filepath.Join(root, "other"), syncParent), "must be inside")

	fail := errors.New("parent sync failed")
	require.ErrorIs(t, makeJournalDir(data, filepath.Join(data, "another", "network"), func(path string) error {
		if path == data {
			return fail
		}
		return nil
	}), fail)
	require.NoDirExists(t, filepath.Join(data, "another", "network"))
}
