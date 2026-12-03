package vrclient

import (
	"context"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/stretchr/testify/require"
)

var participantElection = common.Address{1}

type participationRPC struct {
	*retryRPC
	open     common.Hash
	proof    common.Hash
	progress uint64
	baseFee  *big.Int
	pooled   map[common.Hash]bool
}

func (r *participationRPC) CallContext(ctx context.Context, result any, method string, args ...any) error {
	if method == "eth_getTransactionByHash" {
		type lookup = struct {
			BlockHash *common.Hash `json:"blockHash"`
		}
		if r.pooled[args[0].(common.Hash)] {
			*result.(**lookup) = &lookup{}
		}
		return nil
	}
	if method == "eth_getBlockByNumber" && args[0] == "latest" {
		// Match the participant's base-fee read, independent of receipt reconstruction.
		head := result.(*struct {
			BaseFee *hexutil.Big `json:"baseFeePerGas"`
		})
		head.BaseFee = (*hexutil.Big)(r.baseFee)
		return nil
	}
	if method != "eth_call" {
		return r.retryRPC.CallContext(ctx, result, method, args...)
	}
	block := args[1].(map[string]any)
	require.Equal(r.t, true, block["requireCanonical"])
	data := args[0].(map[string]any)["data"].(hexutil.Bytes)
	var output abi.Arguments
	var value any
	switch hexutil.Encode(data[:4]) {
	case hexutil.Encode(PosPublishABI.Methods["openResult"].ID):
		output, value = PosPublishABI.Methods["openResult"].Outputs, [32]byte(r.open)
	case hexutil.Encode(PosPublishABI.Methods["popHash"].ID):
		output, value = PosPublishABI.Methods["popHash"].Outputs, [32]byte(r.proof)
	case hexutil.Encode(VRABI.Methods["output"].ID):
		output, value = VRABI.Methods["output"].Outputs, OutputView{State: 1, ExpiresAtProgress: 100}
	case hexutil.Encode(sealABI.Methods["progress"].ID):
		output, value = sealABI.Methods["progress"].Outputs, r.progress
	default:
		r.t.Fatalf("unexpected election read %x", data[:4])
	}
	raw, err := output.Pack(value)
	require.NoError(r.t, err)
	*result.(*hexutil.Bytes) = raw
	return nil
}

func participantPlan(t *testing.T, s Sender, rid common.Hash) Plan {
	t.Helper()
	data, err := PosCalldata(PosPublishABI, "submitAssignmentPoPs", [32]byte(rid), []PoPInput{{Id: 1}})
	require.NoError(t, err)
	return Plan{From: s.From(), Tx: Tx{To: participantElection, Data: data}, Gas: 100_000,
		Tip: big.NewInt(1_000_000_000), FeeCap: big.NewInt(2_000_000_000)}
}

func participationFixture(t *testing.T) (Sender, *Client, *participationRPC, func() Sender) {
	t.Helper()
	s, _, backend := retrySender(t)
	backend.finalizedNonce = 7
	rpc := &participationRPC{retryRPC: backend, open: common.Hash{1}, baseFee: big.NewInt(1)}
	s.RPC = rpc
	dir := t.TempDir()
	openJournal := func() Sender {
		j, err := s.WithJournal(dir)
		require.NoError(t, err)
		t.Cleanup(j.CloseJournal)
		return j
	}
	return s, New(rpc, DefaultRegistry), rpc, openJournal
}

func TestParticipationRebroadcastsFailedSendAfterRestart(t *testing.T) {
	ctx := context.Background()
	_, view, rpc, open := participationFixture(t)
	first, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.NoError(t, err)
	rpc.sendErr = errors.New("RPC failed before accepting the send")
	_, _, err = first.Send(ctx, participantPlan(t, first, rpc.open))
	require.ErrorContains(t, err, "RPC failed")
	first.CloseJournal()

	rpc.sendErr = nil
	rpc.receipt = func(common.Hash) *Receipt {
		if len(rpc.sent) == 2 {
			return &Receipt{Status: 1, BlockNumber: 75}
		}
		return nil
	}
	second, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.ErrorContains(t, err, "waiting for the election transaction")
	require.Len(t, rpc.raw, 2)
	require.Equal(t, rpc.raw[0], rpc.raw[1])
	rpc.finalizedNonce++
	second.CloseJournal()
	last, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.NoError(t, err)
	require.Nil(t, last.journal.pending)
	require.Zero(t, rpc.nonceReads, "only the certified nonce governs participant recovery")
}

func TestParticipationRebroadcastsBytesSavedBeforeAnySend(t *testing.T) {
	ctx := context.Background()
	_, view, rpc, open := participationFixture(t)
	first := open()
	plan := participantPlan(t, first, rpc.open)
	to := plan.Tx.To
	tx, err := types.SignNewTx(first.Key, types.LatestSignerForChainID(first.ChainID), &types.DynamicFeeTx{
		ChainID: first.ChainID, Nonce: 7, To: &to, Gas: plan.Gas, Data: plan.Tx.Data,
		GasTipCap: plan.Tip, GasFeeCap: plan.FeeCap,
	})
	require.NoError(t, err)
	raw, err := tx.MarshalBinary()
	require.NoError(t, err)
	require.NoError(t, first.journal.save(&pendingTx{Purpose: txPurpose(plan.Tx), Intent: intentOf(plan.Tx),
		Attempts: []txAttempt{{Raw: raw, NeverBroadcast: true, SavedAt: time.Now().Add(-time.Hour).Unix()}}}))
	first.CloseJournal()
	rpc.sendErr = errors.New("stop after observing the send")
	_, err = open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.ErrorContains(t, err, "stop after observing")
	require.Equal(t, [][]byte{raw}, rpc.raw)
}

func TestParticipationReusesObsoleteNonceForNextResult(t *testing.T) {
	for _, obsolete := range []string{"expired", "recorded"} {
		t.Run(obsolete, func(t *testing.T) {
			ctx := context.Background()
			_, view, rpc, open := participationFixture(t)
			first, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
			require.NoError(t, err)
			rpc.sendErr = errors.New("ambiguous send")
			_, _, err = first.Send(ctx, participantPlan(t, first, rpc.open))
			require.Error(t, err)
			first.CloseJournal()
			rpc.pooled = map[common.Hash]bool{rpc.sent[0].Hash(): true}
			if obsolete == "expired" {
				rpc.progress = 100
			} else {
				rpc.proof = common.Hash{9}
			}
			parked, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
			require.NoError(t, err)
			require.NotNil(t, parked.journal.reuse)
			_, err = parked.Plan(ctx, participantPlan(t, parked, rpc.open).Tx)
			require.ErrorContains(t, err, "operation is obsolete")
			require.Len(t, rpc.sent, 1, "obsolete calldata stays unsent")
			parked.CloseJournal()
			rpc.open = common.Hash{2}
			rpc.sendErr = nil
			rpc.receipt = func(hash common.Hash) *Receipt {
				if len(rpc.sent) > 1 && hash == rpc.sent[1].Hash() {
					return &Receipt{Status: 1, BlockNumber: 80}
				}
				return nil
			}
			next, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
			require.NoError(t, err)
			plan := participantPlan(t, next, rpc.open)
			_, _, err = next.Send(ctx, plan)
			require.NoError(t, err)
			require.Len(t, rpc.sent, 2)
			require.Equal(t, rpc.sent[0].Nonce(), rpc.sent[1].Nonce())
			require.Equal(t, plan.Tx.Data, rpc.sent[1].Data())
			require.Equal(t, bumpFee(rpc.sent[0].GasFeeCap()), rpc.sent[1].GasFeeCap())
			require.True(t, next.Journaled(plan.Tx))
		})
	}
}

func TestParticipationReusesEvictedNonceAtMarketPriceAfterExpiry(t *testing.T) {
	for _, pooled := range []bool{false, true} {
		name := "never accepted"
		if pooled {
			name = "pooled then evicted"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			_, view, rpc, open := participationFixture(t)
			first, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
			require.NoError(t, err)
			plan := participantPlan(t, first, rpc.open)
			plan.FeeCap = big.NewInt(participantFeeCap)
			rpc.sendErr = errors.New("failed before receiving a broadcast response")
			_, _, err = first.Send(ctx, plan)
			require.ErrorIs(t, err, rpc.sendErr)
			first.CloseJournal()
			old := rpc.sent[0]
			require.Equal(t, int64(participantFeeCap), old.GasFeeCap().Int64())
			rpc.progress = 100
			rpc.sendErr = nil
			if pooled {
				rpc.pooled = map[common.Hash]bool{old.Hash(): true}
				parked, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
				require.ErrorContains(t, err, "fee ceiling")
				require.Equal(t, [][]byte{rpc.raw[0], rpc.raw[0]}, rpc.raw)
				require.True(t, parked.Journaled(plan.Tx))
				parked.CloseJournal()
				rpc.pooled = nil
			} else {
				parked, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
				require.NoError(t, err)
				_, err = parked.Plan(ctx, plan.Tx)
				require.ErrorContains(t, err, "operation is obsolete")
				require.Len(t, rpc.raw, 1)
				parked.CloseJournal()
			}
			rpc.open = common.Hash{2}
			rpc.receipt = func(hash common.Hash) *Receipt {
				if hash != old.Hash() {
					return &Receipt{Status: 1, BlockNumber: 80}
				}
				return nil
			}
			next, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
			require.NoError(t, err)
			plan = participantPlan(t, next, rpc.open)
			_, receipt, err := next.Send(ctx, plan)
			require.NoError(t, err)
			require.EqualValues(t, 1, receipt.Status)
			successor := rpc.sent[len(rpc.sent)-1]
			require.Equal(t, old.Nonce(), successor.Nonce())
			require.Equal(t, plan.Tx.Data, successor.Data())
			require.Equal(t, plan.Tip, successor.GasTipCap())
			require.Equal(t, plan.FeeCap, successor.GasFeeCap())
		})
	}
}

func TestParticipationWaitsWhenFinalizedRPCGoesBackOneBlock(t *testing.T) {
	ctx := context.Background()
	_, view, rpc, open := participationFixture(t)
	first, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.NoError(t, err)
	plan := participantPlan(t, first, rpc.open)
	rpc.sendErr = errors.New("failed before accepting the broadcast")
	_, _, err = first.Send(ctx, plan)
	require.ErrorIs(t, err, rpc.sendErr)
	require.Equal(t, rpc.finalizedBlock, first.journal.pending.FinalizedHeight)
	saved, err := os.ReadFile(first.journal.path)
	require.NoError(t, err)
	first.CloseJournal()

	rpc.finalizedBlock--
	rpc.open = common.Hash{2} // The preceding result is still open at the older block.
	second, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.ErrorIs(t, err, errParticipationLag)
	require.True(t, second.Journaled(plan.Tx))
	require.Len(t, rpc.raw, 1)
	after, err := os.ReadFile(second.journal.path)
	require.NoError(t, err)
	require.Equal(t, saved, after)
}

func TestParticipationPriceSpikeBumpsTheSameNonceWithinTheLimit(t *testing.T) {
	ctx := context.Background()
	_, view, rpc, open := participationFixture(t)
	first, err := open().ResumeParticipation(ctx, view, participantElection, 1, rpc.open)
	require.NoError(t, err)
	rpc.sendErr = errors.New("fee too low")
	_, _, err = first.Send(ctx, participantPlan(t, first, rpc.open))
	require.Error(t, err)
	first.CloseJournal()

	retry := open()
	retry.participating = true
	later := time.Now().Add(time.Minute)
	rpc.baseFee = big.NewInt(20_000_000_000)
	err = retry.resumeParticipation(ctx, view, participantElection, 1, rpc.open, later)
	require.ErrorContains(t, err, "fee too low")
	require.Equal(t, rpc.raw[0], rpc.raw[1], "a fee above the limit cannot authorize replacement")
	rpc.baseFee = big.NewInt(4_000_000_000)
	err = retry.resumeParticipation(ctx, view, participantElection, 1, rpc.open, later)
	require.ErrorContains(t, err, "fee too low")
	require.Len(t, rpc.sent, 3)
	firstTx, replacement := rpc.sent[0], rpc.sent[2]
	require.Equal(t, firstTx.Nonce(), replacement.Nonce())
	require.Equal(t, firstTx.Data(), replacement.Data())
	require.Equal(t, int64(9_125_000_000), replacement.GasFeeCap().Int64())
	require.Equal(t, int64(1_125_000_000), replacement.GasTipCap().Int64())
}
