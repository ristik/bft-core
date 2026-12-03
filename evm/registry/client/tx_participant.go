package vrclient

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
)

const (
	participantFeeCap    = 10_000_000_000 // 10 gwei per gas
	participantRetryAge  = 30 * time.Second
	participantRetryWait = 15 * time.Second
)

var errParticipationLag = errors.New("waiting for the finalized RPC to reach the saved election height")

type participantNonceReuse struct {
	nonce, height uint64
	pooled        *types.Transaction
}

// ResumeParticipation resolves only the configured member's election transactions.
// A finalized nonce or a certified obsolete call permits progress. An obsolete
// call holds its nonce until it is consumed or atomically replaced by the next call.
func (s Sender) ResumeParticipation(ctx context.Context, client *Client, election common.Address, member uint64, expected common.Hash) (Sender, error) {
	s.participating = true
	return s, s.resumeParticipation(ctx, client, election, member, expected, time.Now())
}

func (s Sender) resumeParticipation(ctx context.Context, client *Client, election common.Address, member uint64, expected common.Hash, now time.Time) error {
	j := s.journal
	if j == nil || j.pending == nil {
		return nil
	}
	p := *j.pending
	original, err := s.originalCall(&p)
	if err != nil {
		return err
	}
	rid, method, err := participationCall(original, election, client.Registry, member)
	if err != nil {
		return err
	}
	view, height, err := client.PinCanonical(ctx, "finalized")
	if err != nil {
		return err
	}
	if height < p.FinalizedHeight {
		return errParticipationLag
	}
	nonce, err := s.nonceAt(ctx, view)
	if err != nil {
		return err
	}
	txs, err := s.decodeAttempts(&p)
	if err != nil {
		return err
	}
	last := txs[len(txs)-1]
	if nonce > last.Nonce() {
		j.nextNonce = nonce
		return j.save(nil)
	}
	if nonce < last.Nonce() {
		return errors.New("waiting for the certified account nonce to reach the saved election transaction")
	}
	open, err := view.OpenResult(ctx, election)
	if err != nil {
		return err
	}
	if open != expected {
		return errors.New("the certified open result changed; poll again")
	}
	mined, _, err := s.scanReceipts(ctx, &p, txHashes(txs))
	if err != nil {
		return err
	}
	if mined != nil {
		return errors.New("waiting for the election transaction's nonce to be certified")
	}
	if p.Mined != nil {
		if err := s.clearReceipt(); err != nil {
			return err
		}
		p.Mined = nil
	}
	obsolete, err := participationObsolete(ctx, view, election, member, rid, open, method)
	if err != nil {
		return err
	}
	if obsolete {
		return s.reuseParticipantNonce(ctx, p, txs, height)
	}
	if txs, err = s.retryParticipation(ctx, &p, txs, now); err != nil {
		return err
	}
	s.Wait = participantRetryWait
	if _, _, err := s.sendJournaled(ctx, txs); err != nil {
		return err
	}
	return errors.New("waiting for the election transaction's nonce to be certified")
}

func (s Sender) reuseParticipantNonce(ctx context.Context, p pendingTx, txs []*types.Transaction, height uint64) error {
	reuse := &participantNonceReuse{nonce: txs[0].Nonce(), height: height}
	// An older attempt can still be in the pool if the newest broadcast failed.
	for i := len(txs) - 1; i >= 0; i-- {
		var known *struct {
			BlockHash *common.Hash `json:"blockHash"`
		}
		if err := s.RPC.CallContext(ctx, &known, "eth_getTransactionByHash", txs[i].Hash()); err != nil {
			return err
		}
		if known == nil {
			continue
		}
		if known.BlockHash != nil {
			return errors.New("waiting for the election transaction's nonce to be certified")
		}
		if bumpFee(txs[i].GasFeeCap()).Cmp(big.NewInt(participantFeeCap)) > 0 {
			return errors.Join(errors.New("waiting for the pooled election transaction at the fee ceiling"), s.broadcast(ctx, p.Attempts[i].Raw))
		}
		reuse.pooled = txs[i]
		break
	}
	s.journal.reuse = reuse
	return nil
}

func participationCall(tx Tx, election, registry common.Address, member uint64) ([32]byte, string, error) {
	call, err := DecodeCall(tx.Data)
	if err != nil || call.Contract != "ElectionPolicy" || tx.Value.Sign() != 0 {
		return [32]byte{}, "", errors.New("the transaction journal holds a non-participant operation; use validator tx resolve")
	}
	valid := false
	switch call.Method {
	case "submitAssignmentPoPs":
		pops := *abi.ConvertType(call.Args[1].Value, new([]PoPInput)).(*[]PoPInput)
		valid = tx.To == election && len(pops) == 1 && pops[0].Id == member
	case "finalizeCandidate":
		valid = tx.To == election
	case "publish":
		valid = tx.To == registry
	}
	if !valid {
		return [32]byte{}, "", errors.New("the transaction journal holds another operation; use validator tx resolve")
	}
	return call.Args[0].Value.([32]byte), call.Method, nil
}

func participationObsolete(ctx context.Context, view *Client, election common.Address, member uint64, result, open [32]byte, method string) (bool, error) {
	if result != open {
		return true, nil
	}
	out, err := view.Output(ctx, result)
	if err != nil || out.State != 1 { // Reserved
		return err == nil, err
	}
	var progress uint64
	if err := view.call(ctx, view.Seal, sealABI, "progress", &progress); err != nil {
		return false, err
	}
	if progress >= out.ExpiresAtProgress {
		return true, nil
	}
	switch method {
	case "submitAssignmentPoPs":
		var proof [32]byte
		err := view.CallPos(ctx, election, PosPublishABI, "popHash", &proof, result, member)
		return proof != ([32]byte{}), err
	case "finalizeCandidate":
		p, err := view.Publication(ctx, election, result)
		return p.Published || p.Lost, err
	default:
		return false, nil
	}
}

func (s Sender) retryParticipation(ctx context.Context, p *pendingTx, txs []*types.Transaction, now time.Time) ([]*types.Transaction, error) {
	last := txs[len(txs)-1]
	attempt := p.Attempts[len(txs)-1]
	if attempt.NeverBroadcast {
		return txs, nil
	}
	saved := attempt.SavedAt
	if saved == 0 {
		p.Attempts = slices.Clone(p.Attempts)
		p.Attempts[len(txs)-1].SavedAt = now.Unix()
		return txs, s.journal.save(p)
	}
	if now.Sub(time.Unix(saved, 0)) < participantRetryAge {
		return txs, nil
	}
	var head struct {
		BaseFee *hexutil.Big `json:"baseFeePerGas"`
	}
	if err := s.RPC.CallContext(ctx, &head, "eth_getBlockByNumber", "latest", false); err != nil {
		return nil, err
	}
	var baseFee *big.Int
	if head.BaseFee != nil {
		baseFee = head.BaseFee.ToInt()
	}
	tip, cap := participationFees(last.GasTipCap(), last.GasFeeCap(), baseFee, last)
	if cap == nil {
		return txs, nil // retry the exact bytes while the required replacement price is above the limit
	}
	replacement, err := types.SignNewTx(s.Key, types.LatestSignerForChainID(s.ChainID), &types.DynamicFeeTx{
		ChainID: s.ChainID, Nonce: last.Nonce(), To: last.To(), Gas: last.Gas(), Data: last.Data(),
		Value: last.Value(), GasTipCap: tip, GasFeeCap: cap,
	})
	if err != nil {
		return nil, err
	}
	raw, err := replacement.MarshalBinary()
	if err != nil {
		return nil, err
	}
	p.Attempts = append(slices.Clone(p.Attempts), txAttempt{Raw: raw, NeverBroadcast: true})
	if err := s.journal.save(p); err != nil {
		return nil, fmt.Errorf("saving election replacement: %w", err)
	}
	return append(txs, replacement), nil
}

func participationFees(tip, fee, base *big.Int, prior *types.Transaction) (*big.Int, *big.Int) {
	limit := big.NewInt(participantFeeCap)
	minimum := new(big.Int).Set(tip)
	if prior != nil {
		tip = maxBig(tip, bumpFee(prior.GasTipCap()))
		minimum = maxBig(tip, bumpFee(prior.GasFeeCap()))
	}
	if base != nil {
		minimum = maxBig(minimum, new(big.Int).Add(base, tip))
		fee = maxBig(fee, new(big.Int).Add(new(big.Int).Lsh(base, 1), tip))
	}
	if minimum.Cmp(limit) > 0 {
		return nil, nil
	}
	fee = maxBig(fee, minimum)
	if fee.Cmp(limit) > 0 {
		fee = limit
	}
	return tip, fee
}

func maxBig(a, b *big.Int) *big.Int {
	if a.Cmp(b) > 0 {
		return a
	}
	return b
}
