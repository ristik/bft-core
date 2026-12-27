package vrclient

import (
	"bytes"
	"cmp"
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
)

// Tx is one owner transaction, a VR or module call.
type Tx struct {
	To   ethcommon.Address
	Data []byte
	// Value is the native value of a payable call (custody.bond); nil is zero.
	Value *big.Int
	// Purpose identifies a logical operation whose calldata can be rebuilt (for example, a possession proof).
	// When empty, the method and its stable subject identify the operation.
	Purpose string
	// Generation identifies the custody or VR generation this operation concerns.
	Generation *TxGeneration
}

// Plan is a transaction as it would be sent: decoded, simulated and priced at the current head.
type Plan struct {
	From    ethcommon.Address
	Tx      Tx
	Call    Call
	Gas     uint64 // the estimate; the transaction carries 13/10 of it
	Tip     *big.Int
	FeeCap  *big.Int
	BaseFee *big.Int
	// SimErr is why the simulation refused the transaction (a revert, decoded where VR or the module knows the error). A plan with a
	// SimErr is never sent.
	SimErr  error
	mined   *minedTx
	pending bool
}

// Sender signs and sends owner transactions with the operator's EVM key.
type Sender struct {
	RPC     RPC
	Key     *ecdsa.PrivateKey
	ChainID *big.Int
	// Wait bounds the wait for a receipt (default 2 minutes).
	Wait time.Duration
	// Poll is the receipt poll interval (default 500 ms).
	Poll time.Duration
	// ReplacementFeeCap permits a replacement during explicit recovery up to this many wei per gas. Zero resends the same bytes.
	ReplacementFeeCap uint64
	// BeforeSend checks the original call immediately before signing or broadcasting an attempt.
	BeforeSend func(context.Context, Tx) error
	// ResolveReceipt supplies a terminal outcome for a successful receipt in explicit recovery.
	// An empty outcome uses the default effect checks. The resolver still requires finality.
	ResolveReceipt func(Tx, *Receipt) (string, error)
	// ExpectedSignerSet validates the original proposal and returns its staged addresses for apply recovery.
	ExpectedSignerSet func(Tx) ([MultisigSignerCount]ethcommon.Address, error)
	// RecoveryCommand names the journal command group in operator hints.
	RecoveryCommand string
	// WaitContext, when set (tests), supplies the bounded context for WaitSent and receipt waits instead of context.WithTimeout.
	WaitContext   func(context.Context, time.Duration) (context.Context, context.CancelFunc)
	participating bool
	journal       *txJournal
}

// From is the sender's address.
func (s Sender) From() ethcommon.Address { return ethcrypto.PubkeyToAddress(s.Key.PublicKey) }

// transientEstimate is the bound-execution node's refusal of an estimate built on a head that moved meanwhile; it is asked again.
const transientEstimate = "bound execution input rejected the block"

// Plan decodes, simulates (eth_estimateGas) and prices tx. The returned error is a transport failure; a refusal is Plan.SimErr.
func (s Sender) Plan(ctx context.Context, tx Tx) (Plan, error) {
	p := Plan{From: s.From(), Tx: tx, Tip: big.NewInt(1_000_000_000)}
	if err := s.Reconcile(ctx); err != nil {
		return p, err
	}
	if err := s.checkOperation(tx); err != nil {
		return p, err
	}
	if p.mined = s.reconciled(tx); p.mined != nil {
		return p, nil
	}
	if s.Journaled(tx) {
		p.pending = true
		return p, nil
	}
	call, err := DecodeCall(tx.Data)
	if err != nil {
		return p, err
	}
	p.Call = call
	var head struct {
		BaseFee *hexutil.Big `json:"baseFeePerGas"`
	}
	if err := s.RPC.CallContext(ctx, &head, "eth_getBlockByNumber", "latest", false); err != nil {
		return p, err
	}
	p.FeeCap = new(big.Int).Set(p.Tip)
	if head.BaseFee != nil {
		p.BaseFee = head.BaseFee.ToInt()
		p.FeeCap.Add(new(big.Int).Mul(p.BaseFee, big.NewInt(2)), p.Tip)
	}
	est := map[string]any{"from": p.From, "to": tx.To, "data": hexutil.Bytes(tx.Data)}
	if tx.Value != nil && tx.Value.Sign() > 0 {
		est["value"] = (*hexutil.Big)(tx.Value)
	}
	for attempt := 0; attempt < 6; attempt++ {
		var gas hexutil.Uint64
		err = s.RPC.CallContext(ctx, &gas, "eth_estimateGas", est)
		if err == nil {
			p.Gas = uint64(gas)
			return p, nil
		}
		if !strings.Contains(err.Error(), transientEstimate) {
			break
		}
		select {
		case <-ctx.Done():
			return p, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	p.SimErr = WrapRevert(err)
	return p, nil
}

// MaxCost is the most the transaction can cost (gas limit x fee cap), in wei.
func (p Plan) MaxCost() *big.Int {
	if p.FeeCap == nil {
		return new(big.Int)
	}
	return new(big.Int).Mul(new(big.Int).SetUint64(p.Gas*13/10), p.FeeCap)
}

// String is the operator's preview of the plan.
func (p Plan) String() string {
	var b strings.Builder
	if p.mined != nil {
		return fmt.Sprintf("  transaction %s already mined in block %d\n", p.mined.Hash, p.mined.Receipt.BlockNumber)
	}
	if p.pending {
		return "  waiting for the journaled transaction\n"
	}
	fmt.Fprintf(&b, "  from: %s\n  to:   %s\n  call: %s\n", p.From.Hex(), p.Tx.To.Hex(), strings.ReplaceAll(p.Call.String(), "\n", "\n  "))
	if p.SimErr != nil {
		fmt.Fprintf(&b, "  simulation: REFUSED: %v\n", p.SimErr)
		return b.String()
	}
	fmt.Fprintf(&b, "  simulation: ok, gas %d (limit %d), max fee %s wei/gas, at most %s wei\n", p.Gas, p.Gas*13/10, p.FeeCap, p.MaxCost())
	return b.String()
}

// Log is one receipt log.
type Log struct {
	Address ethcommon.Address `json:"address"`
	Topics  []ethcommon.Hash  `json:"topics"`
	Data    hexutil.Bytes     `json:"data"`
}

// Receipt is the part of a receipt the CLI reads.
type Receipt struct {
	Status      hexutil.Uint64 `json:"status"`
	BlockNumber hexutil.Uint64 `json:"blockNumber"`
	BlockHash   ethcommon.Hash `json:"blockHash"`
	TxHash      ethcommon.Hash `json:"transactionHash"`
	GasUsed     hexutil.Uint64 `json:"gasUsed"`
	Logs        []Log          `json:"logs"`
}

// Send signs and sends a simulated plan as an EIP-1559 transaction and waits for its receipt; it fails unless the transaction succeeded.
// A successful transaction is returned once the node's state includes it; otherwise it comes with an UnconfirmedError.
func (s Sender) Send(ctx context.Context, p Plan) (ethcommon.Hash, *Receipt, error) {
	h, r, err := s.send(ctx, p)
	if err == nil && r != nil {
		err = AwaitHead(ctx, s.RPC, h, uint64(r.BlockNumber), cmp.Or(s.Poll, 500*time.Millisecond))
	}
	return h, r, err
}

func (s Sender) send(ctx context.Context, p Plan) (ethcommon.Hash, *Receipt, error) {
	if err := s.Reconcile(ctx); err != nil {
		return ethcommon.Hash{}, nil, err
	}
	if err := s.checkOperation(p.Tx); err != nil {
		return ethcommon.Hash{}, nil, err
	}
	if mined := s.reconciled(p.Tx); mined != nil {
		return mined.Hash, mined.Receipt, nil
	}
	if s.Journaled(p.Tx) {
		txs, err := s.decodeAttempts(s.journal.pending)
		if err != nil {
			return ethcommon.Hash{}, nil, err
		}
		return s.waitJournaled(ctx, txs)
	}
	if p.pending || p.mined != nil {
		return ethcommon.Hash{}, nil, errors.New("the journal changed after planning the transaction")
	}
	if p.SimErr != nil {
		return ethcommon.Hash{}, nil, fmt.Errorf("not sent: the simulation refused it: %w", p.SimErr)
	}
	nonce, height, err := s.planNonce(ctx, p.From)
	if err != nil {
		return ethcommon.Hash{}, nil, err
	}
	if s.participating {
		var prior *types.Transaction
		if s.journal != nil && s.journal.reuse != nil {
			prior = s.journal.reuse.pooled
		}
		p.Tip, p.FeeCap = participationFees(p.Tip, p.FeeCap, p.BaseFee, prior)
		if p.FeeCap == nil {
			return ethcommon.Hash{}, nil, errors.New("election transaction exceeds the participant fee limit")
		}
	}
	if err := s.checkSend(ctx, p.Tx); err != nil {
		return ethcommon.Hash{}, nil, err
	}
	tx, err := types.SignNewTx(s.Key, types.LatestSignerForChainID(s.ChainID), &types.DynamicFeeTx{ChainID: s.ChainID, Nonce: nonce,
		GasTipCap: p.Tip, GasFeeCap: p.FeeCap, Gas: p.Gas * 13 / 10, To: &p.Tx.To, Data: p.Tx.Data, Value: p.Tx.Value})
	if err != nil {
		return ethcommon.Hash{}, nil, err
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		return ethcommon.Hash{}, nil, err
	}
	if s.journal != nil {
		entry := &pendingTx{Purpose: txPurpose(p.Tx), Family: txFamily(p.Tx), Scope: p.Tx.Generation, FinalizedHeight: height,
			Intent: intentOf(p.Tx), Attempts: []txAttempt{{Raw: raw, NeverBroadcast: s.participating || isSignerSetApply(p.Tx.Data)}}}
		if err := s.journal.save(entry); err != nil {
			return tx.Hash(), nil, err
		}
		s.journal.reuse = nil
		return s.sendJournaled(ctx, []*types.Transaction{tx})
	}
	if err := s.checkSend(ctx, p.Tx); err != nil {
		return tx.Hash(), nil, err
	}
	if err := s.broadcast(ctx, raw); err != nil {
		return tx.Hash(), nil, err
	}
	return s.waitForReceipt(ctx, []ethcommon.Hash{tx.Hash()})
}

// WaitSent waits until the transactions of this account that the node holds are mined, whoever sent them, and records the receipt of the
// journaled one: a state read before that misses their effect. Wait bounds everything, also an RPC that does not answer. A journaled
// transaction the node does not hold is left to Send and to the explicit resolve.
func (s Sender) WaitSent(ctx context.Context, w io.Writer) error {
	wait, poll := cmp.Or(s.Wait, 2*time.Minute), cmp.Or(s.Poll, 500*time.Millisecond)
	bounded, cancel := s.waitContext(ctx, wait)
	defer cancel()
	var sent, mined hexutil.Uint64
	err := s.RPC.CallContext(bounded, &sent, "eth_getTransactionCount", s.From(), "pending")
	for told := false; err == nil; told = true {
		if err = s.RPC.CallContext(bounded, &mined, "eth_getTransactionCount", s.From(), "latest"); err == nil && mined >= sent {
			err = s.Reconcile(bounded)
			break
		}
		if err == nil && !told {
			fmt.Fprintf(w, "waiting for %d transaction(s) of %s sent earlier\n", sent-mined, s.From())
		}
		select {
		case <-bounded.Done():
			err = bounded.Err()
		case <-time.After(poll):
		}
	}
	if err != nil && bounded.Err() != nil && ctx.Err() == nil {
		return fmt.Errorf("transactions of %s sent earlier were not mined within %s, or the node did not answer. Nothing more was sent. Run this again later; "+
			"`%s resolve` handles a transaction that was dropped or replaced", s.From(), wait, s.recoveryCommand())
	}
	return err
}

func (s Sender) planNonce(ctx context.Context, from ethcommon.Address) (uint64, uint64, error) {
	if s.participating {
		view, height, err := New(s.RPC, ethcommon.Address{}).PinCanonical(ctx, "finalized")
		if err != nil {
			return 0, 0, err
		}
		var reuse *participantNonceReuse
		if s.journal != nil {
			reuse = s.journal.reuse
			if reuse != nil && height < reuse.height {
				return 0, 0, errParticipationLag
			}
		}
		nonce, err := s.nonceAt(ctx, view)
		if err == nil && s.journal != nil && (nonce < s.journal.nextNonce || reuse != nil && nonce != reuse.nonce) {
			return 0, 0, errors.New("the certified account nonce changed during election planning; poll again")
		}
		return nonce, height, err
	}
	var nonce hexutil.Uint64
	err := s.RPC.CallContext(ctx, &nonce, "eth_getTransactionCount", from, "pending")
	if s.journal != nil {
		return max(uint64(nonce), s.journal.nextNonce), 0, err
	}
	return uint64(nonce), 0, err
}

func (s Sender) checkSend(ctx context.Context, tx Tx) error {
	if s.BeforeSend == nil {
		if isSignerSetApply(tx.Data) {
			return errSignerSetApplyNeedsGovernance
		}
		return nil
	}
	return s.BeforeSend(ctx, tx)
}

var (
	errSignerSetApplyNeedsGovernance = errors.New("saved signer-set apply requires the governance preflight. Use ubft governance tx resolve")
	// ErrSignerSetSuperseded reports that the original set is no longer staged.
	ErrSignerSetSuperseded = errors.New("the saved signer-set apply was superseded")
)

func isSignerSetApply(data []byte) bool {
	return bytes.Equal(data, MultisigABI.Methods["applySigners"].ID)
}

func (s Sender) broadcast(ctx context.Context, raw []byte) error {
	return s.RPC.CallContext(ctx, nil, "eth_sendRawTransaction", hexutil.Bytes(raw))
}

func (s Sender) minedReceipt(ctx context.Context, hashes []ethcommon.Hash) (ethcommon.Hash, *Receipt, error) {
	for _, hash := range hashes {
		var r *Receipt
		if err := s.RPC.CallContext(ctx, &r, "eth_getTransactionReceipt", hash); err != nil {
			return hash, nil, err
		}
		if r != nil && s.journal != nil {
			canonical, err := s.canonicalReceipt(ctx, hash, r)
			if err != nil {
				return hash, nil, err
			}
			if !canonical {
				continue
			}
		}
		if r != nil {
			if r.Status != 1 {
				return hash, r, fmt.Errorf("transaction %s reverted in block %d", hash, r.BlockNumber)
			}
			return hash, r, nil
		}
	}
	return hashes[len(hashes)-1], nil, nil
}

func (s Sender) waitContext(ctx context.Context, wait time.Duration) (context.Context, context.CancelFunc) {
	if s.WaitContext != nil {
		return s.WaitContext(ctx, wait)
	}
	return context.WithTimeout(ctx, wait)
}

func (s Sender) waitForReceipt(ctx context.Context, hashes []ethcommon.Hash) (ethcommon.Hash, *Receipt, error) {
	wait, poll := s.Wait, s.Poll
	if wait == 0 {
		wait = 2 * time.Minute
	}
	if poll == 0 {
		poll = 500 * time.Millisecond
	}
	bounded, cancel := s.waitContext(ctx, wait)
	defer cancel()
	for {
		hash, r, err := s.minedReceipt(bounded, hashes)
		if r != nil || (err != nil && bounded.Err() == nil) {
			return hash, r, err
		}
		select {
		case <-bounded.Done():
			if ctx.Err() != nil {
				return hash, nil, ctx.Err()
			}
			return hash, nil, fmt.Errorf("transaction %s was not mined within %s", hash, wait)
		case <-time.After(poll):
		}
	}
}

// RegisteredID reads the id from a register receipt's Registered(id, owner, bindingRef) log.
func RegisteredID(r *Receipt, registry ethcommon.Address) (uint64, bool) {
	ev := VRABI.Events["Registered"]
	for _, l := range r.Logs {
		if l.Address == registry && len(l.Topics) == 3 && l.Topics[0] == ev.ID {
			return new(big.Int).SetBytes(l.Topics[1].Bytes()).Uint64(), true
		}
	}
	return 0, false
}
