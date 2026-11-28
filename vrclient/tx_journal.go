package vrclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/gofrs/flock"
)

type txAttempt struct {
	Raw      hexutil.Bytes `json:"raw"`
	Accepted bool          `json:"accepted"`
}

type pendingTx struct {
	Purpose  string      `json:"purpose"`
	Attempts []txAttempt `json:"attempts"`
}

type minedTx struct {
	purpose string
	hash    ethcommon.Hash
	receipt *Receipt
}

// A journal has at most one unsettled operation per chain and sender. The lock spans
// reconciliation, planning and sending, including between CLI processes using the same directory.
type txJournal struct {
	path      string
	lock      *flock.Flock
	pending   *pendingTx
	recovered *minedTx
	nextNonce uint64
}

// WithJournal opens the sender's transaction journal in dir. CloseJournal releases the lock.
// The caller should call Resume before making any reads used to plan a new transaction.
func (s Sender) WithJournal(dir string) (Sender, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return s, err
	}
	path := filepath.Join(dir, s.ChainID.String()+"-"+s.From().Hex()+".json")
	j := &txJournal{path: path, lock: flock.New(path + ".lock")}
	ok, err := j.lock.TryLock()
	if err != nil {
		return s, err
	}
	if !ok {
		return s, fmt.Errorf("another validator command holds the transaction journal for %s", s.From())
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- journal location is configured by the operator
	if err == nil {
		err = json.Unmarshal(raw, &j.pending)
		if err == nil {
			_, err = s.decodeAttempts(j.pending)
		}
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = j.lock.Unlock()
		return s, fmt.Errorf("reading transaction journal %s: %w", path, err)
	}
	s.journal = j
	return s, nil
}

// CloseJournal releases the journal lock. It leaves any unsettled transaction on disk.
func (s Sender) CloseJournal() {
	if s.journal != nil {
		_ = s.journal.lock.Unlock()
	}
}

func txPurpose(tx Tx) string {
	if tx.Purpose != "" {
		return "operation:" + tx.Purpose
	}
	var value []byte
	if tx.Value != nil {
		value = tx.Value.Bytes()
	}
	return ethcrypto.Keccak256Hash(tx.To[:], ethcrypto.Keccak256(value), tx.Data).Hex()
}

func (s Sender) reconciled(tx Tx) *minedTx {
	if s.journal != nil && s.journal.recovered != nil && s.journal.recovered.purpose == txPurpose(tx) {
		return s.journal.recovered
	}
	return nil
}

// Reconciled reports whether Resume found a successful receipt for this operation.
func (s Sender) Reconciled(tx Tx) bool { return s.reconciled(tx) != nil }

// Resume reconciles any outstanding transaction before the caller plans new work. It
// remembers a recovered success for this command, even if the next state read is stale.
func (s Sender) Resume(ctx context.Context) error {
	if s.journal == nil || s.journal.pending == nil {
		return nil
	}
	purpose := s.journal.pending.Purpose
	hash, receipt, err := s.finish(ctx, true)
	if err != nil {
		return fmt.Errorf("resuming transaction %s: %w", hash, err)
	}
	s.journal.recovered = &minedTx{purpose: purpose, hash: hash, receipt: receipt}
	return nil
}

func (s Sender) decodeAttempts(p *pendingTx) ([]*types.Transaction, error) {
	if p == nil || p.Purpose == "" || len(p.Attempts) == 0 || len(p.Attempts) > 2 {
		return nil, errors.New("invalid pending transaction")
	}
	signer := types.LatestSignerForChainID(s.ChainID)
	txs := make([]*types.Transaction, 0, len(p.Attempts))
	for _, a := range p.Attempts {
		tx := new(types.Transaction)
		if err := tx.UnmarshalBinary(a.Raw); err != nil {
			return nil, err
		}
		from, err := types.Sender(signer, tx)
		if err != nil || from != s.From() || tx.Type() != types.DynamicFeeTxType || tx.To() == nil {
			return nil, errors.New("pending transaction does not belong to this sender and chain")
		}
		txs = append(txs, tx)
	}
	if len(txs) == 2 {
		a, b := txs[0], txs[1]
		if a.Nonce() != b.Nonce() || *a.To() != *b.To() || a.Value().Cmp(b.Value()) != 0 || a.Gas() != b.Gas() ||
			!bytes.Equal(a.Data(), b.Data()) || len(b.AccessList()) != 0 || b.GasTipCap().Cmp(bumpFee(a.GasTipCap())) < 0 ||
			b.GasFeeCap().Cmp(bumpFee(a.GasFeeCap())) < 0 {
			return nil, errors.New("pending replacement changes more than the fees or has an insufficient bump")
		}
	}
	return txs, nil
}

func (s Sender) finish(ctx context.Context, resume bool) (ethcommon.Hash, *Receipt, error) {
	j := s.journal
	p := j.pending
	txs, err := s.decodeAttempts(p)
	if err != nil {
		return ethcommon.Hash{}, nil, err
	}
	hashes := make([]ethcommon.Hash, len(txs))
	for i, tx := range txs {
		hashes[i] = tx.Hash()
	}
	settle := func(hash ethcommon.Hash, r *Receipt, err error) (ethcommon.Hash, *Receipt, error) {
		if r != nil {
			j.nextNonce = txs[0].Nonce() + 1
			if e := j.save(nil); e != nil {
				err = errors.Join(err, e)
			}
		}
		return hash, r, err
	}
	if resume {
		if hash, r, err := s.minedReceipt(ctx, hashes); r != nil || err != nil {
			return settle(hash, r, err)
		}
		if len(txs) == 1 && p.Attempts[0].Accepted {
			replacement, raw, err := s.replacement(txs[0])
			if err != nil {
				return hashes[0], nil, err
			}
			if replacement != nil {
				p = &pendingTx{Purpose: p.Purpose, Attempts: []txAttempt{p.Attempts[0], {Raw: raw}}}
				if err := j.save(p); err != nil {
					return hashes[0], nil, err
				}
				hashes = append(hashes, replacement.Hash())
			}
		}
	}
	last := len(p.Attempts) - 1
	if !p.Attempts[last].Accepted {
		// The original may have mined while a replacement was being prepared. Also check
		// here when reopening a save made before a send whose RPC result is unknown.
		if resume {
			if hash, r, err := s.minedReceipt(ctx, hashes); r != nil || err != nil {
				return settle(hash, r, err)
			}
		}
		if err := s.broadcast(ctx, p.Attempts[last].Raw); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already known") {
			hash, r, readErr := s.minedReceipt(ctx, hashes)
			if r != nil {
				return settle(hash, r, readErr)
			}
			return hashes[last], nil, errors.Join(err, readErr)
		}
		accepted := &pendingTx{Purpose: p.Purpose, Attempts: append([]txAttempt(nil), p.Attempts...)}
		accepted.Attempts[last].Accepted = true
		if err := j.save(accepted); err != nil {
			return hashes[last], nil, err
		}
	}
	return settle(s.waitForReceipt(ctx, hashes))
}

// Bump both EIP-1559 price fields by 12.5%, rounding up for the pool's replacement threshold.
func bumpFee(fee *big.Int) *big.Int {
	increase := new(big.Int).Add(fee, big.NewInt(7))
	increase.Div(increase, big.NewInt(8))
	if increase.Sign() == 0 {
		increase.SetInt64(1)
	}
	return increase.Add(increase, fee)
}

func (s Sender) replacement(tx *types.Transaction) (*types.Transaction, []byte, error) {
	cap := new(big.Int).SetUint64(s.ReplacementFeeCap)
	fee, tip := bumpFee(tx.GasFeeCap()), bumpFee(tx.GasTipCap())
	if fee.Cmp(cap) > 0 {
		return nil, nil, nil
	}
	replacement, err := types.SignNewTx(s.Key, types.LatestSignerForChainID(s.ChainID), &types.DynamicFeeTx{
		ChainID: s.ChainID, Nonce: tx.Nonce(), To: tx.To(), Gas: tx.Gas(), Data: tx.Data(), Value: tx.Value(), GasTipCap: tip, GasFeeCap: fee,
	})
	if err != nil {
		return nil, nil, err
	}
	raw, err := replacement.MarshalBinary()
	return replacement, raw, err
}

func (j *txJournal) save(p *pendingTx) error {
	dir, err := os.Open(filepath.Dir(j.path)) // #nosec G304 -- journal location is configured by the operator
	if err != nil {
		return err
	}
	defer dir.Close()
	if p == nil {
		if err := os.Remove(j.path); err != nil {
			return err
		}
	} else {
		if err := writePending(j.path, p); err != nil {
			return err
		}
	}
	j.pending = p
	return dir.Sync()
}

func writePending(path string, p *pendingTx) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tx-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := json.NewEncoder(f).Encode(p); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
