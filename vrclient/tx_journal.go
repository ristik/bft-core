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
	Purpose    string        `json:"purpose"`
	Family     string        `json:"family,omitempty"`
	Scope      *TxGeneration `json:"generationScope,omitempty"`
	Attempts   []txAttempt   `json:"attempts"`
	Mined      *minedTx      `json:"mined,omitempty"`
	ConsumedAt *uint64       `json:"consumedAt,omitempty"`
	ResolvedAt *uint64       `json:"resolvedAt,omitempty"`
}

type minedTx struct {
	Hash    ethcommon.Hash `json:"hash"`
	Receipt *Receipt       `json:"receipt"`
}

// A journal has at most one unsettled operation per chain and sender. The lock spans
// reconciliation, planning and sending, including between CLI processes using the same directory.
type txJournal struct {
	path      string
	lock      *flock.Flock
	pending   *pendingTx
	nextNonce uint64
}

// WithJournal opens the sender's transaction journal in dir. CloseJournal releases the lock.
// The caller should call Reconcile before making any reads used to plan a new transaction.
func (s Sender) WithJournal(dataRoot string, pathParts ...string) (Sender, error) {
	dir := filepath.Join(append([]string{dataRoot}, pathParts...)...)
	if err := makeJournalDir(dataRoot, dir, syncDirectory); err != nil {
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
			var txs []*types.Transaction
			txs, err = s.decodeAttempts(j.pending)
			if err == nil && j.pending.Mined != nil {
				j.nextNonce = txs[0].Nonce() + 1
			}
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

func legacyTxPurpose(tx Tx) string {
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
	if s.Journaled(tx) {
		return s.journal.pending.Mined
	}
	return nil
}

// Journaled reports whether the sender has already signed a transaction for this operation.
func (s Sender) Journaled(tx Tx) bool {
	if s.journal == nil || s.journal.pending == nil {
		return false
	}
	p := s.journal.pending
	return p.Purpose == txPurpose(tx) || (p.Family == "" && p.Purpose == legacyTxPurpose(tx))
}

// Reconciled reports whether the journal holds a successful receipt for this operation.
func (s Sender) Reconciled(tx Tx) bool { return s.reconciled(tx) != nil }

// ReconciledCall returns the original call and receipt when the resumed command needs to
// verify an effect that changed the inputs used for planning (for example, registration).
func (s Sender) ReconciledCall(to ethcommon.Address) (Tx, *Receipt, bool) {
	if s.journal == nil || s.journal.pending == nil || s.journal.pending.Mined == nil {
		return Tx{}, nil, false
	}
	p := s.journal.pending
	txs, err := s.decodeAttempts(p)
	if err != nil || *txs[0].To() != to {
		return Tx{}, nil, false
	}
	tx := Tx{To: to, Data: txs[0].Data(), Value: txs[0].Value(), Generation: p.Scope}
	family := p.Family
	if family == "" {
		family = p.Purpose
	}
	if purpose, ok := strings.CutPrefix(family, "operation:"); ok {
		tx.Purpose = purpose
	}
	return tx, p.Mined.Receipt, true
}

// Confirm clears a matching successful operation after the caller has verified its effect.
func (s Sender) Confirm(tx Tx) error {
	if s.reconciled(tx) == nil {
		return nil
	}
	return s.journal.save(nil)
}

// Reconcile checks for a receipt and records success durably. It never sends a transaction.
func (s Sender) Reconcile(ctx context.Context) error {
	if s.journal == nil || s.journal.pending == nil || s.journal.pending.Mined != nil {
		return nil
	}
	txs, err := s.decodeAttempts(s.journal.pending)
	if err != nil {
		return err
	}
	h, r, err := s.minedReceipt(ctx, txHashes(txs))
	_, _, err = s.recordReceipt(txs[0].Nonce(), h, r, err)
	return err
}

func txHashes(txs []*types.Transaction) []ethcommon.Hash {
	hashes := make([]ethcommon.Hash, len(txs))
	for i, tx := range txs {
		hashes[i] = tx.Hash()
	}
	return hashes
}

func (s Sender) recordReceipt(nonce uint64, h ethcommon.Hash, r *Receipt, err error) (ethcommon.Hash, *Receipt, error) {
	if r == nil {
		return h, nil, err
	}
	j := s.journal
	j.nextNonce = nonce + 1
	if r.Status != 1 {
		return h, r, errors.Join(err, j.save(nil))
	}
	p := *j.pending
	p.Mined = &minedTx{Hash: h, Receipt: r}
	return h, r, errors.Join(err, j.save(&p))
}

func (s Sender) checkOperation(tx Tx) error {
	j := s.journal
	if j == nil {
		return nil
	}
	if j.pending != nil && !s.Journaled(tx) {
		return fmt.Errorf("transaction journal holds operation %s; check ubft validator tx status", j.pending.Purpose)
	}
	if j.pending == nil && tx.Purpose == "" && tx.Generation == nil {
		if call, err := DecodeCall(tx.Data); err == nil && generationOperation(call.Method) {
			return fmt.Errorf("journaled %s requires the intended identity generation", call.Method)
		}
	}
	return s.checkConsumed(tx)
}

func (s Sender) decodeAttempts(p *pendingTx) ([]*types.Transaction, error) {
	if p == nil || p.Purpose == "" || len(p.Attempts) == 0 {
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
	for i := 1; i < len(txs); i++ {
		a, b := txs[i-1], txs[i]
		if a.Nonce() != b.Nonce() || *a.To() != *b.To() || a.Value().Cmp(b.Value()) != 0 || a.Gas() != b.Gas() ||
			!bytes.Equal(a.Data(), b.Data()) || len(b.AccessList()) != 0 || b.GasTipCap().Cmp(bumpFee(a.GasTipCap())) < 0 ||
			b.GasFeeCap().Cmp(bumpFee(a.GasFeeCap())) < 0 {
			return nil, errors.New("pending replacement changes more than the fees or has an insufficient bump")
		}
	}
	if p.Mined != nil {
		if p.Mined.Receipt == nil || p.Mined.Receipt.Status != 1 {
			return nil, errors.New("invalid journaled successful receipt")
		}
		for _, tx := range txs {
			if p.Mined.Hash == tx.Hash() {
				return txs, nil
			}
		}
		return nil, errors.New("journaled receipt does not match a signed attempt")
	}
	return txs, nil
}

// JournalStatus describes the current operation without exposing its signed bytes.
func (s Sender) JournalStatus() (string, error) {
	if s.journal == nil || s.journal.pending == nil {
		return "no outstanding transaction\n", nil
	}
	p := s.journal.pending
	txs, err := s.decodeAttempts(p)
	if err != nil {
		return "", err
	}
	var status strings.Builder
	fmt.Fprintf(&status, "sender %s, chain %s, nonce %d\npurpose %s\n", s.From(), s.ChainID, txs[0].Nonce(), p.Purpose)
	if call, err := DecodeCall(txs[0].Data()); err == nil {
		fmt.Fprintf(&status, "target %s, call %s\n", txs[0].To(), call.String())
	}
	for i, tx := range txs {
		fmt.Fprintf(&status, "%s fee cap %s wei/gas, broadcast acknowledged: %t\n", tx.Hash(), tx.GasFeeCap(), p.Attempts[i].Accepted)
	}
	if p.Mined != nil {
		fmt.Fprintf(&status, "%s mined in block %d; awaiting confirmation of the command's effect\n", p.Mined.Hash, p.Mined.Receipt.BlockNumber)
	}
	return status.String(), nil
}

// ConfirmJournalEffect is the operator's acknowledgement that the named successful
// transaction's intended effect was checked outside the original command.
func (s Sender) ConfirmJournalEffect(hash ethcommon.Hash) error {
	if s.journal == nil || s.journal.pending == nil || s.journal.pending.Mined == nil || s.journal.pending.Mined.Hash != hash {
		return errors.New("the named transaction has no successful receipt in the journal")
	}
	p := s.journal.pending
	txs, err := s.decodeAttempts(p)
	if err != nil {
		return err
	}
	if call, err := DecodeCall(txs[0].Data()); err == nil && call.Contract == "StakeCustody" && call.Method == "bond" {
		id := call.Args[0].Value.(uint64)
		custody := *txs[0].To()
		generation, _, ok := CustodyBondedLot(p.Mined.Receipt, custody, id, txs[0].Value())
		if !ok || (p.Scope != nil && p.Scope.Number != generation) {
			return errors.New("the saved bond receipt does not prove the intended lot and generation")
		}
		if err := s.RecordPositionFloor(TxGeneration{Contract: custody, ID: id, Number: generation}, uint64(p.Mined.Receipt.BlockNumber), true); err != nil {
			return err
		}
	}
	return s.journal.save(nil)
}

// ResolveJournal explicitly retries an outstanding send under the journal lock. Each call
// either retries the most recent signed bytes or records one higher-priced attempt.
func (s Sender) ResolveJournal(ctx context.Context) (string, error) {
	if err := s.Reconcile(ctx); err != nil {
		return "", err
	}
	j := s.journal
	if j != nil && j.pending == nil {
		return s.resolveConsumed(ctx)
	}
	if j == nil || j.pending.Mined != nil {
		return s.JournalStatus()
	}
	txs, err := s.decodeAttempts(j.pending)
	if err != nil {
		return "", err
	}
	latest := txs[len(txs)-1]
	nonce := latest.Nonce()
	var canonical hexutil.Uint64
	var consumedAt *uint64
	var nonceAt any = "finalized"
	if j.pending.Scope != nil {
		view, height, err := New(s.RPC, ethcommon.Address{}).PinCanonical(ctx, "finalized")
		if err != nil {
			return "", err
		}
		nonceAt, consumedAt = view.blockParam(), &height
	}
	if err := s.RPC.CallContext(ctx, &canonical, "eth_getTransactionCount", s.From(), nonceAt); err != nil {
		return "", fmt.Errorf("checking finalized account nonce: %w", err)
	}
	if uint64(canonical) > nonce {
		if err := s.Reconcile(ctx); err != nil {
			return "", err
		}
		if j.pending.Mined != nil {
			return s.JournalStatus()
		}
		if consumedAt != nil {
			p := *j.pending
			p.ConsumedAt = consumedAt
			if err := j.save(&p); err != nil {
				return "", err
			}
		}
		path := j.consumedPath(j.pending.Purpose)
		if err := os.Rename(j.path, path); err != nil {
			return "", err
		}
		if err := syncDirectory(filepath.Dir(j.path)); err != nil {
			return "", err
		}
		j.pending = nil
		j.nextNonce = uint64(canonical)
		return fmt.Sprintf("finalized nonce %d consumed journal nonce %d without a tracked receipt; outcome unknown, saved evidence in %s\n", canonical, nonce, path), nil
	}

	replacement, raw, err := s.replacement(latest)
	if err != nil {
		return "", err
	}
	if replacement != nil {
		p := *j.pending
		p.Attempts = append(append([]txAttempt(nil), p.Attempts...), txAttempt{Raw: raw})
		if err := j.save(&p); err != nil {
			return "", err
		}
		txs = append(txs, replacement)
	}
	// An attempt may have mined since the first read, including during replacement preparation.
	if err := s.Reconcile(ctx); err != nil {
		return "", err
	}
	if j.pending.Mined != nil {
		return s.JournalStatus()
	}
	if _, _, err := s.sendJournaled(ctx, txs); err != nil {
		return "", err
	}
	return s.JournalStatus()
}

func (s Sender) waitJournaled(ctx context.Context, txs []*types.Transaction) (ethcommon.Hash, *Receipt, error) {
	h, r, err := s.waitForReceipt(ctx, txHashes(txs))
	if r == nil && err != nil {
		return h, nil, fmt.Errorf("%w; check ubft validator tx status or use tx resolve to retry", err)
	}
	return s.recordReceipt(txs[0].Nonce(), h, r, err)
}

func (s Sender) sendJournaled(ctx context.Context, txs []*types.Transaction) (ethcommon.Hash, *Receipt, error) {
	j := s.journal
	p := *j.pending
	last := len(p.Attempts) - 1
	if err := s.broadcast(ctx, p.Attempts[last].Raw); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already known") {
		h, r, readErr := s.minedReceipt(ctx, txHashes(txs))
		if r != nil {
			return s.recordReceipt(txs[0].Nonce(), h, r, readErr)
		}
		return txs[last].Hash(), nil, errors.Join(err, readErr)
	}
	if !p.Attempts[last].Accepted {
		p.Attempts = append([]txAttempt(nil), p.Attempts...)
		p.Attempts[last].Accepted = true
		if err := j.save(&p); err != nil {
			return txs[last].Hash(), nil, err
		}
	}
	return s.waitJournaled(ctx, txs)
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

func makeJournalDir(root, dir string, syncDir func(string) error) error {
	root, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(root, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("journal directory %s must be inside data directory %s", dir, root)
	}
	if info, err := os.Stat(root); err != nil {
		return err
	} else if !info.IsDir() {
		return fmt.Errorf("%s is not a data directory", root)
	}
	return ensureJournalDir(root, dir, syncDir)
}

// Sync parents even for existing entries. Another process can see a just-created
// directory before its creator's sync, or an earlier process may have exited there.
func ensureJournalDir(root, dir string, syncDir func(string) error) error {
	if root == dir {
		return nil
	}
	parent := filepath.Dir(dir)
	if err := ensureJournalDir(root, parent, syncDir); err != nil {
		return err
	}
	info, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err = os.Stat(dir)
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if err := syncDir(parent); err != nil {
		return fmt.Errorf("syncing journal directory parent %s: %w", parent, err)
	}
	return nil
}

func syncDirectory(path string) error {
	dir, err := os.Open(path) // #nosec G304 -- journal location is configured by the operator
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}

func (j *txJournal) consumedPath(purpose string) string {
	return j.path + ".consumed-" + ethcrypto.Keccak256Hash([]byte(purpose)).Hex()
}

func (j *txJournal) save(p *pendingTx) error {
	if p == nil {
		if err := os.Remove(j.path); err != nil {
			return err
		}
	} else {
		if err := writePending(j.path, p); err != nil {
			return err
		}
	}
	if err := syncDirectory(filepath.Dir(j.path)); err != nil {
		return err
	}
	j.pending = p
	return nil
}

func writePending(path string, p any) error {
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
