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
	"slices"
	"strings"
	"time"

	ethcommon "github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/gofrs/flock"
)

type txAttempt struct {
	Raw      hexutil.Bytes `json:"raw"`
	Accepted bool          `json:"accepted"`
	SavedAt  int64         `json:"savedAt,omitempty"`
	// Cleared durably before the first RPC send. Missing in legacy or ambiguous attempts.
	NeverBroadcast bool `json:"neverBroadcast,omitempty"`
}

type pendingTx struct {
	Purpose         string        `json:"purpose"`
	Family          string        `json:"family,omitempty"`
	FinalizedHeight uint64        `json:"finalizedHeight,omitempty"`
	Scope           *TxGeneration `json:"generationScope,omitempty"`
	Intent          *txIntent     `json:"intent,omitempty"`
	Attempts        []txAttempt   `json:"attempts"`
	Mined           *minedTx      `json:"mined,omitempty"`
	ConsumedAt      *uint64       `json:"consumedAt,omitempty"`
	ResolvedAt      *uint64       `json:"resolvedAt,omitempty"`
	Outcome         string        `json:"outcome,omitempty"`
	Superseded      bool          `json:"superseded,omitempty"`
	Abandoned       bool          `json:"abandoned,omitempty"`
}

// A receipt also proves the signed bytes reached the network.
func (p *pendingTx) noteReceipt(hash ethcommon.Hash) bool {
	for i, attempt := range p.Attempts {
		if attempt.NeverBroadcast && ethcrypto.Keccak256Hash(attempt.Raw) == hash {
			p.Attempts = slices.Clone(p.Attempts)
			p.Attempts[i].NeverBroadcast = false
			return true
		}
	}
	return false
}

// The signed attempts remain the source of truth for older journal entries.
type txIntent struct {
	To    ethcommon.Address `json:"to"`
	Value string            `json:"valueWei"`
	Data  hexutil.Bytes     `json:"calldata"`
}

func intentOf(tx Tx) *txIntent {
	value := "0"
	if tx.Value != nil {
		value = tx.Value.String()
	}
	return &txIntent{To: tx.To, Value: value, Data: bytes.Clone(tx.Data)}
}

func (i *txIntent) matches(tx Tx) bool {
	want := intentOf(tx)
	return i.To == want.To && i.Value == want.Value && bytes.Equal(i.Data, want.Data)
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
	reuse     *participantNonceReuse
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
		if mined := s.journal.pending.Mined; mined != nil && mined.Receipt.Status == 1 {
			return mined
		}
	}
	return nil
}

// Journaled reports whether the exact call has already been signed.
func (s Sender) Journaled(tx Tx) bool {
	original, ok := s.SavedCall(tx)
	return ok && intentOf(original).matches(tx)
}

// SavedCall locates an operation by scope and returns the original signed call.
// Callers can resume from its input after checking the subject they intend to use.
func (s Sender) SavedCall(tx Tx) (Tx, bool) {
	if s.journal == nil || s.journal.pending == nil {
		return Tx{}, false
	}
	p := s.journal.pending
	if p.Purpose != txPurpose(tx) && !(p.Family == "" && p.Purpose == legacyTxPurpose(tx)) {
		return Tx{}, false
	}
	if p.Scope != nil && (tx.Generation == nil || *p.Scope != *tx.Generation) {
		return Tx{}, false
	}
	original, err := s.originalCall(p)
	return original, err == nil && original.To == tx.To
}

// Reconciled reports whether the journal holds a successful receipt for this operation.
func (s Sender) Reconciled(tx Tx) bool { return s.reconciled(tx) != nil }

// ReconciledCall returns the original call and receipt when the resumed command needs to
// verify an effect that changed the inputs used for planning (for example, registration).
func (s Sender) ReconciledCall(to ethcommon.Address) (Tx, *Receipt, bool) {
	if s.journal == nil || s.journal.pending == nil || s.journal.pending.Mined == nil || s.journal.pending.Mined.Receipt.Status != 1 {
		return Tx{}, nil, false
	}
	p := s.journal.pending
	tx, err := s.originalCall(p)
	if err != nil || tx.To != to {
		return Tx{}, nil, false
	}
	return tx, p.Mined.Receipt, true
}

func (s Sender) originalCall(p *pendingTx) (Tx, error) {
	txs, err := s.decodeAttempts(p)
	if err != nil {
		return Tx{}, err
	}
	tx := Tx{To: *txs[0].To(), Data: txs[0].Data(), Value: txs[0].Value(), Generation: p.Scope}
	family := p.Family
	if family == "" {
		family = p.Purpose
	}
	if purpose, ok := strings.CutPrefix(family, "operation:"); ok {
		tx.Purpose = purpose
	}
	return tx, nil
}

// Confirm clears a matching successful operation after the caller has verified its effect.
func (s Sender) Confirm(ctx context.Context, tx Tx) error {
	return s.confirm(ctx, tx, nil)
}

// ConfirmBond records a floor at the finalized bond receipt before clearing the journal.
func (s Sender) ConfirmBond(ctx context.Context, tx Tx, scope TxGeneration) error {
	return s.confirm(ctx, tx, func(receipt *Receipt) error {
		return s.RecordPositionFloor(scope, uint64(receipt.BlockNumber), true)
	})
}

func (s Sender) confirm(ctx context.Context, tx Tx, floor func(*Receipt) error) error {
	mined := s.reconciled(tx)
	if mined == nil {
		return nil
	}
	if call, err := DecodeCall(tx.Data); err == nil && call.Contract == "StakeCustody" && call.Method == "topUp" {
		record, err := s.acknowledgeEffect(ctx, tx, mined)
		if err != nil {
			return err
		}
		floor = func(*Receipt) error { return record() }
	}
	if floor != nil {
		if _, err := s.finalizedReceipt(ctx, mined, 0); err != nil {
			return s.handleReceiptError(err)
		}
		if err := floor(mined.Receipt); err != nil {
			return err
		}
	} else {
		if call, err := DecodeCall(tx.Data); err == nil && call.Contract == "StakeCustody" && call.Method == "bond" {
			return errors.New("confirm the finalized bond and its custody position before clearing the journal")
		}
		if s.participating {
			if _, err := s.finalizedReceipt(ctx, mined, 0); err != nil {
				return s.handleReceiptError(err)
			}
		} else if err := s.checkCanonicalReceipt(ctx, mined); err != nil {
			return s.handleReceiptError(err)
		}
	}
	return s.journal.save(nil)
}

var (
	errReceiptReorged     = errors.New("the journaled receipt is no longer canonical")
	errReceiptUnfinalized = errors.New("the journaled receipt is not finalized")
)

func (s Sender) handleReceiptError(err error) error {
	if errors.Is(err, errReceiptReorged) {
		return errors.Join(fmt.Errorf("%w. Outcome unknown. Use %s resolve", err, s.recoveryCommand()), s.clearReceipt())
	}
	return err
}

func (s Sender) checkCanonicalReceipt(ctx context.Context, mined *minedTx) error {
	canonical, err := s.canonicalReceipt(ctx, mined.Hash, mined.Receipt)
	if err == nil && !canonical {
		return errReceiptReorged
	}
	return err
}

func (s Sender) finalizedReceipt(ctx context.Context, mined *minedTx, minimum uint64) (uint64, error) {
	finalized, err := readCanonicalBlock(ctx, s.RPC, "finalized")
	if err != nil {
		return 0, err
	}
	if err := s.checkCanonicalReceipt(ctx, mined); err != nil {
		return 0, err
	}
	if *finalized.Number == mined.Receipt.BlockNumber && finalized.Hash != mined.Receipt.BlockHash {
		return 0, errReceiptReorged
	}
	height := uint64(*finalized.Number)
	if required := max(minimum, uint64(mined.Receipt.BlockNumber)); height < required {
		return 0, fmt.Errorf("%w: waiting for a finalized view at or after block %d. Re-run the command or use %s resolve", errReceiptUnfinalized, required, s.recoveryCommand())
	}
	return height, nil
}

func (s Sender) canonicalReceipt(ctx context.Context, hash ethcommon.Hash, receipt *Receipt) (bool, error) {
	if receipt.BlockHash == (ethcommon.Hash{}) || receipt.TxHash != hash || receipt.Status > 1 {
		return false, fmt.Errorf("receipt for %s lacks a valid transaction hash, block hash or status", hash)
	}
	block, err := readCanonicalBlock(ctx, s.RPC, hexutil.EncodeUint64(uint64(receipt.BlockNumber)))
	if err != nil {
		return false, err
	}
	return *block.Number == receipt.BlockNumber && block.Hash == receipt.BlockHash && slices.Contains(block.Transactions, hash), nil
}

func (s Sender) clearReceipt() error {
	p := *s.journal.pending
	p.Mined = nil
	s.journal.nextNonce = 0
	return s.journal.save(&p)
}

// Reconcile checks for a receipt and records its outcome durably. It never sends a transaction.
func (s Sender) Reconcile(ctx context.Context) error {
	if s.journal == nil || s.journal.pending == nil {
		return nil
	}
	if mined := s.journal.pending.Mined; mined != nil {
		if mined.Receipt.BlockHash == (ethcommon.Hash{}) {
			// A legacy receipt did not preserve its block hash. Fetch it again below.
			if err := s.clearReceipt(); err != nil {
				return err
			}
		} else if mined.Receipt.Status == 0 {
			tx, err := s.originalCall(s.journal.pending)
			if err != nil {
				return err
			}
			if err := s.finalizeRevert(ctx, mined); err != nil {
				return err
			}
			if call, err := DecodeCall(tx.Data); err == nil && call.Contract == "StakeCustody" && call.Method == "topUp" {
				return errors.New("the previous top-up reverted. Check the current principal before deciding on a new payment")
			}
			return nil
		} else {
			return s.handleReceiptError(s.checkCanonicalReceipt(ctx, mined))
		}
	}
	txs, err := s.decodeAttempts(s.journal.pending)
	if err != nil {
		return err
	}
	h, r, err := s.minedReceipt(ctx, txHashes(txs))
	_, _, err = s.recordReceipt(ctx, txs[0].Nonce(), h, r, err)
	return err
}

func txHashes(txs []*types.Transaction) []ethcommon.Hash {
	hashes := make([]ethcommon.Hash, len(txs))
	for i, tx := range txs {
		hashes[i] = tx.Hash()
	}
	return hashes
}

func (s Sender) recordReceipt(ctx context.Context, nonce uint64, h ethcommon.Hash, r *Receipt, err error) (ethcommon.Hash, *Receipt, error) {
	if r == nil {
		return h, nil, err
	}
	j := s.journal
	j.nextNonce = nonce + 1
	p := *j.pending
	p.Mined = &minedTx{Hash: h, Receipt: r}
	p.noteReceipt(h)
	if saveErr := j.save(&p); saveErr != nil {
		return h, r, errors.Join(err, saveErr)
	}
	if r.Status == 0 {
		err = errors.Join(err, s.finalizeRevert(ctx, p.Mined))
	}
	return h, r, err
}

func (s Sender) finalizeRevert(ctx context.Context, mined *minedTx) error {
	_, err := s.finalizedReceipt(ctx, mined, 0)
	if errors.Is(err, errReceiptUnfinalized) {
		return nil // A replacement branch may still include these bytes successfully.
	}
	if err != nil {
		return s.handleReceiptError(err)
	}
	return s.journal.save(nil)
}

func (s Sender) checkOperation(tx Tx) error {
	j := s.journal
	if j == nil {
		return nil
	}
	if j.pending != nil {
		if s.participating && j.reuse != nil {
			if txPurpose(tx) == j.pending.Purpose || s.Journaled(tx) {
				return errors.New("the saved election operation is obsolete; waiting for a new operation at its nonce")
			}
			return nil // the next call replaces the obsolete call atomically, at the same nonce
		}
		if s.Journaled(tx) {
			return nil
		}
		detail, err := s.describeIntent(j.pending)
		if err != nil {
			return err
		}
		return fmt.Errorf("transaction journal holds operation %s. Check %s status or resolve", detail, s.recoveryCommand())
	}
	if j.pending == nil && tx.Purpose == "" && tx.Generation == nil {
		if call, err := DecodeCall(tx.Data); err == nil && generationOperation(call.Method) {
			return fmt.Errorf("journaled %s requires the intended identity generation", call.Method)
		}
	}
	return s.checkConsumed(tx)
}

func (s Sender) describeIntent(p *pendingTx) (string, error) {
	original, err := s.originalCall(p)
	if err != nil {
		return "", err
	}
	call, err := DecodeCall(original.Data)
	if err != nil {
		return fmt.Sprintf("%s, target %s, value %s wei", p.Purpose, original.To, original.Value), nil
	}
	return fmt.Sprintf("%s, target %s, value %s wei, call %s", p.Purpose, original.To, original.Value, call), nil
}

func (s Sender) decodeAttempts(p *pendingTx) ([]*types.Transaction, error) {
	if p == nil || p.Purpose == "" || len(p.Attempts) == 0 {
		return nil, errors.New("invalid pending transaction")
	}
	signer := types.LatestSignerForChainID(s.ChainID)
	txs := make([]*types.Transaction, 0, len(p.Attempts))
	for _, a := range p.Attempts {
		if a.Accepted && a.NeverBroadcast {
			return nil, errors.New("journal attempt has conflicting broadcast state")
		}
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
	if p.Intent != nil && !p.Intent.matches(Tx{To: *txs[0].To(), Value: txs[0].Value(), Data: txs[0].Data()}) {
		return nil, errors.New("journaled intent does not match its signed attempts")
	}
	if p.Mined != nil {
		if p.Mined.Receipt == nil || p.Mined.Receipt.Status > 1 {
			return nil, errors.New("invalid journaled receipt")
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
	if s.journal == nil {
		return "no outstanding transaction\n", nil
	}
	active, err := s.activeJournalStatus()
	if err != nil {
		return "", err
	}
	var status strings.Builder
	status.WriteString(active)
	archives, err := s.consumedOperations()
	if err != nil {
		return "", err
	}
	for _, a := range archives {
		fmt.Fprintf(&status, "archived in %s\n", a.path)
		if a.err != nil {
			fmt.Fprintf(&status, "archive unreadable: %v\n", a.err)
		} else if a.entry.Outcome != "" && a.entry.ResolvedAt != nil {
			fmt.Fprintf(&status, "%s: %s\n", a.entry.Purpose, a.entry.Outcome)
		} else if err := s.describeJournal(&status, &a.entry); err != nil {
			fmt.Fprintf(&status, "archive unreadable: %v\n", err)
		}
	}
	return status.String(), nil
}

func (s Sender) activeJournalStatus() (string, error) {
	p := s.journal.pending
	if p == nil {
		return "no outstanding transaction\n", nil
	}
	var status strings.Builder
	err := s.describeJournal(&status, p)
	return status.String(), err
}

func (s Sender) describeJournal(status *strings.Builder, p *pendingTx) error {
	txs, err := s.decodeAttempts(p)
	if err != nil {
		return err
	}
	fmt.Fprintf(status, "sender %s, chain %s, nonce %d\npurpose %s\n", s.From(), s.ChainID, txs[0].Nonce(), p.Purpose)
	if call, err := DecodeCall(txs[0].Data()); err == nil {
		fmt.Fprintf(status, "target %s, value %s wei, call %s\n", txs[0].To(), txs[0].Value(), call.String())
	}
	for i, tx := range txs {
		fmt.Fprintf(status, "%s fee cap %s wei/gas, broadcast acknowledged: %t\n", tx.Hash(), tx.GasFeeCap(), p.Attempts[i].Accepted)
		if p.Attempts[i].NeverBroadcast {
			fmt.Fprintln(status, "the saved attempt has never been broadcast")
		}
	}
	if p.Mined != nil && p.Mined.Receipt.Status == 0 {
		fmt.Fprintf(status, "%s reverted in block %d (%s); awaiting finality\n", p.Mined.Hash, p.Mined.Receipt.BlockNumber, p.Mined.Receipt.BlockHash)
	} else if p.Mined != nil {
		fmt.Fprintf(status, "%s mined in block %d (%s); awaiting confirmation of the command's effect\n", p.Mined.Hash, p.Mined.Receipt.BlockNumber, p.Mined.Receipt.BlockHash)
	} else {
		fmt.Fprintf(status, "outcome unknown; use %s resolve to check the saved attempts\n", s.recoveryCommand())
	}
	return nil
}

func (s Sender) recoveryCommand() string {
	if s.RecoveryCommand != "" {
		return s.RecoveryCommand
	}
	return "ubft validator tx"
}

func (s Sender) waitJournaled(ctx context.Context, txs []*types.Transaction) (ethcommon.Hash, *Receipt, error) {
	h, r, err := s.waitForReceipt(ctx, txHashes(txs))
	if r == nil && err != nil {
		return h, nil, fmt.Errorf("%w; check %s status or use tx resolve to retry", err, s.recoveryCommand())
	}
	return s.recordReceipt(ctx, txs[0].Nonce(), h, r, err)
}

func (s Sender) sendJournaled(ctx context.Context, txs []*types.Transaction) (ethcommon.Hash, *Receipt, error) {
	j := s.journal
	p := *j.pending
	last := len(p.Attempts) - 1
	apply := isSignerSetApply(txs[last].Data())
	if apply && s.BeforeSend == nil {
		return txs[last].Hash(), nil, errSignerSetApplyNeedsGovernance
	}
	if apply && p.Superseded {
		return txs[last].Hash(), nil, ErrSignerSetSuperseded
	}
	if s.BeforeSend != nil {
		original, err := s.originalCall(&p)
		if err != nil {
			return txs[last].Hash(), nil, err
		}
		if err := s.checkSend(ctx, original); err != nil {
			if apply && errors.Is(err, ErrSignerSetSuperseded) {
				p.Superseded = true
				if saveErr := j.save(&p); saveErr != nil {
					return txs[last].Hash(), nil, saveErr
				}
			}
			return txs[last].Hash(), nil, err
		}
	}
	if p.Attempts[last].NeverBroadcast {
		p.Attempts = slices.Clone(p.Attempts)
		p.Attempts[last].NeverBroadcast = false
		if s.participating {
			p.Attempts[last].SavedAt = time.Now().Unix()
		}
		if err := j.save(&p); err != nil {
			return txs[last].Hash(), nil, err
		}
	}
	if err := s.broadcast(ctx, p.Attempts[last].Raw); err != nil && !strings.Contains(strings.ToLower(err.Error()), "already known") {
		h, r, readErr := s.minedReceipt(ctx, txHashes(txs))
		if r != nil {
			return s.recordReceipt(ctx, txs[0].Nonce(), h, r, readErr)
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
