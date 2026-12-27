package vrclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// scanReceipts rechecks every signed attempt. A saved receipt can bridge
// receipt-index downtime only while its block is still canonical.
func (s Sender) scanReceipts(ctx context.Context, p *pendingTx, hashes []common.Hash) (*minedTx, bool, error) {
	var mined *minedTx
	var changed bool
	var failed error
	for _, hash := range hashes {
		var r *Receipt
		err := s.RPC.CallContext(ctx, &r, "eth_getTransactionReceipt", hash)
		if r == nil && p.Mined != nil && p.Mined.Hash == hash && p.Mined.Receipt.BlockHash != (common.Hash{}) {
			r = p.Mined.Receipt
			err = nil
		}
		if err == nil && r != nil {
			changed = p.noteReceipt(hash) || changed
			var canonical bool
			canonical, err = s.canonicalReceipt(ctx, hash, r)
			if err == nil && canonical {
				if mined != nil {
					failed = errors.Join(failed, errors.New("multiple journal attempts claim the same canonical nonce"))
				}
				mined = &minedTx{Hash: hash, Receipt: r}
			}
		}
		failed = errors.Join(failed, err)
	}
	return mined, changed, failed
}

// ResolveJournal resolves the active operation before checking older archives.
// Every retry carries the original call, regardless of its fee.
func (s Sender) ResolveJournal(ctx context.Context) (string, error) {
	return s.resolveJournal(ctx, nil)
}

// ConfirmJournalEffect acknowledges an independently verified effect of a
// successful canonical transaction. The attempt can be active or archived.
func (s Sender) ConfirmJournalEffect(ctx context.Context, hash common.Hash) error {
	_, err := s.resolveJournal(ctx, &hash)
	return err
}

var (
	errNoSuccessfulReceipt = errors.New("the named transaction has no successful canonical receipt in the journal")
	errGovernanceReceipt   = errors.New("governance receipts require governance effect verification. Use ubft governance tx resolve")
)

func isGovernanceCall(data []byte) bool {
	call, err := DecodeCall(data)
	return err == nil && call.Contract == "FoundationMultisig"
}

func (s Sender) resolveJournal(ctx context.Context, confirm *common.Hash) (string, error) {
	if s.journal == nil {
		return s.JournalStatus()
	}
	// Give active recovery the caller's deadline before any historical proof requests.
	view, handledArchive, activeErr := s.resolveActive(ctx, confirm)

	var report strings.Builder
	var targetErr error
	acknowledged := false
	archives, err := s.consumedOperations()
	if err != nil {
		fmt.Fprintf(&report, "could not list archived operations: %v\n", err)
	}
	for _, a := range archives {
		if a.path == handledArchive {
			continue
		}
		resolved, err := s.resolveArchived(ctx, a, confirm, &report)
		acknowledged = acknowledged || resolved
		if err != nil {
			fmt.Fprintf(&report, "could not resolve archive %s: %v\n", a.path, err)
			if confirm != nil && a.err == nil {
				// Return the requested archive's error for a manual acknowledgement.
				// Other archive errors stay in the report.
				if txs, decodeErr := s.decodeAttempts(&a.entry); decodeErr == nil && slices.Contains(txHashes(txs), *confirm) {
					targetErr = fmt.Errorf("could not resolve archive %s: %w", a.path, err)
				}
			}
		}
	}
	if errors.Is(activeErr, errNoSuccessfulReceipt) {
		if acknowledged {
			activeErr = nil
		} else if targetErr != nil {
			activeErr = targetErr
		}
	}
	return view + report.String(), activeErr
}

// resolveActive returns the active report and any archive it already handled.
func (s Sender) resolveActive(ctx context.Context, confirm *common.Hash) (string, string, error) {
	j := s.journal
	if j.pending == nil {
		if confirm != nil {
			return "", "", errNoSuccessfulReceipt
		}
		return "no outstanding transaction\n", "", nil
	}

	txs, err := s.decodeAttempts(j.pending)
	if err != nil {
		return "", "", err
	}
	p := *j.pending
	hashes := txHashes(txs)
	if confirm != nil && slices.Contains(hashes, *confirm) && isGovernanceCall(txs[0].Data()) {
		return "", "", errGovernanceReceipt
	}
	mined, changed, err := s.scanReceipts(ctx, &p, hashes)
	if err != nil {
		return "", "", err
	}
	if mined != nil || p.Mined != nil || changed {
		p.Mined = mined
		if saveErr := j.save(&p); saveErr != nil {
			return "", "", saveErr
		}
		j.nextNonce = 0
		if mined != nil {
			j.nextNonce = txs[0].Nonce() + 1
		}
	}
	if confirm != nil {
		if mined == nil || mined.Hash != *confirm || mined.Receipt.Status != 1 {
			return "", "", errNoSuccessfulReceipt
		}
		original, err := s.originalCall(&p)
		if err != nil {
			return "", "", err
		}
		floor, err := s.acknowledgeEffect(ctx, original, mined)
		if err != nil {
			return "", "", err
		}
		if floor == nil {
			return "", "", s.Confirm(ctx, original)
		}
		return "", "", s.confirm(ctx, original, func(*Receipt) error { return floor() })
	}

	latest := txs[len(txs)-1]
	nonce := latest.Nonce()
	if mined != nil {
		return s.resolveActiveReceipt(ctx, &p, hashes[0])
	}
	view, height, err := New(s.RPC, common.Address{}).PinCanonical(ctx, "finalized")
	if err != nil {
		return "", "", err
	}
	finalizedNonce, err := s.nonceAt(ctx, view)
	if err != nil {
		return "", "", err
	}
	if finalizedNonce > nonce {
		p.ConsumedAt = &height
		path := j.consumedPath(hashes[0])
		if err := j.archive(path, &p); err != nil {
			return "", "", err
		}
		j.nextNonce = finalizedNonce
		var report strings.Builder
		fmt.Fprintf(&report, "finalized nonce %d consumed journal nonce %d without a tracked receipt; saved evidence in %s\n", finalizedNonce, nonce, path)
		if _, err := s.resolveArchived(ctx, consumedTx{path: path, entry: p}, nil, &report); err != nil {
			fmt.Fprintf(&report, "could not resolve archive %s: %v\n", path, err)
		}
		return report.String(), path, nil
	}

	if s.ReplacementFeeCap != 0 && (s.BeforeSend != nil || isSignerSetApply(latest.Data())) {
		original, err := s.originalCall(&p)
		if err != nil {
			return "", "", err
		}
		if err := s.checkSend(ctx, original); err != nil {
			return "", "", err
		}
	}
	replacement, raw, err := s.replacement(latest)
	if err != nil {
		return "", "", err
	}
	if replacement != nil {
		p.Attempts = append(slices.Clone(p.Attempts), txAttempt{Raw: raw, NeverBroadcast: isSignerSetApply(latest.Data())})
		if err := j.save(&p); err != nil {
			return "", "", err
		}
		txs = append(txs, replacement)
	}
	// An attempt can mine while the explicit retry is being prepared.
	if err := s.Reconcile(ctx); err != nil {
		return "", "", err
	}
	if j.pending != nil && j.pending.Mined == nil {
		if _, _, err := s.sendJournaled(ctx, txs); err != nil {
			if j.pending != nil && j.pending.Superseded && errors.Is(err, ErrSignerSetSuperseded) {
				p := *j.pending
				for _, attempt := range p.Attempts {
					if !attempt.NeverBroadcast {
						return "", "", fmt.Errorf("%w. A broadcast may already have occurred. Keep the journal until a receipt or finalized nonce consumption is available", err)
					}
				}
				p.Abandoned, p.ResolvedAt = true, &height
				p.Outcome = fmt.Sprintf("abandoned superseded apply. No tracked receipt, no broadcast started, and journal nonce %d is unconsumed at finalized block %d (payer nonce %d)", nonce, height, finalizedNonce)
				path := j.path + ".consumed-abandoned-" + crypto.Keccak256Hash([]byte(p.Purpose)).Hex()
				if err := j.archive(path, &p); err != nil {
					return "", "", err
				}
				j.nextNonce = finalizedNonce
				return fmt.Sprintf("%s. Saved evidence in %s\n", p.Outcome, path), path, nil
			}
			return "", "", err
		}
	}
	if s.ResolveReceipt != nil && j.pending != nil && j.pending.Mined != nil {
		p := *j.pending
		return s.resolveActiveReceipt(ctx, &p, hashes[0])
	}
	status, err := s.activeJournalStatus()
	return status, "", err
}

func (s Sender) resolveActiveReceipt(ctx context.Context, p *pendingTx, first common.Hash) (string, string, error) {
	resolved, detail, err := s.resolveMined(ctx, p, p.Mined)
	if err != nil {
		return "", "", err
	}
	if resolved {
		path := s.journal.consumedPath(first)
		if err := s.journal.archive(path, p); err != nil {
			return "", "", err
		}
		return fmt.Sprintf("%s: %s; saved evidence in %s\n", p.Purpose, detail, path), path, nil
	}
	if p.Mined == nil {
		if err := s.clearReceipt(); err != nil {
			return "", "", err
		}
	}
	status, err := s.activeJournalStatus()
	return status + detail + "\n", "", err
}

// ArchiveUnexpectedReceipt records a finalized transaction whose receipt did not prove the intended effect.
// Before finality the caller can still inspect and resolve the occupied journal without retrying blindly.
func (s Sender) ArchiveUnexpectedReceipt(ctx context.Context, tx Tx, detail string) (string, error) {
	mined := s.reconciled(tx)
	if mined == nil {
		return "", errNoSuccessfulReceipt
	}
	p := *s.journal.pending
	txs, err := s.decodeAttempts(&p)
	if err != nil {
		return "", err
	}
	height, err := s.finalizedReceipt(ctx, mined, 0)
	if err != nil {
		return "", err
	}
	p.ResolvedAt, p.Outcome = &height, detail
	path := s.journal.consumedPath(txs[0].Hash())
	return path, s.journal.archive(path, &p)
}

func (s Sender) resolveArchived(ctx context.Context, a consumedTx, confirm *common.Hash, report *strings.Builder) (bool, error) {
	if a.err != nil {
		return false, a.err
	}
	p := a.entry
	if p.Abandoned {
		return false, nil
	}
	txs, err := s.decodeAttempts(&p)
	if err != nil {
		return false, err
	}
	hashes := txHashes(txs)
	if confirm != nil && slices.Contains(hashes, *confirm) && isGovernanceCall(txs[0].Data()) {
		return false, errGovernanceReceipt
	}
	mined, _, err := s.scanReceipts(ctx, &p, hashes)
	if p.Outcome != "" && p.ResolvedAt != nil {
		if (p.Mined == nil && mined == nil) || err != nil {
			return false, nil
		}
		if p.Mined != nil && mined != nil && mined.Hash == p.Mined.Hash && mined.Receipt.BlockHash == p.Mined.Receipt.BlockHash {
			return confirm != nil && mined.Hash == *confirm && mined.Receipt.Status == 1, nil
		}
		// Even an archive with a recorded receipt must not treat another block as that receipt.
		p.Outcome, p.ResolvedAt = "", nil
	}
	if err != nil {
		return false, err
	}
	p.Mined = mined
	var resolved bool
	var detail string
	switch {
	case confirm != nil:
		if mined == nil || mined.Hash != *confirm || mined.Receipt.Status != 1 {
			break
		}
		original, callErr := s.originalCall(&p)
		if callErr != nil {
			return false, callErr
		}
		floor, verifyErr := s.acknowledgeEffect(ctx, original, mined)
		if verifyErr != nil {
			return false, verifyErr
		}
		// The operator may confirm the effect, never waive receipt finality for an archive.
		resolved, detail, err = s.finishMined(ctx, &p, mined, floor, "operator verified the effect")
		if err == nil && !resolved {
			err = errors.New(detail)
		}
	case mined != nil:
		resolved, detail, err = s.resolveMined(ctx, &p, mined)
	default:
		resolved, detail, err = s.resolveMissing(ctx, &p, hashes, txs[0].Nonce())
	}
	if detail != "" {
		fmt.Fprintf(report, "%s: %s\n", p.Purpose, detail)
	}
	if writeErr := writePending(a.path, &p); writeErr != nil {
		return false, errors.Join(err, writeErr)
	}
	return resolved, errors.Join(err, syncDirectory(filepath.Dir(a.path)))
}

func (s Sender) resolveMined(ctx context.Context, p *pendingTx, mined *minedTx) (bool, string, error) {
	original, err := s.originalCall(p)
	if err != nil {
		return false, "", err
	}
	if mined.Receipt.Status == 0 {
		return s.finishMined(ctx, p, mined, nil, fmt.Sprintf("%s reverted", mined.Hash))
	}
	if s.ResolveReceipt != nil {
		detail, err := s.ResolveReceipt(original, mined.Receipt)
		if err != nil {
			return false, "", err
		}
		if detail != "" {
			return s.finishMined(ctx, p, mined, nil, fmt.Sprintf("%s: %s", mined.Hash, detail))
		}
	}
	call, err := DecodeCall(original.Data)
	if err != nil {
		return false, "successful canonical receipt; verify its effect and use --confirm-effect", nil
	}
	if call.Contract == "FoundationMultisig" {
		return false, "", errGovernanceReceipt
	}
	verifyAt := New(s.RPC, original.To)
	verifyAt.BlockHash, verifyAt.Canonical = mined.Receipt.BlockHash.Hex(), true
	effect, err := s.receiptEffect(ctx, verifyAt, original, call, mined.Receipt)
	if err != nil {
		return false, "", err
	}
	if !effect.present {
		return false, fmt.Sprintf("%s has a canonical receipt but its intended effect is unconfirmed", mined.Hash), nil
	}
	return s.finishMined(ctx, p, mined, effect.recordFloor, fmt.Sprintf("%s: %s", mined.Hash, effect.detail))
}

func (s Sender) finishMined(ctx context.Context, p *pendingTx, mined *minedTx, floor func() error, detail string) (bool, string, error) {
	var minimum uint64
	if p.ConsumedAt != nil {
		minimum = *p.ConsumedAt
	}
	height, err := s.finalizedReceipt(ctx, mined, minimum)
	switch {
	case errors.Is(err, errReceiptReorged):
		p.Mined = nil
		return false, "outcome unknown after receipt block replacement", nil
	case errors.Is(err, errReceiptUnfinalized):
		return false, err.Error(), nil
	case err != nil:
		return false, "", err
	}
	if floor != nil {
		if err := floor(); err != nil {
			return false, "", err
		}
	}
	p.ResolvedAt, p.Outcome = &height, detail
	return true, detail, nil
}

func (s Sender) resolveMissing(ctx context.Context, p *pendingTx, hashes []common.Hash, nonce uint64) (bool, string, error) {
	view, height, err := New(s.RPC, common.Address{}).PinCanonical(ctx, "finalized")
	if err != nil {
		return false, "", err
	}
	if p.ConsumedAt != nil && height < *p.ConsumedAt {
		return false, fmt.Sprintf("waiting for a finalized view at or after block %d", *p.ConsumedAt), nil
	}
	finalizedNonce, err := s.nonceAt(ctx, view)
	if err != nil {
		return false, "", err
	}
	if finalizedNonce <= nonce {
		return false, "outcome unknown; nonce consumption is not finalized", nil
	}
	block, err := s.nonceBlock(ctx, height, nonce)
	if err != nil {
		return false, fmt.Sprintf("outcome unknown; cannot prove where the nonce was consumed: %v", err), nil
	}
	for _, hash := range hashes {
		if slices.Contains(block.Transactions, hash) {
			return false, fmt.Sprintf("outcome unknown; canonical block includes attempt %s, waiting for its receipt", hash), nil
		}
	}
	original, err := s.originalCall(p)
	if err != nil {
		return false, "", err
	}
	absent, err := s.effectAbsent(ctx, view, block, original)
	if err != nil {
		return false, fmt.Sprintf("outcome unknown; cannot verify the effect is absent: %v", err), nil
	}
	if !absent {
		return false, "outcome unknown; the intended effect is not proven absent", nil
	}
	p.ResolvedAt, p.Outcome = &height, "a different finalized transaction consumed the nonce and the intended effect is absent"
	return true, p.Outcome, nil
}

func (s Sender) nonceAt(ctx context.Context, view *Client) (uint64, error) {
	var nonce hexutil.Uint64
	err := s.RPC.CallContext(ctx, &nonce, "eth_getTransactionCount", s.From(), view.blockParam())
	if err != nil {
		return 0, fmt.Errorf("checking canonical account nonce: %w", err)
	}
	return uint64(nonce), nil
}

// nonceBlock finds the first finalized block in which the account nonce
// exceeded the signed nonce. Its complete transaction list distinguishes a
// missing receipt for our attempt from a different transaction using the nonce.
func (s Sender) nonceBlock(ctx context.Context, height, nonce uint64) (*canonicalBlock, error) {
	view := New(s.RPC, common.Address{})
	read := func(number uint64) (*canonicalBlock, uint64, error) {
		b, err := readCanonicalBlock(ctx, s.RPC, hexutil.EncodeUint64(number))
		if err != nil {
			return nil, 0, err
		}
		if uint64(*b.Number) != number {
			return nil, 0, fmt.Errorf("expected canonical block %d, got %d", number, *b.Number)
		}
		view.BlockHash, view.Canonical = b.Hash.Hex(), true
		n, err := s.nonceAt(ctx, view)
		return b, n, err
	}
	first, last := uint64(0), height
	for first < last {
		mid := first + (last-first)/2
		_, n, err := read(mid)
		if err != nil {
			return nil, err
		}
		if n <= nonce {
			first = mid + 1
		} else {
			last = mid
		}
	}
	block, after, err := read(first)
	if err != nil {
		return nil, err
	}
	if first == 0 || after <= nonce || len(block.Transactions) == 0 {
		return nil, errors.New("no canonical transaction list at the nonce transition")
	}
	_, before, err := read(first - 1)
	if err != nil {
		return nil, err
	}
	if before > nonce {
		return nil, errors.New("canonical account nonce did not cross at the selected block")
	}
	return block, nil
}

func (j *txJournal) archive(path string, p *pendingTx) error {
	if _, err := os.Lstat(path); err == nil {
		return fmt.Errorf("transaction archive already exists at %s", path)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := j.save(p); err != nil {
		return err
	}
	if err := os.Rename(j.path, path); err != nil {
		return err
	}
	j.pending = nil
	return syncDirectory(filepath.Dir(path))
}

func (j *txJournal) consumedPath(hash common.Hash) string {
	return j.path + ".consumed-" + hash.Hex()
}
