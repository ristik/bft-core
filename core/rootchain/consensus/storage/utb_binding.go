package storage

import (
	"bytes"
	"errors"
	"fmt"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// ErrUTBBinding is returned by ProcessQc for a certificate of a UTB epoch whose trust-base endorsement is not the one the locally executed committed
// state implies. The certificate is neither inserted nor committed, so nothing is published or installed from it.
var ErrUTBBinding = errors.New("certificate endorsement does not match the committed state")

// ErrUTBAlreadyCommitted is returned by HandoffCommittedAt for a round below the tree's committed root: it was bound when it committed and its block is no
// longer held, so a certificate that commits it has nothing left to bind or to retain; the commit itself refuses it (ErrCommitFailed), as it always did.
var ErrUTBAlreadyCommitted = errors.New("the committed round is below the committed root")

// UTBBinding is the contextual check of a certificate before it is applied: the cryptographic checks of the certificate do not authorize a state
// transition without the execution context that says whether, and which, successor entry it must carry.
type UTBBinding func(qc *rctypes.QuorumCert) error

// NewUTBBinding builds the check. cfgOf is the authenticated signing configuration of an epoch; entryOf resolves the committed round of a committing
// certificate to the unsigned successor entry the locally executed state implies (nil when it holds no outgoing handoff). In an epoch configured
// with Config.UTB a committing certificate must carry exactly that entry and no certificate may carry an entry the state does not imply; an epoch
// not configured for it is not constrained here.
func NewUTBBinding(cfgOf func(epoch uint64) (votesig.Config, error), entryOf func(committed *rctypes.RoundInfo, epoch uint64) ([]byte, error)) UTBBinding {
	return func(qc *rctypes.QuorumCert) error {
		if qc == nil || qc.VoteInfo == nil || qc.LedgerCommitInfo == nil || qc.GetRound() == rctypes.GenesisRootRound {
			return nil
		}
		cfg, err := cfgOf(qc.VoteInfo.Epoch)
		if err != nil {
			return fmt.Errorf("%w: signing configuration of epoch %d: %w", ErrUTBBinding, qc.VoteInfo.Epoch, err)
		}
		if !cfg.UTB {
			return nil
		}
		seal := qc.LedgerCommitInfo
		var want []byte
		if seal.RootChainRoundNumber != 0 {
			committed := &rctypes.RoundInfo{RoundNumber: seal.RootChainRoundNumber, Epoch: seal.Epoch, CurrentRootHash: seal.Hash, Timestamp: seal.Timestamp}
			if want, err = entryOf(committed, qc.VoteInfo.Epoch); errors.Is(err, ErrUTBAlreadyCommitted) {
				return err // not a refusal: ProcessQc skips the binding and the retention and lets the commit decide
			} else if err != nil {
				return fmt.Errorf("%w: committed round %d: %v", ErrUTBBinding, seal.RootChainRoundNumber, err)
			}
		}
		switch {
		case want == nil && qc.UTB != nil:
			return fmt.Errorf("%w: round %d carries an endorsement, the committed state holds no outgoing handoff", ErrUTBBinding, qc.GetRound())
		case want != nil && qc.UTB == nil:
			return fmt.Errorf("%w: round %d commits the outgoing handoff without its endorsement", ErrUTBBinding, qc.GetRound())
		case want != nil && !bytes.Equal(want, qc.UTB.Unsigned):
			return fmt.Errorf("%w: round %d endorses another entry than the committed state implies", ErrUTBBinding, qc.GetRound())
		}
		return nil
	}
}

// NewUTBFinalBinding is the check for an epoch configured with Config.UTBFinal (#1493). There the endorsement is not of the certificate's own commit: it
// is on the certificate of a block whose justification already proves the handoff final, so it is decided from the certified block. blockOf is the
// store's executed block of a round and entryOf the unsigned successor entry a vote for that block endorses (nil when its justification proves no
// outgoing handoff final). It is the voter's own function, so a certificate carries an endorsement exactly when every honest voter's vote did.
func NewUTBFinalBinding(blockOf func(round uint64) (*ExecutedBlock, error), entryOf func(block *rctypes.BlockData) ([]byte, error)) UTBBinding {
	return func(qc *rctypes.QuorumCert) error {
		if qc == nil || qc.VoteInfo == nil || qc.LedgerCommitInfo == nil || qc.GetRound() == rctypes.GenesisRootRound {
			return nil
		}
		block, err := blockOf(qc.GetRound())
		if err != nil {
			return fmt.Errorf("certified block of round %d: %w", qc.GetRound(), err) // it must be recovered first, as without the profile
		}
		want, err := entryOf(block.BlockData)
		switch {
		case err != nil:
			return fmt.Errorf("%w: certified round %d: %v", ErrUTBBinding, qc.GetRound(), err)
		case want == nil && qc.UTB != nil:
			return fmt.Errorf("%w: round %d carries an endorsement, its justification proves no outgoing handoff final", ErrUTBBinding, qc.GetRound())
		case want != nil && qc.UTB == nil:
			return fmt.Errorf("%w: round %d follows the final handoff without its endorsement", ErrUTBBinding, qc.GetRound())
		case want != nil && !bytes.Equal(want, qc.UTB.Unsigned):
			return fmt.Errorf("%w: round %d endorses another entry than the final handoff implies", ErrUTBBinding, qc.GetRound())
		}
		return nil
	}
}

// FinalHandoff reports the handoff record that the justification of a block proves final: the block's own QC is a commit certificate of the block's
// epoch, its commit is the block that carried the record or a later one of the state-preserving suffix, and the parent it certifies, executed here,
// holds the record in the committed phase. It is decided from the block alone, so every voter and every verifier of a certificate of the block decides
// alike; a timeout certificate, a high round or this root's own committed state plays no part. ok is false when the justification proves no
// handoff of the epoch final: the block that carries the record, the block whose own certificate first commits it, and a block on a parent whose
// certificate commits nothing. (On a chain, the first block whose justified ancestry holds the commit certificate is the one that carries it as its
// QC, so requiring it there loses no block that could be endorsed first.)
func (x *BlockStore) FinalHandoff(block *rctypes.BlockData) (record handoffstate.OrderedHandoffRecord, ok bool, err error) {
	if block == nil || block.Anchor != nil || block.Qc == nil || block.Qc.VoteInfo == nil || block.Qc.LedgerCommitInfo == nil {
		return record, false, nil
	}
	qc, seal := block.Qc, block.Qc.LedgerCommitInfo
	if qc.GetRound() == rctypes.GenesisRootRound || seal.RootChainRoundNumber == 0 || qc.VoteInfo.Epoch != block.Epoch || seal.Epoch != block.Epoch {
		return record, false, nil
	}
	parent, err := x.tree().FindBlock(qc.GetRound())
	if err != nil {
		return record, false, err
	}
	if err := CheckQcOfBlock(qc, parent); err != nil {
		return record, false, fmt.Errorf("%w: the block's QC does not certify the executed parent: %w", ErrUTBBinding, err)
	}
	final, committed := committedRecord(parent)
	if !committed || final.Epoch != block.Epoch || seal.RootChainRoundNumber < final.OrderedRound {
		return record, false, nil
	}
	// from the block that carried the record on, the suffix keeps the state: a certificate that commits another root, or a block that is not empty,
	// is not of this suffix
	if !bytes.Equal(seal.Hash, parent.RootHash) || block.Payload == nil || !block.Payload.IsEmpty() {
		return record, false, fmt.Errorf("%w: round %d is not a block of the suffix of the handoff ordered in round %d", ErrHandoffSuffix, block.Round, final.OrderedRound)
	}
	return final, true, nil
}

// handoffEndorsementStore is the optional durable store of endorsement certificates (votesig.Config.UTBFinal).
type handoffEndorsementStore interface {
	StoreHandoffEndorsement(epoch uint64, data []byte) error
	HandoffEndorsement(epoch uint64) ([]byte, error)
}

// StoreHandoffEndorsement makes the endorsement certificate of the outgoing epoch durable: the second of the two proofs an activation needs. Every root of
// an epoch that endorses final handoffs needs a store that can keep it, so a store without the capability is an error, not a silent loss.
func (x *BlockStore) StoreHandoffEndorsement(qc *rctypes.QuorumCert) error {
	store, ok := x.GetDB().(handoffEndorsementStore)
	if !ok {
		return fmt.Errorf("%w: the block store keeps no endorsement certificate", ErrHandoffRecord)
	}
	if qc == nil || qc.VoteInfo == nil || qc.UTB == nil {
		return fmt.Errorf("%w: not an endorsement certificate", ErrHandoffRecord)
	}
	raw, err := basetypes.Cbor.Marshal(qc)
	if err != nil {
		return fmt.Errorf("encoding the endorsement certificate: %w", err)
	}
	return store.StoreHandoffEndorsement(qc.VoteInfo.Epoch+1, raw)
}

// HandoffEndorsement is the retained endorsement certificate of the handoff into the epoch, nil when this root holds none (always, in an epoch that does not
// endorse final handoffs). It is evidence, not authority: whoever installs or serves it verifies it with the proof it belongs to.
func (x *BlockStore) HandoffEndorsement(epoch uint64) (*rctypes.QuorumCert, error) {
	store, ok := x.GetDB().(handoffEndorsementStore)
	if !ok {
		return nil, nil
	}
	raw, err := store.HandoffEndorsement(epoch)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	qc := &rctypes.QuorumCert{}
	if err := basetypes.Cbor.Unmarshal(raw, qc); err != nil {
		return nil, fmt.Errorf("%w: retained endorsement certificate of epoch %d: %w", ErrHandoffRecord, epoch, err)
	}
	return qc, nil
}

// ErrUTBRetention is returned by ProcessQc when the endorsed entry of a committing certificate cannot be made durable. The certificate is then neither
// inserted nor committed, so no commit is visible without its entry.
var ErrUTBRetention = errors.New("the endorsed trust-base entry cannot be retained")

// UTBRetention makes the endorsed entry of a committing certificate durable. It must be idempotent: a replayed certificate, or a later one that carries
// the same entry, is accepted.
type UTBRetention func(qc *rctypes.QuorumCert) error

// SetUTBRetention installs the retention applied before a committing certificate is inserted.
func (x *BlockStore) SetUTBRetention(r UTBRetention) { x.utbRetain = r }

// SetUTBBinding installs the check applied to every certificate before it is inserted or committed.
func (x *BlockStore) SetUTBBinding(b UTBBinding) { x.utbBinding = b }

// HandoffCommittedAt reports the committed handoff record held by the executed state of a round: ok is false when that state is not the committed
// terminal state of a handoff. The block must be the locally executed one the caller names: its epoch and executed state hash are compared, never taken
// from the caller's claim alone.
func (x *BlockStore) HandoffCommittedAt(round, epoch uint64, rootHash []byte) (record handoffstate.OrderedHandoffRecord, ok bool, err error) {
	block, err := x.tree().FindBlock(round)
	if err != nil {
		if root := x.tree().Root(); root != nil && round < root.GetRound() {
			return record, false, fmt.Errorf("%w: round %d, root %d", ErrUTBAlreadyCommitted, round, root.GetRound())
		}
		return record, false, err
	}
	if block == nil || block.BlockData == nil || block.BlockData.Epoch != epoch || !bytes.Equal(block.RootHash, rootHash) {
		return record, false, fmt.Errorf("%w: round %d is not the executed block the caller names", ErrUTBBinding, round)
	}
	record, ok = committedRecord(block)
	return record, ok, nil
}
