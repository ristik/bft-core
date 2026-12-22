package archivewiring

import (
	"bytes"
	"context"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	configuredprogress "github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-go-base/types"
)

// BaseExecutor is what a certified base needs of the execution client beyond a replay: its headers, and this node's own derivation of the
// block's root input. Production supplies *engineapi.Adapter.
type BaseExecutor interface {
	RestoreExecutor
	Header(context.Context, shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error)
	CheckBlockBinding(context.Context, shardnode.Block, shardnode.RoundParams) error
}

// CertifiedBase is a start from a certified block whose state the execution client imported. Nothing below the block is executed or archived
// here; the block itself is checked in full. docs/single-epoch-archive-restore.md ("Start from a certified block") holds the safety argument.
type CertifiedBase struct {
	Executor BaseExecutor
	// Admit is the node's restart admission of the client's head (engineapi.Adapter.AdmitHead). It is required.
	Admit func(context.Context) error
	// Ordinary refuses a root round outside the interval its verified root epoch has for ordinary certificates (RootIntervals.Ordinary). It is
	// required: the block's two certificates and the pin must each have been signed in an ordinary round of their own epoch.
	Ordinary func(epoch, round uint64) error
}

// CertifiedBaseIntent is the durable request for a certified base. It is of another kind than a replay's, so neither can resume the other, and
// the node that holds it only follows (configuredprogress.Store.CertifiedBase).
func CertifiedBaseIntent(uc *types.UnicityCertificate, tr *certification.TechnicalRecord, scope [32]byte) (configuredprogress.RestoreCheckpoint, error) {
	intent, err := CrossEpochRestoreIntent(uc, tr, scope)
	intent.CertifiedBase = true
	return intent, err
}

// installBase verifies the pinned block's record, confirms that the execution client is exactly at that block, and installs it as the base of
// an empty journal. It writes nothing to the client. Before the final transaction only the record of the block is retained, so every
// refusal and every interruption can be repeated with the same request.
func (r *ArchiveRestore) installBase(ctx context.Context) error {
	if r.Base.Executor == nil || r.Base.Admit == nil || r.Base.Ordinary == nil {
		return fmt.Errorf("%w: a certified base needs an execution client with restart admission and the root epochs' intervals", ErrRestore)
	}
	if len(r.TipUC.InputRecord.BlockHash) != 32 {
		return fmt.Errorf("%w: the pinned certificate does not certify a block; a certified base needs one that does", ErrRestore)
	}
	intent, err := CertifiedBaseIntent(r.TipUC, r.TipTR, r.ResumeScope)
	if err != nil {
		return err
	}
	image, err := r.Journal.LoadJournal(ctx, r.Context, r.JournalLimits)
	if err != nil {
		return fmt.Errorf("%w: loading BFT journal: %v", ErrRestore, err)
	}
	if len(image.Observations) != 0 || len(image.Candidates) != 0 || image.Restored != nil || image.RestoreBase != nil || image.Frontier != nil {
		return fmt.Errorf("%w: a certified base needs an empty BFT journal", ErrRestore)
	}
	checkpoint, err := r.Journal.RestoreCheckpoint()
	if err != nil {
		return restoreCause(err, "reading restore checkpoint: %v", err)
	}
	if !checkpoint.MatchesRequest(intent) || checkpoint.Target != ([32]byte{}) {
		return fmt.Errorf("%w: the journal does not hold this base request", ErrRestore)
	}

	// The block, from this node's own verification of its archived record.
	target := [32]byte(r.TipUC.InputRecord.BlockHash)
	q, rec, _, header, _, err := r.fetchChecked(ctx, target, true, [32]byte{})
	if err != nil {
		return fmt.Errorf("%w: block %x: %w", ErrRestore, target, err)
	}
	original, originalTR, result, resultTR, err := decodeRestorePairs(rec)
	if err != nil {
		return err
	}
	if !r.matchesTip(result) {
		return fmt.Errorf("%w: the archived record does not match the pinned certificate", ErrRestore)
	}
	block, err := engineapi.BlockFromArchive(q, rec, original.GetRootRoundNumber(), result.InputRecord.RoundNumber)
	if err != nil || block.Number < 2 || block.Number != header.Number.Uint64() || !bytes.Equal(block.Hash, target[:]) ||
		!bytes.Equal(block.StateRoot, r.TipUC.InputRecord.Hash) {
		return restoreCause(err, "archived block %x is not the pinned one: %v", target, err)
	}
	seal, err := shardnode.SealHash(original)
	if err != nil {
		return err
	}
	base := shardnode.BlockRef{Number: block.Number, Hash: block.Hash, StateRoot: block.StateRoot}

	// The client. It is asked only whether it is exactly there.
	if err := r.clientAt(ctx, base); err != nil {
		return err
	}
	got, parentHash, err := r.Base.Executor.Header(ctx, block.Hash)
	if err != nil || !sameBlockRef(got, base) || !bytes.Equal(parentHash, block.ParentHash) {
		return restoreCause(err, "the execution client's header of block %d differs from the certified one: %v", block.Number, err)
	}
	parent, _, err := r.Base.Executor.Header(ctx, block.ParentHash)
	// The certificates name the parent's state root twice: the original one certified it, the resulting one starts from it.
	if err != nil || parent.Number+1 != block.Number || !bytes.Equal(parent.Hash, block.ParentHash) ||
		!bytes.Equal(parent.StateRoot, original.InputRecord.Hash) || !bytes.Equal(parent.StateRoot, result.InputRecord.PreviousHash) {
		return restoreCause(err, "the execution client's parent of block %d differs from the certified state: %v", block.Number, err)
	}
	params := shardnode.RoundParams{Round: result.InputRecord.RoundNumber, Epoch: originalTR.Epoch, Timestamp: original.UnicitySeal.Timestamp,
		SealHash: seal, Leader: originalTR.Leader, Parent: parent, AuthorizingCertificate: original, AuthorizingTechnicalRecord: originalTR}
	bindingCtx := ctx
	if adapter, ok := r.Adapter.(interface {
		HistoricalContext(context.Context) context.Context
	}); ok {
		bindingCtx = adapter.HistoricalContext(ctx)
	}
	checkBinding := r.Base.Executor.CheckBlockBinding
	if r.Context.Observation.QualityVerifier != nil {
		// A governed checkpoint already holds the execution block. Check
		// its retained proof's exact presence and bytes against the archive
		// in addition to authenticating the native pair from history.
		held, ok := r.Base.Executor.(interface {
			CheckHeldBlock(context.Context, shardnode.Block, shardnode.RoundParams) error
		})
		if !ok {
			return fmt.Errorf("%w: governed base requires retained companion verification", ErrRestore)
		}
		checkBinding = held.CheckHeldBlock
	}
	if err := shardnode.RetryBlockBinding(bindingCtx, func(ctx context.Context) error {
		return checkBinding(ctx, block, params)
	}); err != nil {
		return restoreCause(err, "block %d does not carry this node's derivation of its root input: %v", block.Number, err)
	}
	if err := r.Base.Admit(ctx); err != nil {
		if unusableImport(err) { // the request was made with another client directory, or by an earlier binary
			return fmt.Errorf("%w: the execution client's head is not admitted: %w. To repair it, %s", ErrRestore, err, importAgain)
		}
		return restoreCause(err, "the execution client's head is not admitted: %v", err)
	}

	if err := r.Archive.MarkPartialHistory(); err != nil {
		return fmt.Errorf("%w: marking the archive: %v", ErrRestore, err)
	}
	// Also when the record was read from this archive: an earlier run may have left it readable and not durable (a failed directory sync), and
	// the base names it as complete. The put of a record already stored writes nothing and returns only once it is durable.
	if err := putExact(r.Archive, q, rec); err != nil {
		return fmt.Errorf("%w: retaining the base record: %v", ErrRestore, err)
	}
	manifest, err := archive.ManifestDigest(q, rec)
	if err != nil {
		return restoreCause(err, "hashing the base record: %v", err)
	}
	// Again, after everything that took time: the base may only name the block the client is at now.
	if err := r.clientAt(ctx, base); err != nil {
		return err
	}
	candidate := configuredprogress.JournalCandidate{Round: result.InputRecord.RoundNumber, Number: block.Number, ParentNumber: parent.Number,
		Hash: block.Hash, StateRoot: block.StateRoot, ParentHash: block.ParentHash, ParentState: parent.StateRoot, Raw: block.Raw,
		BlockSize: block.BlockSize, StateSize: block.StateSize, AuthorizingUC: original, AuthorizingTR: originalTR}
	anchor := configuredprogress.RestoreAnchor{Height: block.Number, Hash: target, StateRoot: [32]byte(block.StateRoot), RootRound: result.GetRootRoundNumber()}
	if len(r.TipTR.QualityPair) == 0 && bytes.Equal(result.TRHash, r.TipUC.TRHash) {
		r.TipTR.QualityPair = bytes.Clone(resultTR.QualityPair)
	}
	if err := r.Journal.InstallCertifiedBase(ctx, r.Context, r.JournalLimits, candidate, result, resultTR, r.TipUC, r.TipTR, anchor, checkpoint, manifest, r.Base.Ordinary); err != nil {
		return fmt.Errorf("%w: installing the certified base: %w", ErrRestore, err)
	}
	if r.Log != nil {
		r.Log.Info("certified base installed", "height", block.Number, "block", fmt.Sprintf("%x", target), "rootEpoch", result.GetRootEpoch())
	}
	return nil
}

// clientAt refuses any execution client whose head and finality are not both exactly ref.
func (r *ArchiveRestore) clientAt(ctx context.Context, ref shardnode.BlockRef) error {
	head, err := r.Adapter.Head(ctx)
	if err != nil {
		return restoreCause(err, "reading EL head: %v", err)
	}
	finalized, err := r.Adapter.Finalized(ctx)
	if err != nil {
		return restoreCause(err, "reading EL finalized head: %v", err)
	}
	if !sameBlockRef(head, ref) || !sameBlockRef(finalized, ref) {
		return fmt.Errorf("%w: the execution client must be exactly at the certified block %d/%x: head %d/%x, finalized %d/%x",
			ErrRestore, ref.Number, ref.Hash, head.Number, head.Hash, finalized.Number, finalized.Hash)
	}
	return nil
}
