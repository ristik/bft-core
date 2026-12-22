package archivewiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/ethereum/go-ethereum/common"
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

var ErrRestore = errors.New("archive restore: certified replay refused")

// ArchiveRestore replays authenticated archive records from the checked
// execution genesis. An initial restore requires fresh stores. A same-epoch
// retry uses the durable checkpoint and checks the actual EL head and finality
// against the authenticated chain before resuming.
type ArchiveRestore struct {
	Journal       *configuredprogress.Store
	Context       configuredprogress.Context
	JournalLimits configuredprogress.JournalLimits
	Archive       *archive.Store
	Subject       archive.Context
	Replicas      []peer.ID
	Host          shardnode.EvidenceHost
	Limits        Limits
	// Retry bounds the wait for a replica that cannot serve a record right now (zero value: DefaultFetchRetry).
	Retry FetchRetry
	// Log, when set, receives the restore's progress: a line at most every restoreProgressEvery while records are fetched and while
	// they are replayed, and one between the two phases. A long restore is otherwise silent until its first replayed block.
	Log     *slog.Logger
	Adapter RestoreExecutor
	Genesis shardnode.BlockRef
	TipUC   *types.UnicityCertificate
	TipTR   *certification.TechnicalRecord
	// ResumeScope binds a command's checkpoint to its independently supplied
	// local paths and trust pin. Library callers can leave it zero.
	ResumeScope [32]byte
	// Base, when set, takes the pinned block as the journal's base from an execution client that already holds its imported state,
	// instead of replaying the archive from genesis (restore_base.go).
	Base *CertifiedBase
}

// restorePutBatch is how many authenticated records the restore retains with one shared set of device flushes.
const restorePutBatch = 16

// restoreProgressEvery is the least time between two progress lines of one phase.
const restoreProgressEvery = 5 * time.Second

type restoreProgress struct{ started, last time.Time }

// note logs the phase's progress if restoreProgressEvery has passed since its last line (or since the phase started).
func (p *restoreProgress) note(log *slog.Logger, msg string, done, total int, height uint64) {
	if log == nil {
		return
	}
	since := p.last
	if since.IsZero() {
		since = p.started
	}
	if time.Since(since) < restoreProgressEvery {
		return
	}
	p.last = time.Now()
	elapsed := time.Since(p.started)
	rate := float64(done) / max(elapsed.Seconds(), 0.001)
	eta := time.Duration(float64(max(total-done, 0))/max(rate, 1e-9)) * time.Second
	log.Info(msg, "done", done, "of", total, "height", height, "elapsed", elapsed.Round(time.Second).String(),
		"perBlockMs", elapsed.Milliseconds()/int64(max(done, 1)), "blocksPerSec", fmt.Sprintf("%.2f", rate), "eta", eta.Round(time.Second).String())
}

// SingleEpochRestore is kept for callers of the original single-epoch route.
type SingleEpochRestore = ArchiveRestore

// RestoreExecutor is the paired seal-import and finality surface used by the
// existing execution recovery coordinator. Production supplies *Adapter.
type RestoreExecutor interface {
	Head(context.Context) (shardnode.BlockRef, error)
	Finalized(context.Context) (shardnode.BlockRef, error)
	Verify(context.Context, shardnode.Block, shardnode.RoundParams) (shardnode.Status, error)
	RecoveryForkchoice(context.Context, shardnode.Hash, shardnode.Hash) (shardnode.Status, error)
	Commit(context.Context, shardnode.Hash) (shardnode.Status, error)
}

type restoredBlock struct {
	q             archive.Request
	height        uint64
	state         [32]byte
	manifest      [32]byte
	exact         bool
	missingPrefix bool
}

// RestorePinID identifies the exact UC/TR pair and the caller's restore scope.
func RestorePinID(uc *types.UnicityCertificate, tr *certification.TechnicalRecord, scope [32]byte) ([32]byte, error) {
	raw, err := types.Cbor.Marshal([]any{"archive-restore-pin/v1", uc, tr, scope})
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(raw), nil
}

// CrossEpochRestoreIntent retains the request before any handoff is installed.
// Only a verified lineage and pin can resolve this intent to a replay target.
func CrossEpochRestoreIntent(uc *types.UnicityCertificate, tr *certification.TechnicalRecord, scope [32]byte) (configuredprogress.RestoreCheckpoint, error) {
	pin, err := RestorePinID(uc, tr, scope)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	u, err := types.Cbor.Marshal(uc)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	t, err := types.Cbor.Marshal(tr)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	return configuredprogress.RestoreCheckpoint{Pin: pin, UC: string(u), TR: string(t), Scope: scope}, nil
}

func appendRestorePrefix(prefix, manifest [32]byte) [32]byte {
	var pair [64]byte
	copy(pair[:32], prefix[:])
	copy(pair[32:], manifest[:])
	return sha256.Sum256(pair[:])
}

func (b restoredBlock) ref() shardnode.BlockRef {
	return shardnode.BlockRef{Number: b.height, Hash: b.q.BlockHash[:], StateRoot: b.state[:]}
}

func (r *ArchiveRestore) Restore(ctx context.Context) error {
	if r == nil || r.Journal == nil || r.Archive == nil || r.Adapter == nil || r.Host == nil ||
		!validSources(r.Replicas) ||
		r.TipUC == nil || r.TipTR == nil || r.TipUC.InputRecord == nil || len(r.Genesis.Hash) != 32 || !r.Limits.valid() {
		return fmt.Errorf("%w: incomplete restore configuration", ErrRestore)
	}
	tipObservation, err := rootinput.AuthenticateObservationV2(ctx, r.Context.Observation, r.TipUC, r.TipTR)
	if err != nil {
		return fmt.Errorf("%w: tip pin: %v", ErrRestore, err)
	}
	if r.Base != nil {
		return r.installBase(ctx)
	}
	image, err := r.Journal.LoadJournal(ctx, r.Context, r.JournalLimits)
	if err != nil {
		return fmt.Errorf("%w: loading BFT journal: %v", ErrRestore, err)
	}
	checkpoint, err := r.Journal.RestoreCheckpoint()
	if err != nil {
		return restoreCause(err, "reading restore checkpoint: %v", err)
	}
	crossEpoch := r.TipUC.GetRootEpoch() > r.Context.Observation.RootEpoch
	var request configuredprogress.RestoreCheckpoint
	if crossEpoch {
		request, err = CrossEpochRestoreIntent(r.TipUC, r.TipTR, r.ResumeScope)
	} else {
		request.Pin, err = RestorePinID(r.TipUC, r.TipTR, r.ResumeScope)
	}
	if err != nil {
		return err
	}
	hasCheckpoint := checkpoint != (configuredprogress.RestoreCheckpoint{})
	if hasCheckpoint && !checkpoint.MatchesRequest(request) {
		return fmt.Errorf("%w: existing checkpoint belongs to another restore pin", ErrRestore)
	}
	resuming := checkpoint.Target != ([32]byte{})
	head, err := r.Adapter.Head(ctx)
	if err != nil {
		return restoreCause(err, "reading EL head: %v", err)
	}
	finalized, err := r.Adapter.Finalized(ctx)
	if err != nil {
		return restoreCause(err, "reading EL finalized head: %v", err)
	}
	if image.RestoreBase != nil {
		expected := shardnode.BlockRef{Number: image.RestoreBase.Height, Hash: image.RestoreBase.Hash[:], StateRoot: image.RestoreBase.StateRoot[:]}
		if image.Frontier != nil && image.Frontier.Anchor != nil && image.Frontier.Anchor.Height > expected.Number {
			expected = shardnode.BlockRef{Number: image.Frontier.Anchor.Height,
				Hash: image.Frontier.Anchor.Subject.BlockHash[:], StateRoot: image.Frontier.Anchor.StateRoot[:]}
		}
		if resuming {
			state, _, err := r.Journal.Load(ctx, r.Context)
			if err != nil {
				return err
			}
			matches, err := state.MatchesObservation(tipObservation)
			if err != nil || !matches || image.RestoreBase.Hash != checkpoint.Target ||
				checkpoint.VerifiedHeight != image.RestoreBase.Height || !checkpoint.Finalizing || expected.Number != image.RestoreBase.Height {
				return fmt.Errorf("%w: journal no longer holds the pinned restore tip", ErrRestore)
			}
		} else {
			if sameBlockRef(head, expected) && sameBlockRef(finalized, expected) {
				return r.backfillRestoredObservations(ctx)
			}
			return fmt.Errorf("%w: retry requires the EL head and finality at the verified restore base", ErrRestore)
		}
		// Check the archive even when EL still holds the pinned tip. If EL
		// reopened behind the anchor, replay from the verified prefix.
	} else if len(image.Observations) != 0 || len(image.Candidates) != 0 || image.Restored != nil || image.Frontier != nil {
		return fmt.Errorf("%w: BFT journal is not empty", ErrRestore)
	}
	if !resuming && (!sameBlockRef(head, r.Genesis) || !sameBlockRef(finalized, r.Genesis)) {
		return fmt.Errorf("%w: EL head and finality must be at the checked genesis for a fresh restore", ErrRestore)
	}
	replayCtx := ctx
	if adapter, ok := r.Adapter.(interface {
		HistoricalContext(context.Context) context.Context
	}); ok {
		replayCtx = adapter.HistoricalContext(ctx)
	}
	target := checkpoint.Target
	if !resuming {
		target, err = r.findTarget(ctx)
		if err != nil {
			return err
		}
		if hasCheckpoint {
			checkpoint, err = r.Journal.BindArchiveRestoreTarget(checkpoint, target)
		} else {
			checkpoint = request
			checkpoint.Target = target
			err = r.Journal.BeginArchiveRestore(ctx, r.Context, r.JournalLimits, checkpoint)
			if err == nil && crossEpoch {
				checkpoint, err = r.Journal.RestoreCheckpoint()
			}
		}
		if err != nil {
			return restoreCause(err, "writing restore checkpoint: %v", err)
		}
	}
	var reverse []restoredBlock
	var pendingQ []archive.Request
	var pendingRec []*archive.Record
	progress := restoreProgress{started: time.Now()}
	var fetching, retaining time.Duration // where the first phase's time went: the replicas (fetch and verification) or the local store
	current := target
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		fetchStarted := time.Now()
		var want [32]byte
		if crossEpoch && checkpoint.VerifiedHeight > 0 {
			want, err = r.Journal.ArchiveRestoreManifest(current)
			if err != nil {
				return fmt.Errorf("%w: reading checkpointed manifest for %x: %w", ErrRestore, current, err)
			}
		}
		q, rec, result, header, local, err := r.fetchChecked(ctx, current, resuming, want)
		fetching += time.Since(fetchStarted)
		if err != nil {
			return fmt.Errorf("%w: block %x: %w", ErrRestore, current, err)
		}
		if len(reverse) == 0 && !r.matchesTip(result) {
			return fmt.Errorf("%w: selected record does not match pinned tip state", ErrRestore)
		}
		if len(reverse) > 0 && reverse[len(reverse)-1].height != header.Number.Uint64()+1 {
			return fmt.Errorf("%w: archive block height gap", ErrRestore)
		}
		// Each record is authenticated above; they are retained in batches, which share the store's device flushes (the flushes, not
		// the fetch or the verification, are what a long restore spends its time on). Nothing below reads a record back before the
		// last batch is durable.
		item := restoredBlock{q: q, height: header.Number.Uint64(), state: [32]byte(header.Root), exact: want != ([32]byte{})}
		if item.exact && item.height > checkpoint.VerifiedHeight {
			return fmt.Errorf("%w: manifest for block %d is beyond the verified restore prefix", ErrRestore, item.height)
		}
		// A fresh restore may pick any valid representation. On a cross-epoch
		// resume, keep a missing prefix record out of the immutable base store
		// until its manifest has passed the saved prefix check.
		item.missingPrefix = crossEpoch && !local && item.height <= checkpoint.VerifiedHeight
		if !item.missingPrefix && !item.exact {
			pendingQ, pendingRec = append(pendingQ, q), append(pendingRec, rec)
		}
		item.manifest, err = archive.ManifestDigest(q, rec)
		if err != nil {
			return restoreCause(err, "hashing archived block %d: %v", item.height, err)
		}
		reverse = append(reverse, item)
		if len(reverse) == 1 && r.Log != nil {
			// the fetch walks the chain from the pinned tip to genesis: the tip's height is the number of records to fetch
			r.Log.Info("fetching archive records from the pinned tip to genesis", "blocks", header.Number.Uint64(), "tipBlock", fmt.Sprintf("%x", current),
				"batch", restorePutBatch)
		}
		last := header.Number.Uint64() == 1
		if last && !bytes.Equal(header.ParentHash[:], r.Genesis.Hash) {
			return fmt.Errorf("%w: archive does not reach configured genesis", ErrRestore)
		}
		if len(pendingQ) == restorePutBatch || last && len(pendingQ) != 0 {
			putStarted := time.Now()
			if err := r.Archive.PutBatch(pendingQ, pendingRec); err != nil {
				return fmt.Errorf("%w: retaining authenticated blocks: %v", ErrRestore, err)
			}
			retaining += time.Since(putStarted)
			pendingQ, pendingRec = pendingQ[:0], pendingRec[:0]
		}
		progress.note(r.Log, "fetching and retaining archive records", len(reverse), int(reverse[0].height), header.Number.Uint64())
		if last {
			break
		}
		if header.Number.Uint64() == 0 || header.ParentHash == common.Hash(current) {
			return fmt.Errorf("%w: archive parent cycle or invalid height", ErrRestore)
		}
		current = [32]byte(header.ParentHash)
	}
	tip := reverse[0].ref()
	onChain := func(ref shardnode.BlockRef) bool {
		if ref.Number == 0 {
			return sameBlockRef(ref, r.Genesis)
		}
		return ref.Number <= tip.Number && sameBlockRef(ref, reverse[tip.Number-ref.Number].ref())
	}
	if !onChain(head) {
		return fmt.Errorf("%w: EL head is outside the authenticated restore chain", ErrRestore)
	}
	if finalized.Number > head.Number || !onChain(finalized) || finalized.Number != 0 && !checkpoint.Finalizing {
		return fmt.Errorf("%w: EL finality is outside the authorized restore prefix", ErrRestore)
	}
	alreadyFinalized := sameBlockRef(finalized, tip)
	if image.RestoreBase != nil && (tip.Number != image.RestoreBase.Height || !bytes.Equal(tip.StateRoot, image.RestoreBase.StateRoot[:])) {
		return fmt.Errorf("%w: authenticated archive differs from the installed anchor", ErrRestore)
	}
	if head.Number > checkpoint.VerifiedHeight || checkpoint.VerifiedHeight > tip.Number ||
		checkpoint.Finalizing && checkpoint.VerifiedHeight != tip.Number {
		return fmt.Errorf("%w: EL head or checkpoint is beyond the verified restore prefix", ErrRestore)
	}
	var verifiedPrefix [32]byte
	for height := uint64(1); height <= checkpoint.VerifiedHeight; height++ {
		verifiedPrefix = appendRestorePrefix(verifiedPrefix, reverse[tip.Number-height].manifest)
	}
	if verifiedPrefix != checkpoint.VerifiedPrefix {
		if crossEpoch {
			return fmt.Errorf("%w: retained archive differs from the verified restore prefix; retry with the checkpointed representations or restore into fresh BFT, archive and execution stores", ErrRestore)
		}
		return fmt.Errorf("%w: retained archive differs from the verified restore prefix", ErrRestore)
	}
	for i := len(reverse) - 1; i >= 0; i-- {
		if item := reverse[i]; item.missingPrefix {
			if err := r.retainRestoredPrefix(ctx, item); err != nil {
				return fmt.Errorf("%w: restoring verified archive block %d: %w", ErrRestore, item.height, err)
			}
		}
	}
	if image.RestoreBase != nil && alreadyFinalized {
		return r.backfillRestoredObservations(ctx)
	}
	if r.Log != nil {
		r.Log.Info("archive records fetched and retained; replaying", "blocks", len(reverse), "elapsed", time.Since(progress.started).Round(time.Millisecond).String(),
			"fetchAndVerify", fetching.Round(time.Millisecond).String(), "retain", retaining.Round(time.Millisecond).String())
	}
	progress = restoreProgress{started: time.Now()}
	parent := r.Genesis
	var firstUC *types.UnicityCertificate
	var firstTR *certification.TechnicalRecord
	var targetUC *types.UnicityCertificate
	var targetTR *certification.TechnicalRecord
	var candidate configuredprogress.JournalCandidate
	var prefix [32]byte
	for i := len(reverse) - 1; i >= 0; i-- {
		item := reverse[i]
		// A resumed prefix may have found its checkpointed representation
		// beside a different base object. Replay must use the checked bytes.
		rec, err := r.readRestoreRecord(item.q, item.manifest, item.exact)
		if err != nil {
			return err
		}
		manifest, err := archive.ManifestDigest(item.q, rec)
		if err != nil || manifest != item.manifest {
			return restoreCause(err, "archive representation changed during replay at height %d: %v", item.height, err)
		}
		prefix = appendRestorePrefix(prefix, manifest)
		original, originalTR, resulting, resultingTR, err := decodeRestorePairs(rec)
		if err != nil {
			return err
		}
		if firstUC == nil {
			firstUC, firstTR = original, originalTR
		}
		block, err := engineapi.BlockFromArchive(item.q, rec, original.GetRootRoundNumber(), resulting.InputRecord.RoundNumber)
		if err != nil || block.Number != parent.Number+1 || !bytes.Equal(block.ParentHash, parent.Hash) {
			return fmt.Errorf("%w: reconstructed payload breaks parent chain: %v", ErrRestore, err)
		}
		if block.Number > head.Number {
			seal, err := shardnode.SealHash(original)
			if err != nil {
				return err
			}
			params := shardnode.RoundParams{Round: resulting.InputRecord.RoundNumber, Epoch: originalTR.Epoch,
				Timestamp: original.UnicitySeal.Timestamp, SealHash: seal, Leader: originalTR.Leader, Parent: parent,
				AuthorizingCertificate: original, AuthorizingTechnicalRecord: originalTR}
			var status shardnode.Status
			var err error
			if r.Context.Observation.QualityVerifier != nil {
				// Use the same binding and bounded retry as peer recovery.
				// No forkchoice advances on locally unavailable evidence.
				fetched, ok := r.Adapter.(interface {
					VerifyFetched(context.Context, shardnode.Block, shardnode.RoundParams) (shardnode.Status, error, error)
				})
				if !ok {
					return fmt.Errorf("%w: governed replay requires verified block binding", ErrRestore)
				}
				if bindingErr := shardnode.RetryBlockBinding(replayCtx, func(ctx context.Context) error {
					var bindingErr error
					status, err, bindingErr = fetched.VerifyFetched(ctx, block, params)
					return bindingErr
				}); bindingErr != nil {
					return restoreCause(bindingErr, "binding governed replay block %d: %v", block.Number, bindingErr)
				}
			} else {
				status, err = r.Adapter.Verify(replayCtx, block, params)
			}
			if err != nil || status != shardnode.StatusValid {
				return restoreCause(err, "paired seal import %d returned %s: %v", block.Number, status, err)
			}
			if block.Number > checkpoint.VerifiedHeight {
				if crossEpoch {
					checkpoint, err = r.Journal.AdvanceCrossEpochArchiveRestore(checkpoint, prefix, item.q.BlockHash, manifest)
				} else {
					checkpoint, err = r.Journal.AdvanceArchiveRestore(checkpoint, prefix)
				}
				if err != nil {
					return restoreCause(err, "checkpointing verified block %d: %v", block.Number, err)
				}
			}
			status, err = r.Adapter.RecoveryForkchoice(ctx, block.Hash, finalized.Hash)
			if err != nil || status != shardnode.StatusValid {
				return restoreCause(err, "advancing replay head %d returned %s: %v", block.Number, status, err)
			}
		}
		if i == 0 {
			targetUC, targetTR = resulting, resultingTR
			candidate = configuredprogress.JournalCandidate{Round: resulting.GetRoundNumber(), Number: block.Number,
				ParentNumber: parent.Number, Hash: block.Hash, StateRoot: block.StateRoot, ParentHash: block.ParentHash,
				ParentState: parent.StateRoot, Raw: block.Raw, BlockSize: block.BlockSize, StateSize: block.StateSize,
				AuthorizingUC: original, AuthorizingTR: originalTR}
		}
		parent = shardnode.BlockRef{Number: block.Number, Hash: block.Hash, StateRoot: block.StateRoot}
		progress.note(r.Log, "replaying archive records", len(reverse)-i, len(reverse), block.Number)
	}
	if !bytes.Equal(parent.StateRoot, r.TipUC.InputRecord.Hash) {
		return fmt.Errorf("%w: replayed state differs from pinned tip", ErrRestore)
	}
	if !alreadyFinalized {
		if !checkpoint.Finalizing {
			head, err = r.Adapter.Head(ctx)
			if err != nil || !sameBlockRef(head, parent) {
				return restoreCause(err, "EL head differs from replay target: %v", err)
			}
			checkpoint, err = r.Journal.AuthorizeRestoreFinality(checkpoint)
			if err != nil {
				return restoreCause(err, "checkpointing restore finality intent: %v", err)
			}
		}
		status, err := r.Adapter.Commit(ctx, parent.Hash)
		if err != nil || status != shardnode.StatusValid {
			return restoreCause(err, "finalizing replay target: %s: %v", status, err)
		}
	}
	head, err = r.Adapter.Head(ctx)
	if err != nil || !sameBlockRef(head, parent) {
		return restoreCause(err, "EL head differs from replay target: %v", err)
	}
	finalized, err = r.Adapter.Finalized(ctx)
	if err != nil || !sameBlockRef(finalized, parent) {
		return restoreCause(err, "EL finalized head differs from replay target: %v", err)
	}
	if image.RestoreBase == nil {
		if err := r.recordTip(ctx, firstUC, firstTR, targetUC, targetTR, candidate, reverse[0], checkpoint); err != nil {
			return err
		}
	}
	return r.backfillRestoredObservations(ctx)
}

// backfillRestoredObservations resolves any certificate body obligation in
// the replayed range from a locally or remotely retained, independently
// verified archive record. It never clears an observation without importing
// the matching body through the journal's normal historical-candidate path.
func (r *ArchiveRestore) backfillRestoredObservations(ctx context.Context) error {
	image, err := r.Journal.LoadJournal(ctx, r.Context, r.JournalLimits)
	if err != nil {
		return err
	}
	if image.CoverageBase == nil || image.CoverageBase.Height == 0 {
		return fmt.Errorf("%w: restored observation repair has no verified archive base", ErrRestore)
	}
	for _, observation := range image.Observations {
		if !observation.Unresolved {
			continue
		}
		if err := r.backfillRestoredObservation(ctx, image.CoverageBase.Height, observation); err != nil {
			return err
		}
	}
	return nil
}

func (r *ArchiveRestore) backfillRestoredObservation(ctx context.Context, baseHeight uint64, observation configuredprogress.JournalObservation) error {
	if observation.UC == nil || observation.UC.InputRecord == nil || len(observation.TargetHash) != 32 ||
		!bytes.Equal(observation.TargetHash, observation.UC.InputRecord.BlockHash) {
		return fmt.Errorf("%w: unresolved restored observation has no certified block hash", configuredprogress.ErrUntrusted)
	}
	var q archive.Request
	q.Context = r.Subject
	copy(q.BlockHash[:], observation.TargetHash)
	record, original, originalTR, result, resultTR, header, err := r.verifiedRestoreRecord(ctx, q, observation.UC)
	if err != nil {
		return fmt.Errorf("%w: restored observation body %x is unavailable or unverified", configuredprogress.ErrUnavailable, q.BlockHash)
	}
	if header.Number.Uint64() > baseHeight {
		return nil // outside the verified restore range
	}
	if result.InputRecord == nil || !bytes.Equal(result.InputRecord.BlockHash, observation.TargetHash) ||
		!bytes.Equal(result.InputRecord.Hash, observation.UC.InputRecord.Hash) ||
		result.InputRecord.RoundNumber != observation.UC.InputRecord.RoundNumber {
		return fmt.Errorf("%w: archived certificate does not bind restored observation %x", configuredprogress.ErrUntrusted, q.BlockHash)
	}
	block, err := engineapi.BlockFromArchive(q, record, original.GetRootRoundNumber(), result.InputRecord.RoundNumber)
	if err != nil || block.Number == 0 || block.Number != header.Number.Uint64() ||
		!bytes.Equal(block.Hash, observation.TargetHash) || !bytes.Equal(block.StateRoot, observation.UC.InputRecord.Hash) {
		return fmt.Errorf("%w: archived restored body differs from certificate %x", configuredprogress.ErrUntrusted, q.BlockHash)
	}
	candidate := configuredprogress.JournalCandidate{
		Round: observation.UC.InputRecord.RoundNumber, Number: block.Number, ParentNumber: block.Number - 1,
		Hash: bytes.Clone(block.Hash), StateRoot: bytes.Clone(block.StateRoot), ParentHash: bytes.Clone(block.ParentHash),
		ParentState: bytes.Clone(observation.UC.InputRecord.PreviousHash), Raw: bytes.Clone(block.Raw),
		BlockSize: block.BlockSize, StateSize: block.StateSize, AuthorizingUC: original, AuthorizingTR: originalTR,
	}
	if err := r.Journal.PutHistoricalCertifiedJournalCandidate(ctx, r.Context, r.JournalLimits, candidate, result, resultTR); err != nil {
		return fmt.Errorf("backfilling archived restored body %x: %w", q.BlockHash, err)
	}
	if err := r.Journal.BackfillJournalObservation(ctx, r.Context, r.JournalLimits, observation.UC, observation.TR); err != nil {
		return fmt.Errorf("backfilling restored certificate at epoch %d round %d: %w",
			observation.UC.GetRootEpoch(), observation.UC.GetRoundNumber(), err)
	}
	return nil
}

func (r *ArchiveRestore) verifiedRestoreRecord(ctx context.Context, q archive.Request, expected *types.UnicityCertificate) (*archive.Record, *types.UnicityCertificate,
	*certification.TechnicalRecord, *types.UnicityCertificate, *certification.TechnicalRecord, *gethtypes.Header, error) {
	check := func(rec *archive.Record) (*types.UnicityCertificate, *certification.TechnicalRecord, *types.UnicityCertificate,
		*certification.TechnicalRecord, *gethtypes.Header, error) {
		original, originalTR, result, resultTR, err := decodeRestorePairs(rec)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		_, _, header, err := r.checkRecord(q, rec)
		if err != nil {
			return nil, nil, nil, nil, nil, err
		}
		if result.InputRecord == nil || expected == nil || expected.InputRecord == nil ||
			!bytes.Equal(result.InputRecord.BlockHash, expected.InputRecord.BlockHash) ||
			!bytes.Equal(result.InputRecord.Hash, expected.InputRecord.Hash) ||
			result.InputRecord.RoundNumber != expected.InputRecord.RoundNumber ||
			!bytes.Equal(result.InputRecord.BlockHash, q.BlockHash[:]) || !bytes.Equal(result.InputRecord.Hash, header.Root[:]) {
			return nil, nil, nil, nil, nil, archive.ErrInvalid
		}
		block, err := engineapi.BlockFromArchive(q, rec, original.GetRootRoundNumber(), result.InputRecord.RoundNumber)
		if err != nil || block.Number != header.Number.Uint64() || !bytes.Equal(block.Hash, q.BlockHash[:]) || !bytes.Equal(block.StateRoot, header.Root[:]) {
			return nil, nil, nil, nil, nil, archive.ErrInvalid
		}
		return original, originalTR, result, resultTR, header, nil
	}
	// The base representation is read here on purpose (bft-core#876): the record is authenticated below and nothing compares it with a journal-derived manifest; a selected variant certifies the same input record.
	if rec, err := r.Archive.Get(q); err == nil {
		if original, originalTR, result, resultTR, header, checkErr := check(rec); checkErr == nil {
			return rec, original, originalTR, result, resultTR, header, nil
		}
	}
	var (
		gotRec                  *archive.Record
		gotOriginal, gotResult  *types.UnicityCertificate
		gotOriginalTR, gotResTR *certification.TechnicalRecord
		gotHeader               *gethtypes.Header
	)
	err := r.retryFetch(ctx, fmt.Sprintf("restored observation body %x", q.BlockHash), func() (bool, error) {
		transient := false
		var lastFetch error
		for _, id := range r.Replicas {
			rec, err := Fetch(ctx, r.Host, id, q, r.Limits)
			if err != nil {
				transient = transient || transientFetchError(ctx, err)
				lastFetch = err
				continue
			}
			original, originalTR, result, resultTR, header, checkErr := check(rec)
			if checkErr != nil {
				continue
			}
			_ = r.Archive.Put(q, rec) // a stale/corrupt local copy must not hide a verified replica.
			gotRec, gotOriginal, gotOriginalTR, gotResult, gotResTR, gotHeader = rec, original, originalTR, result, resultTR, header
			return false, nil
		}
		return transient, unavailableBecause(lastFetch)
	})
	if err != nil {
		return nil, nil, nil, nil, nil, nil, err
	}
	return gotRec, gotOriginal, gotOriginalTR, gotResult, gotResTR, gotHeader, nil
}

func sameBlockRef(a, b shardnode.BlockRef) bool {
	return a.Number == b.Number && bytes.Equal(a.Hash, b.Hash) && bytes.Equal(a.StateRoot, b.StateRoot)
}

func decodeRestorePairs(rec *archive.Record) (*types.UnicityCertificate, *certification.TechnicalRecord, *types.UnicityCertificate, *certification.TechnicalRecord, error) {
	if rec == nil {
		return nil, nil, nil, nil, archive.ErrInvalid
	}
	var a, b types.UnicityCertificate
	var at, bt certification.TechnicalRecord
	if types.Cbor.Unmarshal(rec.OriginalUC, &a) != nil || types.Cbor.Unmarshal(rec.OriginalTR, &at) != nil ||
		types.Cbor.Unmarshal(rec.ResultingUC, &b) != nil || types.Cbor.Unmarshal(rec.ResultingTR, &bt) != nil || b.InputRecord == nil {
		return nil, nil, nil, nil, archive.ErrInvalid
	}
	for _, item := range []struct {
		uc  *types.UnicityCertificate
		tr  *certification.TechnicalRecord
		key string
	}{
		{&a, &at, archive.OriginalQualityPairKey}, {&b, &bt, archive.ResultingQualityPairKey},
	} {
		if raw := rec.Extensions[item.key]; len(raw) != 0 {
			if _, err := certification.CheckQualityPair(item.uc, item.tr, raw); err == nil {
				item.tr.QualityPair = bytes.Clone(raw)
			}
		}
	}
	return &a, &at, &b, &bt, nil
}

func (r *ArchiveRestore) matchesTip(result *types.UnicityCertificate) bool {
	if result == nil || result.InputRecord == nil || r.TipUC.InputRecord == nil ||
		result.InputRecord.RoundNumber > r.TipUC.InputRecord.RoundNumber ||
		!bytes.Equal(result.InputRecord.Hash, r.TipUC.InputRecord.Hash) {
		return false
	}
	if len(r.TipUC.InputRecord.BlockHash) == 32 {
		return bytes.Equal(result.InputRecord.BlockHash, r.TipUC.InputRecord.BlockHash)
	}
	return true
}

// FetchRetry bounds how long a restore waits for archive replicas that cannot serve a record at the
// moment, for example because the source validators' global archive stream limit is reached while
// they catch replicas up. Only fetch failures are retried; a record that was delivered and failed
// verification is never retried and never accepted.
type FetchRetry struct {
	Initial time.Duration // first backoff
	Max     time.Duration // backoff ceiling
	Total   time.Duration // total wait before the restore fails with archive.ErrUnavailable
	// Busy is the wait after a replica answered that it is busy (its stream limit). It is flat, not doubled: a busy replica frees a
	// slot when one of its exchanges ends, which is about one store write away, and a restore that backs off for seconds loses every
	// slot to the publishers that keep asking. Zero means DefaultFetchRetry.Busy.
	Busy time.Duration
}

// DefaultFetchRetry waits up to 150s per record (the restore lanes allow 180s end to end).
var DefaultFetchRetry = FetchRetry{Initial: 200 * time.Millisecond, Max: 5 * time.Second, Total: 150 * time.Second, Busy: 100 * time.Millisecond}

func (p FetchRetry) busy() time.Duration {
	if p.Busy > 0 {
		return p.Busy
	}
	return DefaultFetchRetry.Busy
}

// replicaBusy: the last replica asked refused for a stream limit, which it says by name (StreamResetError with ErrPendingLimit or
// ErrPeerLimit). Any other failure, a bare reset included, keeps the doubling backoff.
func replicaBusy(err error) bool {
	return errors.Is(err, ErrPendingLimit) || errors.Is(err, ErrPeerLimit)
}

func (p FetchRetry) orDefault() FetchRetry {
	if p == (FetchRetry{}) {
		return DefaultFetchRetry
	}
	return p
}

// retryFetch runs attempt until it succeeds, reports a non-transient failure, or the total wait is
// spent. attempt reports transient=true only when a replica could not deliver (stream reset, limit,
// transport error, not-found); verification failures are not transient.
func (r *ArchiveRestore) retryFetch(ctx context.Context, what string, attempt func() (transient bool, err error)) error {
	policy := r.Retry.orDefault()
	started := time.Now()
	delay := policy.Initial
	for tries := 1; ; tries++ {
		transient, err := attempt()
		if err == nil {
			return nil
		}
		if !transient {
			// transientFetchError reports false once the context is done, so a restore cancelled or timed out during an attempt
			// arrives here carrying the replica's failure. The caller asked to stop, and must be able to tell that from a replica
			// that refused: keep both causes.
			if cause := ctx.Err(); cause != nil {
				return fmt.Errorf("%w: restore stopped while fetching %s: %w", cause, what, err)
			}
			return err
		}
		remaining := policy.Total - time.Since(started)
		if remaining <= 0 {
			return fmt.Errorf("%w: %s still unavailable from both replicas after %d attempts over %s (replicas saturated, refusing this node, or missing the record): %w",
				archive.ErrUnavailable, what, tries, policy.Total, err)
		}
		busy := replicaBusy(err)
		wait := min(delay, remaining)
		if busy {
			wait = min(policy.busy(), remaining)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		if !busy {
			delay = min(delay*2, policy.Max)
		}
	}
}

// unavailableBecause is archive.ErrUnavailable carrying the last replica failure, so that a final error still names the cause (for
// example archivewiring.ErrPeerNotAllowed when the replicas have not admitted this node yet) to errors.Is.
func unavailableBecause(last error) error {
	if last == nil {
		return archive.ErrUnavailable
	}
	return errors.Join(archive.ErrUnavailable, last)
}

// transientFetchError reports whether a failed replica fetch may succeed later.
func transientFetchError(ctx context.Context, err error) bool {
	return err != nil && ctx.Err() == nil && !errors.Is(err, archive.ErrInvalid)
}

func (r *ArchiveRestore) findTarget(ctx context.Context) ([32]byte, error) {
	if len(r.TipUC.InputRecord.BlockHash) == 32 {
		var hash [32]byte
		copy(hash[:], r.TipUC.InputRecord.BlockHash)
		return hash, nil
	}
	query := archive.RoundRequest{Context: r.Subject, Round: r.TipUC.InputRecord.RoundNumber}
	var found [32]byte
	err := r.retryFetch(ctx, "quiet-tip record", func() (bool, error) {
		transient := false
		var lastFetch error
		for _, id := range r.Replicas {
			q, rec, err := FetchLatest(ctx, r.Host, id, query, r.Limits)
			if err != nil {
				transient = transient || transientFetchError(ctx, err)
				lastFetch = err
				continue
			}
			result, _, _, err := r.checkRecord(q, rec)
			if err == nil && r.matchesTip(result) {
				found = q.BlockHash
				return false, nil
			}
		}
		return transient, unavailableBecause(lastFetch)
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return [32]byte{}, err
		}
		return [32]byte{}, fmt.Errorf("%w: neither replica supplied a certified record matching the quiet tip state: %w", ErrRestore, err)
	}
	return found, nil
}

func (r *ArchiveRestore) readRestoreRecord(q archive.Request, digest [32]byte, exact bool) (*archive.Record, error) {
	if exact {
		return r.Archive.GetExact(q, digest)
	}
	return r.Archive.Get(q)
}

func (r *ArchiveRestore) fetchChecked(ctx context.Context, hash [32]byte, resuming bool, want [32]byte) (q archive.Request, rec *archive.Record, uc *types.UnicityCertificate, header *gethtypes.Header, local bool, err error) {
	q = archive.Request{Context: r.Subject, BlockHash: hash}
	exact := want != ([32]byte{})
	if resuming {
		rec, err := r.readRestoreRecord(q, want, exact)
		if err == nil {
			uc, _, header, err := r.checkRecord(q, rec)
			if !errors.Is(err, configuredprogress.ErrBaseRounds) {
				return q, rec, uc, header, true, err
			}
			// retained by an earlier run that did not know the epoch's end yet: a source may have the block with other certificates
		} else if !errors.Is(err, archive.ErrUnavailable) {
			return archive.Request{}, nil, nil, nil, false, err
		}
	}
	if exact {
		rec, err := r.fetchRestoreManifest(ctx, q, want)
		if err != nil {
			return q, nil, nil, nil, false, fmt.Errorf("checkpointed representation %x is unavailable: %w", want, err)
		}
		uc, _, header, err := r.checkRecord(q, rec)
		return q, rec, uc, header, false, err
	}
	err = r.retryFetch(ctx, fmt.Sprintf("archive record %x", hash), func() (bool, error) {
		var transient bool
		q, rec, uc, _, header, transient, err = r.fetchCheckedOnce(ctx, hash)
		return transient, err
	})
	if err != nil {
		return archive.Request{}, nil, nil, nil, false, err
	}
	return q, rec, uc, header, false, nil
}

// retainRestoredPrefix retrieves the exact record again after the manifest
// walk authenticated it. Holding only the digests keeps memory bounded by the
// same batch size as fresh replay.
func (r *ArchiveRestore) retainRestoredPrefix(ctx context.Context, item restoredBlock) error {
	rec, err := r.fetchRestoreManifest(ctx, item.q, item.manifest)
	if err != nil {
		return err
	}
	return putExact(r.Archive, item.q, rec)
}

func (r *ArchiveRestore) fetchRestoreManifest(ctx context.Context, q archive.Request, digest [32]byte) (*archive.Record, error) {
	var record *archive.Record
	err := r.retryFetch(ctx, fmt.Sprintf("verified archive record %x", q.BlockHash), func() (bool, error) {
		var transient bool
		var lastErr error
		for _, id := range r.Replicas {
			rec, err := FetchExact(ctx, r.Host, id, q, digest, r.Limits)
			if err == nil {
				record = rec
				return false, nil
			}
			transient = transient || transientFetchError(ctx, err)
			lastErr = err
		}
		return transient, unavailableBecause(lastErr)
	})
	return record, err
}

func (r *ArchiveRestore) fetchCheckedOnce(ctx context.Context, hash [32]byte) (archive.Request, *archive.Record, *types.UnicityCertificate, *certification.TechnicalRecord, *gethtypes.Header, bool, error) {
	q := archive.Request{Context: r.Subject, BlockHash: hash}
	transient := false
	var lastFetch error
	for _, id := range r.Replicas {
		rec, err := Fetch(ctx, r.Host, id, q, r.Limits)
		if err != nil {
			transient = transient || transientFetchError(ctx, err)
			lastFetch = err
			continue
		}
		enriched := !archive.HasReceiptList(rec)
		if enriched {
			source, ok := r.Adapter.(ReceiptSource)
			if !ok {
				continue
			}
			envelopes, captureErr := source.GetBlockReceipts(ctx, q.BlockHash)
			if captureErr != nil {
				continue
			}
			rec, captureErr = WithReceiptList(rec, envelopes)
			if captureErr != nil {
				continue
			}
		}
		uc, tr, header, err := r.checkRecord(q, rec)
		if err != nil {
			if errors.Is(err, configuredprogress.ErrBaseRounds) {
				lastFetch = err // another source may hold the block with other certificates; if none does, this is the reason
			}
			continue
		}
		// A base or a seatless replay retains the completed record locally. Pruning still needs independent read-backs.
		if enriched && r.Base == nil && canPublish(r.Host) {
			// Backfill publishes to both independent copies and requires complete
			// read-backs before the record can serve as pruning coverage. Only a
			// checked record gets here: a write on a replica cannot be undone.
			complete := true
			for _, replica := range r.Replicas {
				if putErr := PutAndReadBack(ctx, r.Host, replica, q, rec, r.Limits); putErr != nil {
					if errors.Is(putErr, ErrArchiveReadOnly) {
						break // the seat was lost during backfill: continue with only the local copy
					}
					transient = transient || transientFetchError(ctx, putErr)
					lastFetch = putErr
					complete = false
					break
				}
			}
			if !complete {
				continue
			}
		}
		return q, rec, uc, tr, header, false, nil
	}
	return archive.Request{}, nil, nil, nil, nil, transient, unavailableBecause(lastFetch)
}

func (r *ArchiveRestore) checkRecord(q archive.Request, rec *archive.Record) (*types.UnicityCertificate, *certification.TechnicalRecord, *gethtypes.Header, error) {
	original, _, result, tr, err := decodeRestorePairs(rec)
	if err != nil || result.GetRootEpoch() > r.TipUC.GetRootEpoch() {
		return nil, nil, nil, ErrRestore
	}
	if r.Base != nil { // before the record can be retained
		if err := configuredprogress.CheckBaseRounds(r.Base.Ordinary, original, result, r.TipUC); err != nil {
			return nil, nil, nil, err
		}
	}
	var header gethtypes.Header
	if rlp.DecodeBytes(rec.Header, &header) != nil || header.Number == nil {
		return nil, nil, nil, archive.ErrInvalid
	}
	fr := frontier.Record{Height: header.Number.Uint64(), Epoch: result.GetRootEpoch(), Round: result.GetRootRoundNumber(), StateRoot: [32]byte(header.Root), Subject: q}
	if err := (CertifiedBinding{Context: r.Context, Subject: r.Subject}).VerifyCertified(fr, rec); err != nil {
		return nil, nil, nil, err
	}
	return result, tr, &header, nil
}

func (r *ArchiveRestore) recordTip(ctx context.Context, firstUC *types.UnicityCertificate, firstTR *certification.TechnicalRecord, resultUC *types.UnicityCertificate, resultTR *certification.TechnicalRecord, candidate configuredprogress.JournalCandidate, item restoredBlock, checkpoint configuredprogress.RestoreCheckpoint) error {
	if firstUC == nil || firstTR == nil || resultUC == nil || resultTR == nil {
		return ErrRestore
	}
	anchor := configuredprogress.RestoreAnchor{Height: item.height, Hash: item.q.BlockHash, StateRoot: item.state, RootRound: resultUC.GetRootRoundNumber()}
	if checkpoint.CrossEpoch() {
		return r.Journal.InstallCrossEpochReplayedTip(ctx, r.Context, r.JournalLimits, candidate, resultUC, resultTR, r.TipUC, r.TipTR, anchor, checkpoint)
	}
	return r.Journal.InstallSameEpochReplayedTip(ctx, r.Context, r.JournalLimits, candidate, resultUC, resultTR, r.TipUC, r.TipTR, anchor, checkpoint, firstUC, firstTR)
}

// restoreError is an ErrRestore refusal that also carries the executor's cause, so a caller can tell a stopped context
// (context.Canceled, context.DeadlineExceeded) or any typed executor failure from a refusal of the restored state. The
// message text is the ErrRestore text followed by the formatted detail, exactly as the former "%w: ...: %v" refusals read.
type restoreError struct {
	msg   string
	cause error
}

func (e *restoreError) Error() string { return e.msg }

func (e *restoreError) Unwrap() []error {
	if e.cause == nil {
		return []error{ErrRestore}
	}
	return []error{ErrRestore, e.cause}
}

// restoreCause builds an ErrRestore refusal whose message is unchanged by the executor cause being wrapped. cause may be
// nil, when the refusal is a value mismatch rather than an executor failure.
func restoreCause(cause error, format string, args ...any) error {
	return &restoreError{msg: fmt.Sprintf("%v: "+format, append([]any{ErrRestore}, args...)...), cause: cause}
}
