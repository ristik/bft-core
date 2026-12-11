package consensus

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// SuffixSource serves the duty replay inputs of a root position range: every certified EVM observation a root that committed that range
// derived, in commit order and with repeats, as the archive's own object (storage.ReplayInputs). The object is the one
// `POST /api/v1/checkpoint/observations` answers with, so a source is the export a checkpoint archive already consumes, and its observations
// are judged here the way the import judges them: each one against the shard certificate it carries, under the authenticated entry of the
// epoch that issued it.
type SuffixSource interface {
	// SuffixObservations returns the observations of the inclusive range (fromEpoch, fromRound)..(toEpoch, toRound). A source that cannot
	// answer the whole range answers nothing: a shortened set would leave a hole the observer would read as history. The context bounds the
	// request: it is cancelled when the attempt is abandoned, so a source that stops answering cannot hold a worker.
	SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error)
}

// SetSuffixSources installs the sources a checkpoint follower reconstructs the rounds a QC jump passed over from. Off by default: a follower
// without sources behaves as before - it installs the head it was carried to, and the gap stays reported and unfilled.
func (x *ConsensusManager) SetSuffixSources(sources ...SuffixSource) {
	x.backfillMu.Lock()
	x.backfillSources = slices.Clone(sources)
	x.backfillMu.Unlock()
}

// backfillErr reports the local outcome of the last reconstruction attempt: empty when the follower has not tried or the last attempt
// staged every round.
func (x *ConsensusManager) backfillAttempt() string {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	return x.backfillErr
}

func (x *ConsensusManager) setBackfillAttempt(detail string) {
	x.backfillMu.Lock()
	x.backfillErr = detail
	x.backfillMu.Unlock()
}

func (x *ConsensusManager) suffixSources() []SuffixSource {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	return slices.Clone(x.backfillSources)
}

// suffixRange is the round range a jump left unexecuted: from the round after the last block this root executed to the head a peer's commit
// QC installed, and the epochs those positions belong to (for the export's own bounds).
type suffixRange struct {
	fromEpoch, from, toEpoch, to uint64
}

func (r suffixRange) String() string {
	return fmt.Sprintf("(%d,%d)..(%d,%d)", r.fromEpoch, r.from, r.toEpoch, r.to)
}

// suffixOwed names the rounds this install still owes the observer: the range the reconstruction has not covered, or the whole gap when no
// reconstruction continues it. The decision itself is storage.OwedReplay; what is left here is reading the store and resolving the epoch a
// gap recorded before it named one starts at.
func (x *ConsensusManager) suffixOwed(belowEpoch, below uint64, head *abdrc.CommittedBlock) (suffixRange, bool, error) {
	if head == nil || head.Block == nil {
		return suffixRange{}, false, nil
	}
	store := x.blockStore()
	replay, err := store.SuffixReplay()
	if err != nil {
		return suffixRange{}, false, err
	}
	gap := store.CheckpointReplayGap()
	if gap != nil && gap.BelowEpoch == 0 {
		// A gap recorded before it named the epoch of the round it starts after: its range cannot be named, so nothing is owed and the store is
		// reported as needing a re-import rather than reconstructed from a guess. The observer is not held back on such a store either
		// (observationReachTx), so its duty is the only thing that says the history is short.
		x.setBackfillAttempt(fmt.Sprintf("the rounds [%d,%d] were reached over unexecuted blocks, and the epoch of round %d was not recorded "+
			"with them: restore this home from an import or a peer's state to reconstruct them", gap.Below+1, gap.Round, gap.Below))
		return suffixRange{}, false, nil
	}
	rng, owed := storage.OwedReplay(replay, gap, gap.BelowEpoch, belowEpoch, below, head.Block.Epoch, head.Block.Round)
	if !owed {
		return suffixRange{}, false, nil
	}
	return suffixRange{fromEpoch: rng.BelowEpoch, from: rng.Below + 1, toEpoch: rng.ToEpoch, to: rng.To}, true, nil
}

// How often a reconstruction that failed is tried again: it is retried from the first round it owes on the next install, backing off so an
// unreachable source costs one attempt per interval instead of one per install, and never more than backfillRetryMax apart so a source that
// comes back is used promptly. The state is per process; a restart starts the backoff over, which is what an operator restarting a root wants.
const (
	backfillRetryBase = 1 * time.Second
	backfillRetryMax  = 30 * time.Second
)

// backfillFailed records a failed attempt and the next time one may run: exponential from backfillRetryBase, capped at backfillRetryMax.
func (x *ConsensusManager) backfillFailed(now time.Time) {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	x.backfillTries++
	wait := backfillRetryBase << min(x.backfillTries-1, 5)
	x.backfillNext = now.Add(min(wait, backfillRetryMax))
}

// backfillStaged records an attempt that staged its range: the next install owes only what lies above it, so the backoff resets.
func (x *ConsensusManager) backfillStaged() {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	x.backfillTries, x.backfillNext = 0, time.Time{}
}

// backfillItem is one install's reconstruction, everything the worker needs and nothing it has to look up again: the range the jump left
// unexecuted, the head that range has to end in, and the shard its certificates are judged under. It is computed on the commit path, where
// the head is in hand and nothing touches the network, and carried out by the worker.
type backfillItem struct {
	rng    suffixRange
	want   storage.ObservationInput
	target storage.ObservationProofTarget
}

// backfillChunk is how many rounds one export may cover. It is the replay's own bound (storage.MaxReplayInputs): the export refuses more, so
// a deeper gap is reconstructed in chunks, each staged in order with the record advanced to its end. A var so a test can page a small gap.
var backfillChunk = uint64(storage.MaxReplayInputs)

// backfillAttemptTimeout bounds one reconstruction attempt as a whole, sources and chunks together.
const backfillAttemptTimeout = 5 * time.Minute

// errNoSuffixSource is the refusal of an attempt with nothing configured to ask.
var errNoSuffixSource = errors.New("no suffix source is configured")

// requestBackfill names the range this install still owes and hands it to the worker. Nothing here touches the network: the range comes from
// the store's own positions, the head's anchor from the message being installed, and the commit path returns to the install. A voting node
// is never slowed by a source that is slow, black-holed or answering with a backlog, and a failed reconstruction cannot abort a recovery.
func (x *ConsensusManager) requestBackfill(ctx context.Context, belowEpoch, below uint64, head *abdrc.CommittedBlock) {
	if !x.IsCheckpointFollower() {
		return
	}
	rng, owed, err := x.suffixOwed(belowEpoch, below, head)
	if err != nil {
		x.log.WarnContext(context.Background(), "the rounds this commit QC carried the follower over are not reconstructed", "error", err)
		return
	}
	if !owed {
		return
	}
	item, err := x.backfillItem(rng, head)
	if err != nil {
		x.failBackfill(fmt.Sprintf("rounds [%d,%d] were reached over unexecuted blocks: %v", rng.from, rng.to, err), err)
		return
	}
	x.backfillMu.Lock()
	// The newest install's range wins: it starts where the record ends, so it is what an older item would have staged and more. The worker
	// runs under the context of the consensus context that named the work, so shutting that context down ends it.
	x.backfillWork, x.backfillCtx = &item, ctx
	start := !x.backfillRunning
	x.backfillRunning = start
	x.backfillMu.Unlock()
	if start {
		go x.runBackfill(ctx)
	}
}

// backfillItem resolves the head's anchor and the proof target the worker judges under.
func (x *ConsensusManager) backfillItem(rng suffixRange, head *abdrc.CommittedBlock) (backfillItem, error) {
	store := x.blockStore()
	key, ok := store.ObservedShard()
	if !ok {
		return backfillItem{}, errors.New("the store designates no observed shard: a jump's rounds cannot be reconstructed")
	}
	shard, want, err := suffixHeadShard(head, key)
	if err != nil {
		return backfillItem{}, err
	}
	target, err := x.suffixProofTarget(shard)
	if err != nil {
		return backfillItem{}, err
	}
	return backfillItem{rng: rng, want: want, target: target}, nil
}

// runBackfill is the single worker: it takes the newest item, reconstructs it, and retries what it still owes on the backoff until it succeeds
// or its context ends. It retries on its own instead of waiting for another install to ask again - a follower that receives no further state
// response would otherwise stay pending for as long as the chain is quiet, and a range a source refused once is owed just the same. The worker
// runs under the consensus context that named the work, so shutting it down ends the worker too.
func (x *ConsensusManager) runBackfill(ctx context.Context) {
	for {
		x.backfillMu.Lock()
		item := x.backfillWork
		x.backfillWork = nil
		if item == nil {
			x.backfillRunning = false
			x.backfillMu.Unlock()
			return
		}
		x.backfillMu.Unlock()
		if wait := x.backfillWait(time.Now()); wait > 0 {
			select {
			case <-ctx.Done():
				x.abandonBackfill(item)
				return
			case <-time.After(wait):
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, backfillAttemptTimeout)
		err := x.stageBackfill(attemptCtx, *item)
		cancel()
		if ctx.Err() != nil {
			x.abandonBackfill(item)
			return
		}
		if err == nil {
			x.setBackfillAttempt("")
			x.backfillStaged()
			continue
		}
		x.failBackfill(fmt.Sprintf("rounds [%d,%d] were reached over unexecuted blocks and no suffix source could reconstruct them: %v",
			item.rng.from, item.rng.to, err), err)
		// The range is still owed: keep it for the retry, unless a newer install already named the work to do.
		x.backfillMu.Lock()
		if x.backfillWork == nil {
			x.backfillWork = item
		}
		x.backfillMu.Unlock()
	}
}

// abandonBackfill leaves the work for the next install that names it and marks the worker gone, so the next signal starts a new one.
func (x *ConsensusManager) abandonBackfill(item *backfillItem) {
	x.backfillMu.Lock()
	if x.backfillWork == nil {
		x.backfillWork = item
	}
	x.backfillRunning = false
	x.backfillMu.Unlock()
}

// backfillWait is how long the worker has to wait before the next attempt is due.
func (x *ConsensusManager) backfillWait(now time.Time) time.Duration {
	x.backfillMu.Lock()
	defer x.backfillMu.Unlock()
	if x.backfillNext.IsZero() {
		return 0
	}
	if wait := x.backfillNext.Sub(now); wait > 0 {
		return wait
	}
	return 0
}

// stageBackfill reconstructs one item's range from the first source that can prove it, in chunks of at most backfillChunk rounds, each staged
// in order with the record advanced to its end. A source that refuses a chunk is skipped for the rest of the attempt; a chunk that does not
// reach the head is not anchored to it (the anchor is the head's own certified shard state, and only the last chunk ends there). A range deeper
// than one attempt's time is continued where the record ends, by this worker or the next install, whichever comes first.
func (x *ConsensusManager) stageBackfill(ctx context.Context, item backfillItem) error {
	sources := x.suffixSources()
	if len(sources) == 0 {
		return errNoSuffixSource
	}
	var failures []string
	for _, source := range sources {
		if err := x.stageFromSource(ctx, source, item); err != nil {
			failures = append(failures, fmt.Sprintf("%s: %v", sourceName(source), err))
			continue
		}
		return nil
	}
	return fmt.Errorf("%v", failures)
}

// stageFromSource stages one item's chunks from one source until it reaches the head.
func (x *ConsensusManager) stageFromSource(ctx context.Context, source SuffixSource, item backfillItem) error {
	for {
		// The store is read again per chunk: an install replaces it, and both the record the range continues from and the position it may be
		// staged up to belong to the store that is current now.
		store := x.blockStore()
		rng, atHead, more := item.chunk(store)
		if !more {
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		set, err := source.SuffixObservations(ctx, rng.fromEpoch, rng.from, rng.toEpoch, rng.to)
		if err != nil {
			return err
		}
		if err := x.judgeSuffixReplay(set, rng, item.want, item.target, atHead); err != nil {
			return err
		}
		// The range may only be staged up to the position this root has committed: it is named for the head an install carries, and the worker
		// runs beside that install, so a head this root has not reached (yet, or at all) would stage rounds above its own position and let the
		// observer consume them. The next install - or the next attempt - names the range again.
		if epoch, round := store.CommittedPosition(); rng.toEpoch > epoch || (rng.toEpoch == epoch && rng.to > round) {
			return fmt.Errorf("%w: the range ends at (%d,%d), past the committed (%d,%d)", storage.ErrSuffixReplay,
				rng.toEpoch, rng.to, epoch, round)
		}
		staged, err := store.StageSuffixReplay(rng.fromEpoch, rng.from-1, rng.toEpoch, rng.to, set.Inputs)
		if err != nil {
			return fmt.Errorf("staging the replay: %w", err)
		}
		x.log.InfoContext(ctx, "reconstructed the rounds a peer's commit QC carried this root over",
			"from", rng.from, "to", rng.to, "observations", staged, "source", sourceName(source), "atHead", atHead)
		if atHead {
			return nil
		}
	}
}

// chunk names the next chunk of the item's range from what the store's record covers, whether it reaches the head, and whether there is one. It
// starts at the record's end where that lies inside the range, so a range continued after an attempt ran out of time picks up exactly where the
// staged chunks stopped. A range that spans epochs is served as one request: an epoch's first round is not known here, so a chunk boundary inside
// it cannot be named.
func (item backfillItem) chunk(store *storage.BlockStore) (suffixRange, bool, bool) {
	rng := item.rng
	if rng.fromEpoch != rng.toEpoch {
		if rec, err := store.SuffixReplay(); err == nil && rec != nil && rec.ToEpoch >= rng.toEpoch && rec.To >= rng.to {
			return suffixRange{}, false, false
		}
		return rng, true, true
	}
	from := rng.from
	if rec, err := store.SuffixReplay(); err == nil && rec != nil && rec.ToEpoch == rng.fromEpoch && rec.To >= from && rec.To < rng.to {
		from = rec.To + 1
	}
	if from > rng.to {
		return suffixRange{}, false, false
	}
	to := min(from+backfillChunk-1, rng.to)
	return suffixRange{fromEpoch: rng.fromEpoch, from: from, toEpoch: rng.toEpoch, to: to}, to == rng.to, true
}

// failBackfill reports a failed attempt and schedules the next one.
func (x *ConsensusManager) failBackfill(detail string, err error) {
	x.setBackfillAttempt(detail)
	x.backfillFailed(time.Now())
	x.log.WarnContext(context.Background(), "the rounds a peer's commit QC carried this root over are not reconstructed", "error", err)
}

// judgeSuffixReplay holds a source's set to the range it must cover and to the head this root installed: the set starts exactly at the round
// after the last block this root executed, ends exactly at the head, carries one observation per round in commit order, proves each of them
// with its shard certificate, and ends in the state the installed head certifies. Those bounds are what make the set a reconstruction of
// this root's observation history rather than a claim about it.
func (x *ConsensusManager) judgeSuffixReplay(set storage.ReplayInputs, rng suffixRange, head storage.ObservationInput,
	target storage.ObservationProofTarget, atHead bool,
) error {
	if err := set.Validate(); err != nil {
		return err
	}
	first, last := set.Inputs[0], set.Inputs[len(set.Inputs)-1]
	if first.RootEpoch != rng.fromEpoch || first.RootRound != rng.from || last.RootEpoch != rng.toEpoch || last.RootRound != rng.to {
		return fmt.Errorf("%w: the set covers (%d,%d)..(%d,%d), the jump left (%d,%d)..(%d,%d) unexecuted", storage.ErrSuffixReplay,
			first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound, rng.fromEpoch, rng.from, rng.toEpoch, rng.to)
	}
	var certEpoch, certRound uint64
	for i, o := range set.Inputs {
		if o.Proof == nil || o.Proof.UC == nil || o.Proof.UC.UnicitySeal == nil {
			return fmt.Errorf("%w: observation (%d,%d) of block %x", storage.ErrObservationUnproven, o.RootEpoch, o.RootRound, o.BlockHash)
		}
		seal := o.Proof.UC.UnicitySeal
		entry, err := x.suffixEntry(seal.Epoch)
		if err != nil {
			return err
		}
		if err := storage.VerifyObservationProof(o, entry, target); err != nil {
			return err
		}
		if err := x.checkSuffixShardConf(o, target); err != nil {
			return err
		}
		// The certificates come in commit order too: one issued later than its successor's would let a round be proved by a certificate the
		// chain issued after it had already moved on.
		if i > 0 && (seal.Epoch < certEpoch || (seal.Epoch == certEpoch && seal.RootChainRoundNumber < certRound)) {
			return fmt.Errorf("%w: observation (%d,%d) carries a certificate of (%d,%d), after (%d,%d)", storage.ErrObservationProof,
				o.RootEpoch, o.RootRound, seal.Epoch, seal.RootChainRoundNumber, certEpoch, certRound)
		}
		certEpoch, certRound = seal.Epoch, seal.RootChainRoundNumber
		if i == 0 {
			continue
		}
		prev := set.Inputs[i-1]
		// The set's own order, as the import holds an archive's: root commit time never runs backwards, and a new block is a later shard round
		// than the one it replaced. A quiet shard repeats one block, whose repeats keep the same shard round.
		if o.RootUCTime < prev.RootUCTime {
			return fmt.Errorf("%w: (%d,%d) is observed at %d, after %d", storage.ErrSuffixReplay,
				o.RootEpoch, o.RootRound, o.RootUCTime, prev.RootUCTime)
		}
		if o.BlockHash != prev.BlockHash && o.ShardRound <= prev.ShardRound {
			return fmt.Errorf("%w: (%d,%d) names a new block at shard round %d, after %d", storage.ErrSuffixReplay,
				o.RootEpoch, o.RootRound, o.ShardRound, prev.ShardRound)
		}
	}
	// The end of the set is anchored by the head this root is about to install: an authenticated position whose certified shard state the
	// last observation has to be. A chunk below the head has no such anchor - it ends where the next chunk starts, and the certificates it
	// carries are the only claim it makes.
	if atHead && (last.BlockHash != head.BlockHash || last.StateRoot != head.StateRoot || last.ShardRound != head.ShardRound) {
		return fmt.Errorf("%w: the replay ends at block %x, the installed head certifies block %x", storage.ErrSuffixReplay,
			last.BlockHash, head.BlockHash)
	}
	return nil
}

// suffixProofTarget names the shard and the network a source's certificates are accepted under. The shard's identifier comes from the head's
// own shard state, which its commit QC authenticated; the configuration each certificate names is checked separately, against the
// configurations this root holds for that shard (checkSuffixShardConf), so a certificate issued under a configuration this root does not hold
// is refused rather than believed.
func (x *ConsensusManager) suffixProofTarget(si *abdrc.ShardInfo) (storage.ObservationProofTarget, error) {
	trust := x.trustBase.Load()
	if trust == nil {
		return storage.ObservationProofTarget{}, errors.New("no verified trust base: an observation's certificate cannot be judged")
	}
	return storage.ObservationProofTarget{Partition: si.Partition, Shard: si.Shard, Network: uint64(trust.GetNetworkID())}, nil
}

// checkSuffixShardConf refuses a certificate whose configuration is not one this root holds for the observed shard: an issue of the shard
// under rules the chain itself never applied is not evidence about it.
func (x *ConsensusManager) checkSuffixShardConf(o storage.ObservationInput, target storage.ObservationProofTarget) error {
	if x.orchestration == nil {
		return nil
	}
	conf, err := x.orchestration.ShardConfigByHash(target.Partition, target.Shard, o.Proof.UC.ShardConfHash, x.params.HashAlgorithm)
	if err != nil || conf == nil {
		return fmt.Errorf("%w: observation (%d,%d) names the shard configuration %x, which this root does not hold for that shard: %v",
			storage.ErrObservationProof, o.RootEpoch, o.RootRound, o.Proof.UC.ShardConfHash, err)
	}
	return nil
}

// suffixEntry is the authenticated trust-base entry of the epoch that issued an observation's certificate. It is the seal's own epoch, never
// the successor's: a quiet shard's certificate may have been issued several epochs before the round that repeated it.
func (x *ConsensusManager) suffixEntry(epoch uint64) (basetypes.RootTrustBase, error) {
	if x.utbStore == nil {
		return nil, fmt.Errorf("%w: this deployment holds no authenticated trust-base history", storage.ErrObservationUnproven)
	}
	entry, err := x.utbStore.Entry(epoch)
	if err != nil || entry == nil {
		return nil, fmt.Errorf("%w: the certificate's epoch %d is not an authenticated entry: %v", storage.ErrObservationUnproven, epoch, err)
	}
	return entry, nil
}

// suffixHeadShard is the head's own state of the observed shard, and the observation the replay's last round must be: the certified block the
// head's commit QC authenticated. A set that ends somewhere else cannot call the rest history.
func suffixHeadShard(head *abdrc.CommittedBlock, key basetypes.PartitionShardID) (*abdrc.ShardInfo, storage.ObservationInput, error) {
	out := storage.ObservationInput{}
	if head == nil || head.Block == nil {
		return nil, out, errors.New("the head is not a block")
	}
	for i := range head.ShardInfo {
		si := &head.ShardInfo[i]
		if si.Partition != key.PartitionID || si.Shard.Key() != key.ShardID {
			continue
		}
		if si.IR == nil || len(si.IR.BlockHash) != 32 || len(si.IR.Hash) != 32 {
			return nil, out, fmt.Errorf("the head carries no certified block of the observed shard %s - %s", key.PartitionID, key.ShardID)
		}
		out = storage.ObservationInput{RootEpoch: head.Block.Epoch, RootRound: head.Block.Round, ParentRound: head.Block.GetParentRound(),
			RootUCTime: head.Block.Timestamp, BlockHash: [32]byte(si.IR.BlockHash), StateRoot: [32]byte(si.IR.Hash), ShardRound: si.IR.RoundNumber}
		return si, out, nil
	}
	return nil, out, fmt.Errorf("the head names no state of the observed shard %s - %s", key.PartitionID, key.ShardID)
}

// sourceName names a source in a report without trusting it to have a name.
func sourceName(source SuffixSource) string {
	if named, ok := source.(interface{ Name() string }); ok {
		if name := named.Name(); name != "" {
			return name
		}
	}
	return fmt.Sprintf("%T", source)
}
