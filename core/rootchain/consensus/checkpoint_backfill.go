package consensus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// SuffixSource serves the duty replay inputs of a root position range: every certified EVM observation a root that committed that range
// derived, in commit order and with repeats, as the archive's own object (storage.ReplayInputs). The object is the one
// `POST /api/v1/checkpoint/observations` answers with, so a source is the export a checkpoint archive already consumes, and its observations
// are judged here the way the import judges them: each one's position by its own root block's certificate, its shard state by the path to
// that block's unicity tree root, and the set as a whole as the committed chain between authenticated ends (storage.JudgeReplayRange).
type SuffixSource interface {
	// SuffixObservations returns the observations of the inclusive range (fromEpoch, fromRound)..(toEpoch, toRound). A source that cannot
	// answer the whole range answers nothing: a shortened set would leave a hole the observer would read as history. The context bounds the
	// request: it is cancelled when the attempt is abandoned, so a source that stops answering cannot hold a worker.
	SuffixObservations(ctx context.Context, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error)
}

// SetSuffixSources installs the sources a checkpoint follower reconstructs the rounds a QC jump passed over from. Off by default: a follower
// without sources behaves as before - it installs the head it was carried to, and the gap stays reported and unfilled.
//
// Sources set anew are tried at the next install: the backoff a failed attempt left (no source, or one that refused) is about the sources
// it asked, not these.
func (x *ConsensusManager) SetSuffixSources(sources ...SuffixSource) {
	x.backfillMu.Lock()
	x.backfillSources = slices.Clone(sources)
	x.backfillTries, x.backfillNext = 0, time.Time{}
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

// SetSuffixPeers installs the other roots as sources. peers is called for every attempt and for the status: the committee changes while this
// root is away. They are asked after the sources of SetSuffixSources.
func (x *ConsensusManager) SetSuffixPeers(peers func() []SuffixSource) {
	x.backfillMu.Lock()
	x.backfillPeers = peers
	x.backfillTries, x.backfillNext = 0, time.Time{}
	x.backfillMu.Unlock()
}

func (x *ConsensusManager) suffixSources() (peers, configured []SuffixSource) {
	x.backfillMu.Lock()
	list, configured := x.backfillPeers, slices.Clone(x.backfillSources)
	x.backfillMu.Unlock()
	if list != nil {
		peers = list()
	}
	return peers, configured
}

// SuffixSourcesStatus is where a checkpoint follower can get the rounds it missed.
type SuffixSourcesStatus struct {
	// Roots are the other roots this one would ask now, Connected those it has a connection to.
	Roots     int `json:"roots"`
	Connected int `json:"connected"`
	// Configured are the addresses the operator gave in addition.
	Configured int `json:"configured"`
	// Problem says that there is nothing to ask at the moment.
	Problem string `json:"problem,omitempty"`
}

func (x *ConsensusManager) suffixSourcesStatus() *SuffixSourcesStatus {
	if !x.IsCheckpointFollower() {
		return nil
	}
	peers, configured := x.suffixSources()
	out := &SuffixSourcesStatus{Configured: len(configured)}
	for _, p := range peers {
		if r, ok := p.(interface{ IsRoot() bool }); ok && !r.IsRoot() {
			continue // a bootstrap peer that is asked in case it is a root
		}
		out.Roots++
		if c, ok := p.(interface{ Connected() bool }); ok && c.Connected() {
			out.Connected++
		}
	}
	if out.Connected == 0 && out.Configured == 0 {
		out.Problem = "no other root is connected: rounds this root misses cannot be reconstructed"
	}
	return out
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
	// No gap is the common case of a recovery that installs the round right above this root's own (an adjacent install, as a custody root's
	// first catch-up often is): nothing was passed over, and OwedReplay owes nothing unless the install itself jumped.
	gap := store.CheckpointReplayGap()
	var gapEpoch uint64
	if gap != nil {
		gapEpoch = gap.BelowEpoch
	}
	if gap != nil && gap.BelowEpoch == 0 {
		// A gap recorded before it named the epoch of the round it starts after: its range cannot be named, so nothing is owed and the store is
		// reported as needing a re-import rather than reconstructed from a guess. The observer is not held back on such a store either
		// (observationReachTx), so its duty is the only thing that says the history is short.
		x.setBackfillAttempt(fmt.Sprintf("the rounds [%d,%d] were reached over unexecuted blocks, and the epoch of round %d was not recorded "+
			"with them: restore this home from an import or a peer's state to reconstruct them", gap.Below+1, gap.Round, gap.Below))
		return suffixRange{}, false, nil
	}
	rng, owed := storage.OwedReplay(replay, gap, gapEpoch, belowEpoch, below, head.Block.Epoch, head.Block.Round)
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
	// crossings are the epoch switches the range crosses, one per old epoch from rng.fromEpoch up to rng.toEpoch-1, in order: each old epoch's
	// sealed snapshot S_e and the next epoch's anchor, from the follower's own verified activation.
	crossings []suffixCrossing
	// size is how many rounds one export may cover for this committee: every observation carries its root block's QC, one signature per
	// signer, and a set has a byte bound (storage.ReplayChunkFor).
	size uint64
}

// suffixCrossing is one epoch switch a reconstruction crosses, as the follower's verified history authenticates it: the old epoch's sealed
// snapshot (the committed block of the handoff's commit seal, whose root the activation proved) and the anchor the next epoch's tree is
// rooted at (its start - 1). The old epoch's run ends exactly at sealed, the next epoch's run starts at the anchor's child, and what the old
// epoch committed after sealed is its outgoing tail: empty handoff-suffix blocks that repeat the sealed snapshot's shard state. The two
// rounds are of different epochs and are not ordered: the seal can come at or after the anchor's round (the 2-chain that seals H can lag
// its fixed activation by any number of suffix rounds), and then the two epochs' round numbers overlap.
type suffixCrossing struct {
	epoch  uint64 // the old epoch
	sealed uint64 // its sealed snapshot's round, S_e
	root   []byte // the sealed snapshot's root, which the certificate of the observation at S_e has to certify
	anchor uint64 // the next epoch's anchor slot, Start(e+1)-1
}

// errCrossingUnverified is the refusal of a range that crosses into an epoch whose activation this root has not verified: the old epoch's end
// is not authenticated, so nothing of the range is reconstructed and the duty stays backfilling until the activation is held.
var errCrossingUnverified = errors.New("the activation of an epoch the range crosses into is not verified here")

// suffixCrossings resolves every epoch switch the range crosses from the follower's verified activations. It refuses, rather than guesses,
// when one of them is not held: a range whose old epoch end is not authenticated stays owed.
func (x *ConsensusManager) suffixCrossings(rng suffixRange) ([]suffixCrossing, error) {
	if rng.toEpoch < rng.fromEpoch {
		return nil, fmt.Errorf("%w: the range %s runs backwards", storage.ErrSuffixReplay, rng)
	}
	lookup := x.q3Activated
	x.backfillMu.Lock()
	if x.backfillActivation != nil {
		lookup = x.backfillActivation
	}
	x.backfillMu.Unlock()
	var out []suffixCrossing
	for e := rng.fromEpoch; e < rng.toEpoch; e++ {
		entry, ok := lookup(e + 1)
		if !ok {
			return nil, fmt.Errorf("%w: epoch %d", errCrossingUnverified, e+1)
		}
		v, g, ok := entry.Handoff()
		// The start is not ordered against the seal: H fixes the activation round when it is ordered, and the 2-chain that seals it can come
		// any number of suffix rounds later, so the old epoch's sealed end can lie at or past the new epoch's anchor. Positions are (epoch,
		// round) pairs, and the crossing does not need the two epochs' rounds to be ordered.
		if !ok || v.Epoch != e || g.Epoch != e+1 || entry.Epoch() != e+1 || g.Start != entry.Start() || v.CommitSealRound == 0 ||
			g.Start == 0 || len(v.Root) == 0 {
			return nil, fmt.Errorf("%w: the verified activation of epoch %d names no sealed end of epoch %d", errCrossingUnverified, e+1, e)
		}
		out = append(out, suffixCrossing{epoch: e, sealed: v.CommitSealRound, root: slices.Clone(v.Root), anchor: g.Start - 1})
	}
	return out, nil
}

// q3Activated is the verified history's activation of an epoch, when this root holds the history.
func (x *ConsensusManager) q3Activated(epoch uint64) (q3format.Entry, bool) {
	if x.q3 == nil {
		return q3format.Entry{}, false
	}
	return x.q3.Activated(epoch)
}

// setBackfillActivation replaces the activation lookup of the reconstruction (a test's withheld activation); nil restores the verified history.
func (x *ConsensusManager) setBackfillActivation(f func(epoch uint64) (q3format.Entry, bool)) {
	x.backfillMu.Lock()
	x.backfillActivation = f
	x.backfillTries, x.backfillNext = 0, time.Time{}
	x.backfillMu.Unlock()
}

// backfillChunk is how many rounds one export may cover. It is the replay's own bound (storage.MaxReplayInputs): the export refuses more, so
// a deeper gap is reconstructed in chunks, each staged in order with the record advanced to its end. A var so a test can page a small gap.
var backfillChunk = uint64(storage.MaxReplayInputs)

// backfillAttemptTimeout bounds one reconstruction attempt as a whole, sources and chunks together.
const backfillAttemptTimeout = 5 * time.Minute

var (
	// errNoSuffixSource is the refusal of an attempt with nothing to ask.
	errNoSuffixSource = errors.New("there is no root to ask for the missed rounds")
	// ErrSuffixSourceUnreachable is a source that could not be asked at all.
	ErrSuffixSourceUnreachable = errors.New("not reachable")
)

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
	if err == nil {
		item.crossings, err = x.suffixCrossings(rng)
	}
	if err != nil {
		x.failBackfill(fmt.Sprintf("the positions %s were reached over unexecuted blocks: %v", rng, err), err)
		return
	}
	x.startBackfill(ctx, item)
}

// startBackfill hands an item to the worker, starting it when none runs. The newest item wins: it starts where the record ends, so it is what
// an older item would have staged and more.
//
// The worker runs under Run's context (backfillCtx), not the consensus context that named the work: that one ends at every in-process epoch
// switch, and a worker cancelled there would leave its item behind until some later install named it again - a duty stalled by the switch.
// Nothing the worker reads belongs to one epoch's context: the range, its anchor and its crossings are fixed when the item is named, the
// certificates are judged against the durable, epoch-keyed trust base, and the store is read per chunk. Stopping the process ends it. Without
// Run (a test that drives the manager directly) the naming context is used.
func (x *ConsensusManager) startBackfill(ctx context.Context, item backfillItem) {
	x.backfillMu.Lock()
	x.backfillWork = &item
	if x.backfillCtx != nil {
		ctx = x.backfillCtx
	}
	// One worker per store: two would each record their own pending run over the other's and stage the same chunks forever.
	start := !x.backfillRunning
	x.backfillRunning = true
	x.backfillMu.Unlock()
	if start {
		go x.runBackfill(ctx)
	}
}

// continueBackfill names the rounds this store still owes when no install does, and hands them to the worker unless it already runs: a
// checkpoint-started root that votes commits round after round by consensus, and the rounds owed past the gated queue's window, or a gap
// left by a jump before a restart, or the rounds an epoch anchor install passed over, would otherwise wait for an install that may never come.
// It is called after every commit and when a context starts; the store read is all it costs while nothing is owed.
func (x *ConsensusManager) continueBackfill(ctx context.Context) {
	if !x.IsCheckpointFollower() {
		return
	}
	x.backfillMu.Lock()
	running, left := x.backfillRunning, x.backfillWork
	x.backfillMu.Unlock()
	if running {
		return
	}
	if left != nil {
		// work a worker left behind when its context ended: it is still owed, and the worker that takes it waits out the backoff itself
		x.startBackfill(ctx, *left)
		return
	}
	item, owed, err := x.owedBackfill()
	if err != nil {
		if x.backfillWait(time.Now()) == 0 {
			x.failBackfill(fmt.Sprintf("the rounds this root owes up to its recorded gap's head are not reconstructed: %v", err), err)
		}
		return
	}
	// The worker waits out the backoff itself: a store that owes rounds gets a worker now, even if no commit or install follows (a follower
	// that switched epochs by an anchor install and receives nothing else must not wait for one).
	if owed {
		x.startBackfill(ctx, item)
	}
}

// owedBackfill is the item for the rounds this store owes as the store alone records them: from where the reconstruction ends (or the gap's
// start) to the gap's top, judged against the observation this store committed there (storage.ReplayGapHead). That anchor is this root's own
// committed state, as authoritative for the range's end as an installed head's commit QC; without one nothing is named here, and the range
// waits for an install that brings its own.
func (x *ConsensusManager) owedBackfill() (backfillItem, bool, error) {
	store := x.blockStore()
	head, err := store.ReplayGapHead()
	if err != nil || head == nil {
		return backfillItem{}, false, err
	}
	gap := store.CheckpointReplayGap()
	if gap == nil || gap.BelowEpoch == 0 {
		return backfillItem{}, false, nil
	}
	replay, err := store.SuffixReplay()
	if err != nil {
		return backfillItem{}, false, err
	}
	owed, ok := storage.OwedReplay(replay, gap, gap.BelowEpoch, gap.BelowEpoch, gap.Below, head.RootEpoch, head.RootRound)
	if !ok {
		return backfillItem{}, false, nil
	}
	rng := suffixRange{fromEpoch: owed.BelowEpoch, from: owed.Below + 1, toEpoch: owed.ToEpoch, to: owed.To}
	partition, shard, ok := store.ObservedShardID()
	if !ok {
		return backfillItem{}, false, errors.New("the committed block names no state of the observed shard: the owed rounds cannot be judged")
	}
	trust := x.trustBase.Load()
	if trust == nil {
		return backfillItem{}, false, errors.New("no verified trust base: an observation's certificate cannot be judged")
	}
	want := *head
	want.Proof, want.QC = nil, nil
	item := backfillItem{rng: rng, want: want, size: uint64(storage.ReplayChunkFor(len(trust.RootNodes))),
		target: storage.ObservationProofTarget{Partition: partition, Shard: shard, Network: uint64(trust.GetNetworkID())}}
	if item.crossings, err = x.suffixCrossings(rng); err != nil {
		return backfillItem{}, false, err
	}
	return item, true, nil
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
	signers := 0
	if trust := x.trustBase.Load(); trust != nil {
		signers = len(trust.RootNodes)
	}
	return backfillItem{rng: rng, want: want, target: target, size: uint64(storage.ReplayChunkFor(signers))}, nil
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
			x.continueOwed(item)
			continue
		}
		x.failBackfill(fmt.Sprintf("the positions %s were reached over unexecuted blocks and no suffix source could reconstruct them: %v. "+
			"If the observations are no longer retained, restore from a verified checkpoint with the required duty inputs, or configure a source retaining that history",
			item.rng, err), err)
		// The range is still owed: keep it for the retry, unless a newer install already named the work to do.
		x.backfillMu.Lock()
		if x.backfillWork == nil {
			x.backfillWork = item
		}
		x.backfillMu.Unlock()
	}
}

// continueOwed names, after an item is staged and no newer one waits, what the store still owes: the rounds a voting root committed past the
// gated queue's window while the item was being fetched. Those are judged against the store's own anchor (owedBackfill). The backoff is
// reset only by progress: the same range named again after it was staged is a failure, and it keeps backing off, never cycling at the base
// interval.
func (x *ConsensusManager) continueOwed(done *backfillItem) {
	x.backfillMu.Lock()
	waiting := x.backfillWork != nil
	x.backfillMu.Unlock()
	if waiting {
		x.backfillStaged()
		return
	}
	next, owed, err := x.owedBackfill()
	switch {
	case err != nil:
		x.failBackfill(fmt.Sprintf("the rounds this root owes up to its recorded gap's head are not reconstructed: %v", err), err)
		return
	case !owed:
		x.backfillStaged()
		return
	case next.rng == done.rng:
		err = fmt.Errorf("%w: the range %s is owed after it was staged", storage.ErrSuffixReplay, next.rng)
		x.failBackfill(fmt.Sprintf("the positions %s were reached over unexecuted blocks: %v", next.rng, err), err)
	default:
		x.backfillStaged()
	}
	x.backfillMu.Lock()
	if x.backfillWork == nil {
		x.backfillWork = &next
	}
	x.backfillMu.Unlock()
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
	peers, configured := x.suffixSources()
	// the operator's addresses first: they are there for a case in which the roots do not help, and those can use up the attempt's time
	sources := append(configured, peers...)
	if len(sources) == 0 {
		return errNoSuffixSource
	}
	var failures failureList
	reached := false
	for _, source := range sources {
		err := x.stageFromSource(ctx, source, item)
		if err == nil {
			return nil
		}
		reached = reached || !errors.Is(err, ErrSuffixSourceUnreachable)
		failures = append(failures, fmt.Sprintf("%s: %v", sourceName(source), err))
	}
	if !reached {
		return fmt.Errorf("no source of the missed rounds is reachable: %v", failures)
	}
	return fmt.Errorf("%v", failures)
}

// failureList is what the sources of one attempt answered, the first few of them in full.
type failureList []string

func (f failureList) String() string {
	const full = 4
	if len(f) <= full {
		return fmt.Sprint([]string(f))
	}
	return fmt.Sprintf("%v and %d more", []string(f[:full]), len(f)-full)
}

// stageFromSource stages one item's chunks from one source until the range is covered. Each chunk is judged against an authenticated end
// before it is staged: the first against the installed head, and each one below it against the certified parent of the run above it. A run
// that does not reach the bottom of the range yet is staged but not reachable by the observer (storage: the pending run), so nothing it
// stages is consumed before the whole range is proved to be the committed chain.
func (x *ConsensusManager) stageFromSource(ctx context.Context, source SuffixSource, item backfillItem) error {
	discarded := 0
	for {
		// The store is read again per chunk: an install replaces it, and both the record the range continues from and the position it may be
		// staged up to belong to the store that is current now.
		store := x.blockStore()
		c, more, err := item.chunk(store)
		var unfit *unfitRunError
		if errors.As(err, &unfit) && discarded < 2 {
			// A recorded run the plan cannot continue from: dropping it costs only work, and the range is planned again without it.
			x.log.WarnContext(ctx, "dropping a reconstructed run the plan cannot continue from", "pending", unfit.pending, "error", err)
			if err := store.DiscardSuffixRun(unfit.pending); err != nil {
				return err
			}
			discarded++
			continue
		}
		if err != nil || !more {
			return err
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		set, err := source.SuffixObservations(ctx, c.epoch, c.from, c.epoch, c.end)
		if err != nil {
			return err
		}
		after, err := x.judgeSuffixReplay(set, c, item.want, item.target)
		if err != nil {
			return err
		}
		// the certificates of the passed-over rounds verified: this key's votes among them are judged as a live certificate's are, before the
		// range is staged and so before the duties it completes can open the voting gate. A judgment that did not complete stages nothing: the
		// range stays owed and the next attempt judges it again.
		qcs := make([]*drctypes.QuorumCert, 0, len(set.Inputs))
		for _, o := range set.Inputs {
			qcs = append(qcs, o.QC)
		}
		if err := x.noteOwnCarried("backfill", qcs); err != nil {
			return err
		}
		// The range may only be staged up to the position this root has committed: it is named for the head an install carries, and the worker
		// runs beside that install, so a head this root has not reached (yet, or at all) would stage rounds above its own position. The next
		// install - or the next attempt - names the range again.
		if epoch, round := store.CommittedPosition(); c.epoch > epoch || (c.epoch == epoch && c.end > round) {
			return fmt.Errorf("%w: the range ends at (%d,%d), past the committed (%d,%d)", storage.ErrSuffixReplay, c.epoch, c.end, epoch, round)
		}
		if err := ctx.Err(); err != nil {
			return err // a stopping process stages nothing more
		}
		staged, err := store.StageSuffixReplay(after.Epoch, after.Round, c.epoch, c.end, set.Inputs)
		if err != nil {
			return fmt.Errorf("staging the replay: %w", err)
		}
		x.log.InfoContext(ctx, "reconstructed the rounds a peer's commit QC carried this root over", "epoch", c.epoch, "afterEpoch", after.Epoch,
			"after", after.Round, "to", c.end, "observations", staged, "source", sourceName(source), "atHead", c.atHead, "sealed", c.sealed != nil)
	}
}

// suffixChunk is one export request of a reconstruction: the rounds [from, end] of one epoch. end is an authenticated committed position -
// the installed head, the sealed snapshot S_e of an old epoch the range crosses, or the certified parent of the lowest observation of a run
// already staged - and the chunk has to contain it. below, when set, is the round the chunk's first observation has to be the certified
// child of: the bottom of its epoch's part of the range, or the end of the run below it.
type suffixChunk struct {
	epoch, from, end uint64
	below            *uint64
	atHead           bool
	// sealed is the crossing whose sealed snapshot end is: the old epoch's run ends there exactly, certified by its own QC.
	sealed *suffixCrossing
	// base is the round the epoch's part of the range continues from: the range's start in its first epoch, the anchor in an entered one.
	// after is the position a run that reaches base is recorded after: the range's start, or the end of the old epoch's part (S_e, or the
	// range's start when that is at or past S_e). entering is the crossing into this epoch, nil in the range's first epoch.
	base     uint64
	after    storage.ObservationID
	entering *suffixCrossing
}

// suffixSpan is one epoch's part of a range: (after, (epoch, end)], continued from round base of the epoch.
type suffixSpan struct {
	epoch, base, end uint64
	after            storage.ObservationID
	atHead           bool
	sealed, entering *suffixCrossing
}

// suffixSpans splits a range into its epochs' parts. The first epoch's part starts after the range's start and ends at its sealed snapshot
// (or the head, when the range does not cross); an entered epoch's part starts at its anchor and is recorded after the part below it, so
// the parts chain into one run; the last ends at the head. A range that starts at or past its first epoch's sealed snapshot has nothing of
// that epoch to reconstruct: the next part continues from the range's start, and the rest of that epoch is its tail.
func suffixSpans(rng suffixRange, crossings []suffixCrossing) ([]suffixSpan, error) {
	if rng.from == 0 || rng.toEpoch < rng.fromEpoch || len(crossings) != int(rng.toEpoch-rng.fromEpoch) {
		return nil, fmt.Errorf("%w: the range %s and its %d crossings do not match", errCrossingUnverified, rng, len(crossings))
	}
	after := storage.ObservationID{Epoch: rng.fromEpoch, Round: rng.from - 1}
	base := rng.from - 1
	var entering *suffixCrossing
	var out []suffixSpan
	for e := rng.fromEpoch; e <= rng.toEpoch; e++ {
		span := suffixSpan{epoch: e, base: base, after: after, entering: entering, end: rng.to, atHead: e == rng.toEpoch}
		if !span.atHead {
			c := crossings[e-rng.fromEpoch]
			if c.epoch != e {
				return nil, fmt.Errorf("%w: the crossing out of epoch %d is not in order", errCrossingUnverified, e)
			}
			span.sealed, span.end = &c, c.sealed
			entering, base = &c, c.anchor
		}
		switch {
		case span.end > span.base:
			out = append(out, span)
			after = storage.ObservationID{Epoch: e, Round: span.end}
		case e == rng.fromEpoch && !span.atHead:
			// the range starts at or past the sealed snapshot: the next epoch's part continues from the range's start
		default:
			return nil, fmt.Errorf("%w: epoch %d's part of %s ends at round %d, at or before round %d it continues from", storage.ErrSuffixReplay,
				e, rng, span.end, span.base)
		}
	}
	return out, nil
}

// chunk names the next chunk of the item's range from what the store's record covers, and whether there is one. The range is reconstructed
// one epoch's part at a time, the lowest first, so the old epoch's sealed snapshot is staged (or already consumed) when the run that enters
// the next epoch from it is recorded. Within a part, a range deeper than one export is reconstructed from the part's authenticated end down,
// so that each chunk is judged against an end the chunk above it proved: a chunk that ended where a source chose would let it end on a
// certified block the chain never committed, and nothing below could tell.
func (item backfillItem) chunk(store *storage.BlockStore) (suffixChunk, bool, error) {
	var runs []storage.SuffixSegment
	rec, err := store.SuffixReplay()
	if err != nil {
		return suffixChunk{}, false, err
	}
	if rec != nil {
		runs = append(runs, storage.SuffixSegment{BelowEpoch: rec.BelowEpoch, Below: rec.Below, ToEpoch: rec.ToEpoch, To: rec.To})
		if rec.Pending != nil {
			runs = append(runs, *rec.Pending)
		}
	}
	size := backfillChunk
	if item.size > 0 {
		size = min(size, item.size)
	}
	return planSuffixChunk(item.rng, item.crossings, runs, size)
}

// planSuffixChunk is chunk's decision, from the range still owed, the crossings it spans and the runs the record holds. In the lowest epoch
// part the runs do not cover yet, the highest run inside the part is extended up to the part's end when that is within one chunk of it, and
// otherwise the next chunk ends at the part's end (a new run) or, once a run reaches the end, exactly at that run's start, which its first
// observation's certificate proved committed.
func planSuffixChunk(rng suffixRange, crossings []suffixCrossing, runs []storage.SuffixSegment, size uint64) (suffixChunk, bool, error) {
	spans, err := suffixSpans(rng, crossings)
	if err != nil {
		return suffixChunk{}, false, err
	}
	for _, span := range spans {
		c, more, err := planSpan(span, runs, size)
		if err != nil || more {
			return c, more, err
		}
	}
	return suffixChunk{}, false, nil
}

// unfitRunError is a recorded run a plan cannot continue from. The record is this root's own, so no reconstruction writes such a run; should
// one be there, the worker drops it (DiscardSuffixRun) and plans again, so that no recorded state blocks the range for good.
type unfitRunError struct {
	pending bool
	err     error
}

func (e *unfitRunError) Error() string { return e.err.Error() }
func (e *unfitRunError) Unwrap() error { return e.err }

// planSpan plans one epoch's part: no chunk when a run already covers it. runs are the record's main run and its pending run, in that order.
func planSpan(span suffixSpan, runs []storage.SuffixSegment, size uint64) (suffixChunk, bool, error) {
	lo, hi := span.after, storage.ObservationID{Epoch: span.epoch, Round: span.end}
	var top *storage.SuffixSegment
	topIndex := 0
	for i := range runs {
		run := runs[i]
		below, to := storage.ObservationID{Epoch: run.BelowEpoch, Round: run.Below}, storage.ObservationID{Epoch: run.ToEpoch, Round: run.To}
		if !idBefore(below, hi) || !idBefore(lo, to) || to.Epoch < span.epoch {
			// The run does not reach into the part. One that ends in an earlier epoch ended at or before the old epoch's part (which its own
			// span plans) or in that epoch's tail, which nothing reconstructs: a head installed in the tail is judged against itself and
			// recorded there, and the crossing does not need it.
			continue
		}
		// Every run was judged against authenticated ends. One that starts inside the part starts in its epoch, past its anchor: a crossing
		// is only ever recorded after the part's own start. A run of the old epoch that reaches into its tail is on the committed chain
		// through S_e, so it covers the part up to S_e and is clipped there (below); the tail beyond is not part of the range.
		if idBefore(lo, below) && (below.Epoch != span.epoch || below.Round < span.base) {
			return suffixChunk{}, false, &unfitRunError{pending: i == 1, err: fmt.Errorf("%w: the recorded run (%d,%d)..(%d,%d) does not fit "+
				"epoch %d's part (%d,%d)..(%d,%d)", storage.ErrSuffixReplay, run.BelowEpoch, run.Below, run.ToEpoch, run.To, span.epoch,
				lo.Epoch, lo.Round, hi.Epoch, hi.Round)}
		}
		if idBefore(hi, to) {
			run.ToEpoch, run.To = hi.Epoch, hi.Round
		}
		if idBefore(below, lo) {
			run.BelowEpoch, run.Below = lo.Epoch, lo.Round
		}
		if top == nil || idBefore(storage.ObservationID{Epoch: top.ToEpoch, Round: top.To}, storage.ObservationID{Epoch: run.ToEpoch, Round: run.To}) {
			top, topIndex = &run, i
		}
	}
	c := suffixChunk{epoch: span.epoch, end: span.end, atHead: span.atHead, sealed: span.sealed, base: span.base, after: span.after,
		entering: span.entering}
	switch {
	case top == nil:
	case top.To < span.end:
		if span.end-top.To <= size {
			below := top.To
			c.from, c.below = top.To+1, &below
			return c, true, nil
		}
	case top.BelowEpoch == lo.Epoch && top.Below == lo.Round:
		return suffixChunk{}, false, nil
	default:
		if top.Below <= span.base {
			// a run that reaches the anchor without the crossing recorded: it was not staged by this reconstruction
			return suffixChunk{}, false, &unfitRunError{pending: topIndex == 1, err: fmt.Errorf("%w: the recorded run (%d,%d)..(%d,%d) "+
				"reaches epoch %d's anchor without its crossing", storage.ErrSuffixReplay, top.BelowEpoch, top.Below, top.ToEpoch, top.To, span.epoch)}
		}
		c.end, c.atHead, c.sealed = top.Below, false, nil
	}
	c.from = span.base + 1
	if c.end >= size && c.end-size+1 > c.from {
		c.from = c.end - size + 1
	}
	if c.from == span.base+1 {
		below := span.base
		c.below = &below
	}
	return c, true, nil
}

// idBefore reports whether position a is strictly before b, by epoch and round.
func idBefore(a, b storage.ObservationID) bool {
	return a.Epoch < b.Epoch || (a.Epoch == b.Epoch && a.Round < b.Round)
}

// failBackfill reports a failed attempt and schedules the next one.
func (x *ConsensusManager) failBackfill(detail string, err error) {
	x.setBackfillAttempt(detail)
	x.backfillFailed(time.Now())
	x.log.WarnContext(context.Background(), "the rounds a peer's commit QC carried this root over are not reconstructed", "error", err, "detail", detail)
}

// judgeSuffixReplay holds a source's set to the chunk it was asked for and returns the position the set continues from, which is what the run
// is recorded after. The set is the committed chain over the chunk (storage.JudgeReplayRange): every observation's position, parent and time
// are certified by its own root block's QC, its shard state is the observed shard's leaf of that block's unicity tree, the parent links run
// unbroken from the chunk's continuation round (or from below its first requested round, where the chunk does not reach the bottom of its
// epoch's part) to exactly the chunk's authenticated end. At the head the last observation is the head's own certified shard state; at an
// old epoch's sealed snapshot it is certified by the snapshot's own QC, whose root is the one the follower's verified activation proved. A set
// that reaches the bottom of an entered epoch starts at the child of that epoch's anchor and is recorded after the old epoch's sealed end:
// the rounds between are that epoch's outgoing tail.
func (x *ConsensusManager) judgeSuffixReplay(set storage.ReplayInputs, c suffixChunk, head storage.ObservationInput,
	target storage.ObservationProofTarget,
) (storage.ObservationID, error) {
	var after storage.ObservationID
	if err := set.Validate(); err != nil {
		return after, err
	}
	first, last := set.Inputs[0], set.Inputs[len(set.Inputs)-1]
	if first.RootEpoch != c.epoch || last.RootEpoch != c.epoch || first.RootRound < c.from || last.RootRound != c.end {
		return after, fmt.Errorf("%w: the set covers (%d,%d)..(%d,%d), the chunk is rounds [%d,%d] of epoch %d", storage.ErrSuffixReplay,
			first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound, c.from, c.end, c.epoch)
	}
	rng := storage.ReplayRange{Starts: map[uint64]uint64{}, Ends: map[uint64]storage.SegmentEnd{c.epoch: {Round: c.end}}, Final: c.epoch,
		Target: &target}
	switch {
	case first.ParentRound == c.base && (c.below == nil || *c.below == c.base):
		// the bottom of the epoch's part: the set continues from the part's start, across the old epoch's tail when the part is entered
		after = c.after
		rng.Below = &after
		if c.entering != nil && after.Epoch != c.epoch {
			rng.Ends[after.Epoch] = storage.SegmentEnd{Round: c.entering.sealed}
			rng.Starts[c.epoch] = c.entering.anchor + 1
		}
	case c.below != nil:
		if first.ParentRound != *c.below {
			return after, fmt.Errorf("%w: the set continues from round %d, the chunk from round %d", storage.ErrSuffixReplay, first.ParentRound, *c.below)
		}
		after = storage.ObservationID{Epoch: c.epoch, Round: *c.below}
		rng.Below = &after
	case first.ParentRound > c.base && first.ParentRound < c.from:
		// The first committed block of the requested rounds is the child of a round below them and above the part's start: the run is
		// recorded after that round, which the chunk below it has to end at.
		after = storage.ObservationID{Epoch: c.epoch, Round: first.ParentRound}
	default:
		return after, fmt.Errorf("%w: the set starts at (%d,%d), the child of round %d, outside rounds (%d,%d) the chunk may continue from",
			storage.ErrSuffixReplay, first.RootEpoch, first.RootRound, first.ParentRound, c.base, c.from)
	}
	if x.trustBaseStore == nil {
		return after, fmt.Errorf("%w: no trust base store to verify the observations' certificates", storage.ErrObservationUnproven)
	}
	verify := func(qc *drctypes.QuorumCert) error { return qc.VerifyWith(x.trustBaseStore) }
	accepted, gaps, err := storage.JudgeReplayRange(set.Inputs, verify, rng)
	if err != nil {
		return after, err
	}
	if len(accepted) != len(set.Inputs) {
		return after, fmt.Errorf("%w: the set leaves part of the chunk unproved", storage.ErrSuffixReplay)
	}
	for _, g := range gaps {
		// the only gap a chunk may leave is the old epoch's tail it crosses, from the position it continues from up to the anchor
		if c.entering == nil || after.Epoch == c.epoch || g.After != after || g.FromEpoch != after.Epoch || g.FromRound != after.Round+1 ||
			g.ToRound != c.entering.anchor {
			return after, fmt.Errorf("%w: the set leaves (%d,%d)..(%d,%d) of the chunk unproved", storage.ErrSuffixReplay,
				g.FromEpoch, g.FromRound, g.ToEpoch, g.ToRound)
		}
	}
	for i, o := range set.Inputs {
		if o.Proof == nil {
			return after, fmt.Errorf("%w: observation (%d,%d) of block %x", storage.ErrObservationUnproven, o.RootEpoch, o.RootRound, o.BlockHash)
		}
		if err := x.checkSuffixShardConf(o, target); err != nil {
			return after, err
		}
		if i == 0 {
			continue
		}
		prev := set.Inputs[i-1]
		// The set's own order: root commit time never runs backwards, and a new block is a later shard round than the one it replaced. A quiet
		// shard repeats one block, whose repeats keep the same shard round.
		if o.RootUCTime < prev.RootUCTime {
			return after, fmt.Errorf("%w: (%d,%d) is observed at %d, after %d", storage.ErrSuffixReplay, o.RootEpoch, o.RootRound, o.RootUCTime, prev.RootUCTime)
		}
		if o.BlockHash != prev.BlockHash && o.ShardRound <= prev.ShardRound {
			return after, fmt.Errorf("%w: (%d,%d) names a new block at shard round %d, after %d", storage.ErrSuffixReplay,
				o.RootEpoch, o.RootRound, o.ShardRound, prev.ShardRound)
		}
	}
	// At the head the last observation is the head's own: the installed head's certified shard state. At an old epoch's sealed snapshot it is
	// the snapshot's: its own certificate certifies the root the verified activation proved. Below either, the chunk's end is a position the
	// run above proved, and its observation is judged like every other.
	if c.atHead && (last.BlockHash != head.BlockHash || last.StateRoot != head.StateRoot || last.ShardRound != head.ShardRound ||
		last.ParentRound != head.ParentRound) {
		return after, fmt.Errorf("%w: the replay ends at block %x, the installed head certifies block %x", storage.ErrSuffixReplay,
			last.BlockHash, head.BlockHash)
	}
	if c.sealed != nil && (c.end != c.sealed.sealed || last.QC == nil || last.QC.VoteInfo == nil ||
		!bytes.Equal(last.QC.VoteInfo.CurrentRootHash, c.sealed.root)) {
		return after, fmt.Errorf("%w: epoch %d's run ends at round %d, which does not certify its sealed snapshot's root %x", storage.ErrSuffixReplay,
			c.epoch, last.RootRound, c.sealed.root)
	}
	return after, nil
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
