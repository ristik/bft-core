package archivewiring

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
)

// FrontierWorker advances only over contiguous, certified journal entries.
// Publication and certification have their own independent loops.
type FrontierWorker struct {
	Journal  *configuredprogress.Store
	Context  configuredprogress.Context
	Limits   configuredprogress.JournalLimits
	Archive  *archive.Store
	Subject  archive.Context
	Replicas []peer.ID
	// PolicyDigest, when set, binds new frontier records to the archive policy that selected Replicas (two or three, canonical order):
	// each record then names the two replicas that actually hold a verified copy. Zero keeps the legacy two-replica records, for
	// exactly two Replicas.
	PolicyDigest [32]byte
	// Policy, when set, is the versioned policy Replicas and PolicyDigest follow (bft-core#1030): each pass adopts a switch durably in
	// the journal before it plans under it, verifies the promised history on the new replicas, and releases the retained holders of
	// earlier policies only after that. Nil keeps Replicas and PolicyDigest fixed.
	Policy *ReplicaPolicy
	// BundleVerifier compares a replica's activation bundle with the local one by content when the bytes differ (a migration verifies
	// the retained bundles on the current replicas). Nil compares bytes.
	BundleVerifier  BundleVerifier
	Host            shardnode.EvidenceHost
	TransportLimits Limits
	Log             *slog.Logger
	// Finalized bounds pruning to the execution head this node has actually
	// committed. An archive copy can arrive before local EL finality does.
	Finalized func(context.Context) (shardnode.BlockRef, error)
	// ReadBacks is the batched read-back cache an advance fills and the journal's frontier policy reads (its ReplicaAvailability.ReadBacks):
	// Policy's when nil. Without either, every block is read back singly.
	ReadBacks          *ReadBackCache
	adoptAt            map[[32]byte]time.Time // when the replicas were last probed for another representation of a blocked block (bft-core#876)
	auditing           sync.Mutex
	lastAuditLog       time.Time // guarded by auditing
	auditRetryHeight   uint64    // guarded by auditing
	lastCapacityWarn   time.Time
	lastNoProgressWarn time.Time
	// PageLockWait is how long a catch-up page's advance waits for a pass in progress; zero is five seconds.
	PageLockWait time.Duration
	// advancing serializes frontier advances: the worker's own passes and Advance from a long catch-up (#769) would otherwise
	// invalidate each other's planned coverage (frontier.ErrStale) on every pass. It also guards the policy state below: a policy
	// switch is adopted only between advances.
	advancing sync.Mutex
	applied   bool     // the journal's frontier policy is Policy's snapshot of digest appliedAt
	appliedAt [32]byte //
	retained  []peer.ID
	migration *configuredprogress.ArchiveMigration
	// nextHeight is the height of the first block above the frontier anchor as the last advance left it (0 while unknown), and
	// newestHeight the newest certified block in the journal that advance loaded.
	nextHeight, newestHeight atomic.Uint64
	waiting                  frontierWait     // used by Run only
	now                      func() time.Time // in tests, a controlled clock
	// beforeAdopt, in tests, runs between the policy snapshot and its adoption.
	beforeAdopt func()
}

// passCoverage is how many blocks one worker pass covers; busyPassCoverage while the journal is at least publisherBusyPercent full. A pass every two
// seconds at four blocks covers two blocks a second, which is about what a transaction burst produces: a journal that is already behind (after a restart
// every block is pending again) then never catches up and fills (bft-core#876).
const (
	passCoverage     = 4
	busyPassCoverage = 16
	frontierInterval = 2 * time.Second
)

func (w *FrontierWorker) Run(ctx context.Context) error {
	if w.Log == nil {
		w.Log = slog.New(slog.DiscardHandler)
	}
	ticker := time.NewTicker(frontierInterval)
	defer ticker.Stop()
	var audit sync.WaitGroup
	defer audit.Wait()
	for {
		if err := w.pass(ctx, func(replicas replicaReader) {
			if !w.auditing.TryLock() {
				return
			}
			audit.Go(func() {
				defer w.auditing.Unlock()
				w.runAudit(ctx, replicas)
			})
		}); ctx.Err() == nil {
			w.logWaiting(ctx, err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// A block certified just now normally waits a few passes for its archive copies, so waiting is a warning only when the frontier has
// not reached the newest certified block for a while.
const (
	frontierWaitWarnAfter = 30 * time.Second
	frontierWaitWarnEvery = time.Minute
)

// frontierWait is when the frontier last had nothing left to cover, and when it was last warned about since.
type frontierWait struct {
	caughtUp, warned time.Time
}

// waitingError reports whether err says that the frontier cannot advance yet and a later pass may succeed without anyone acting.
func waitingError(err error) bool {
	return errors.Is(err, archive.ErrUnavailable) || errors.Is(err, frontier.ErrAcknowledgment) || errors.Is(err, frontier.ErrUnavailable) ||
		errors.Is(err, frontier.ErrStale) || errors.Is(err, configuredprogress.ErrStale)
}

// logWaiting logs the outcome of a worker pass. A frontier that is behind the newest certified block, or a waiting error, is logged at
// debug until it has lasted longer than frontierWaitWarnAfter, then as a warning at most every frontierWaitWarnEvery, with one info
// line once the frontier has caught up. Other errors are always warnings.
func (w *FrontierWorker) logWaiting(ctx context.Context, err error) {
	now := time.Now()
	if w.now != nil {
		now = w.now()
	}
	if w.waiting.caughtUp.IsZero() {
		w.waiting.caughtUp = now
	}
	if err != nil && !waitingError(err) {
		w.Log.WarnContext(ctx, "certified frontier waiting", "err", err)
		return
	}
	next, newest := w.nextHeight.Load(), w.newestHeight.Load()
	waited := now.Sub(w.waiting.caughtUp)
	if err == nil && next > newest {
		if !w.waiting.warned.IsZero() {
			w.Log.InfoContext(ctx, "certified frontier caught up after waiting", "waited", waited)
		}
		w.waiting = frontierWait{caughtUp: now}
		return
	}
	level := slog.LevelDebug
	if waited > frontierWaitWarnAfter && (w.waiting.warned.IsZero() || now.Sub(w.waiting.warned) >= frontierWaitWarnEvery) {
		level, w.waiting.warned = slog.LevelWarn, now
	}
	var behind uint64
	if next != 0 && newest >= next {
		behind = newest - next + 1
	}
	attrs := []slog.Attr{slog.Uint64("block", next), slog.Uint64("behind", behind), slog.Duration("waited", waited)}
	if err != nil {
		attrs = append(attrs, slog.Any("err", err))
	}
	w.Log.LogAttrs(ctx, level, "certified frontier waiting", attrs...)
}

// Pass runs one pass and, at debug level, logs how long each step took (bft-core#728 trace: whether failing passes keep the journal store busy).
func (w *FrontierWorker) Pass(ctx context.Context) error {
	return w.pass(ctx, func(replicas replicaReader) {
		if w.auditing.TryLock() {
			defer w.auditing.Unlock()
			w.runAudit(ctx, replicas)
		}
	})
}

func (w *FrontierWorker) pass(ctx context.Context, scheduleAudit func(replicaReader)) error {
	start, last := time.Now(), time.Now()
	var steps []slog.Attr
	mark := func(name string) {
		now := time.Now()
		steps = append(steps, slog.Duration(name, now.Sub(last)))
		last = now
	}
	replicas, err := w.coveragePass(ctx, mark)
	if replicas.host != nil && ctx.Err() == nil {
		scheduleAudit(replicas)
	}
	if w.Log != nil {
		attrs := append([]slog.Attr{slog.Duration("total", time.Since(start))}, steps...)
		if err != nil {
			attrs = append(attrs, slog.String("err", err.Error()))
		}
		w.Log.LogAttrs(ctx, slog.LevelDebug, "archive: frontier worker pass", attrs...)
	}
	return err
}

// readBacks is the cache the worker shares with the journal's frontier policy, nil when none is configured.
func (w *FrontierWorker) readBacks() *ReadBackCache {
	if w.ReadBacks != nil {
		return w.ReadBacks
	}
	return w.Policy.ReadBacks()
}

func (w *FrontierWorker) configValid() bool {
	return w.Journal != nil && w.Archive != nil && validReplicas(w.Replicas) && (w.PolicyDigest != ([32]byte{}) || len(w.Replicas) == 2)
}

func (w *FrontierWorker) coveragePass(ctx context.Context, mark func(string)) (replicaReader, error) {
	w.advancing.Lock()
	defer w.advancing.Unlock()
	if err := w.syncPolicy(ctx); err != nil {
		return replicaReader{}, err
	}
	mark("policy")
	if !w.configValid() {
		return replicaReader{}, ErrConfig
	}
	err := w.advance(ctx, mark, passCoverage, true)
	if err := w.migrate(ctx); err != nil && w.Log != nil && ctx.Err() == nil {
		w.Log.WarnContext(ctx, "archive policy migration waiting: retained replicas stay required holders", "err", err)
	}
	mark("migrate")
	return w.replicaReader(), err
}

// ErrFrontierBusy is what AdvancePage returns when the worker holds the advance lock: the page's optional advance does not wait for it.
var ErrFrontierBusy = errors.New("archive wiring: the frontier worker is advancing")

// lock takes the advance lock, waiting no longer than ctx: sync.Mutex cannot observe a context, so it polls.
func (w *FrontierWorker) lock(ctx context.Context) error {
	for wait := time.Millisecond; ; wait = min(2*wait, 50*time.Millisecond) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if w.advancing.TryLock() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
}

// defaultPageLockWait is how long AdvancePage waits for a worker that is advancing: a worker pass under a catch-up's load lasts seconds, and a page
// that never gets the lock leaves the journal to the worker's own pace (4 or 16 blocks per pass), which is what filled it.
const defaultPageLockWait = 5 * time.Second

// AdvancePage is the optional advance after an admitted catch-up page (bft-core#1481): at most max blocks (never raised by the busy
// journal's adaptive size, which only the background pass has). It waits for a worker that is advancing no longer than PageLockWait (default 5 s) and
// never past its call (ErrFrontierBusy then), and does not run for a call that has no time left. The worker's passes cover what it leaves.
func (w *FrontierWorker) AdvancePage(ctx context.Context, max int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	wait := w.PageLockWait
	if wait <= 0 {
		wait = defaultPageLockWait
	}
	waited, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	if err := w.lock(waited); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrFrontierBusy
	}
	defer w.advancing.Unlock()
	return w.advanceLocked(ctx, max)
}

// Advance covers and prunes up to max consecutive certified blocks above the frontier, as a pass does, under the same
// rules: each block at or below local execution finality, retained receipt-complete in the local archive, and read back verified from
// two replicas. A long catch-up (#769) calls it after each admitted page so that the journal stays inside its limits. It does not
// advance past a block it cannot cover; that is not an error unless no block is covered and the first one is missing.
func (w *FrontierWorker) Advance(ctx context.Context, max int) error {
	if err := w.lock(ctx); err != nil {
		return err
	}
	defer w.advancing.Unlock()
	return w.advanceLocked(ctx, max)
}

func (w *FrontierWorker) advanceLocked(ctx context.Context, max int) error {
	if err := w.syncPolicy(ctx); err != nil {
		return err
	}
	if !w.configValid() || max <= 0 {
		return ErrConfig
	}
	return w.advance(ctx, func(string) {}, max, false)
}

// advance runs under w.advancing.
func (w *FrontierWorker) advance(ctx context.Context, mark func(string), max int, adaptive bool) error {
	// The advance's context covers every replica read it makes, the check of the existing anchor's copies first (bft-core#1481): the installed
	// policy was built with a context that is never canceled.
	if cache := w.readBacks(); cache != nil {
		cache.begin(ctx)
		defer cache.clear()
	}
	err := w.Journal.VerifyFrontierCopies(ctx, w.Context, w.Limits)
	mark("verifyCopies")
	if err != nil {
		return err
	}
	// A crash after the frontier commit but before prune leaves this work for
	// the next pass. Prune itself is idempotent.
	if f, err := w.Journal.LoadFrontier(ctx, w.Context, w.Limits); err != nil {
		return err
	} else if f.Anchor != nil && f.Floor < f.Anchor.Height && !f.Anchor.Migrated() {
		if err := w.Journal.PruneFrontier(ctx, w.Context, w.Limits); err != nil {
			return err
		}
	}
	image, err := w.Journal.LoadJournal(ctx, w.Context, w.Limits)
	if err != nil {
		return err
	}
	w.warnCapacity(ctx, image)
	if adaptive {
		usage := JournalUsage{CandidatesUsed: len(image.Candidates), CandidatesCap: w.Limits.Candidates, ObservationsUsed: len(image.Observations),
			ObservationsCap: w.Limits.Observations, BytesUsed: image.Bytes, BytesCap: w.Limits.Bytes}
		if usage.Percent() >= publisherBusyPercent {
			max = busyPassCoverage
		}
	}
	var finalized shardnode.BlockRef
	if w.Finalized != nil {
		finalized, err = w.Finalized(ctx)
		if err != nil {
			return fmt.Errorf("reading local execution finality before pruning: %w", err)
		}
	}
	height, sequence, epoch, round := uint64(0), uint64(0), w.Subject.RootEpoch, uint64(0)
	if image.Frontier != nil && image.Frontier.Anchor != nil {
		height, sequence, round = image.Frontier.Anchor.Height, image.Frontier.Anchor.Sequence, image.Frontier.Anchor.Round
		if image.Frontier.Anchor.Epoch != 0 {
			epoch = image.Frontier.Anchor.Epoch
		}
	} else if image.Restored != nil {
		height, round = image.Restored.Height, image.Restored.RootRound
		for _, entry := range image.Candidates {
			if entry.Certified && entry.Candidate.Number == height {
				epoch = entry.ResultingUC.GetRootEpoch()
				break
			}
		}
	}
	w.nextHeight.Store(height + 1)
	var covered []frontier.Coverage
	type coveredEntry struct {
		entry  configuredprogress.JournalEntry
		q      archive.Request
		rec    *archive.Record
		digest [32]byte
	}
	var coveredEntries []coveredEntry
	stopped := "no certified block above the frontier anchor"
	readBacks := w.readBacks()
	availability := ReplicaAvailability{Context: ctx, Host: w.Host, Replicas: w.Replicas, Limits: w.TransportLimits, ReadBacks: readBacks}
	unreachable := make(map[int]bool) // replicas that failed a read-back in this pass: not asked again for later blocks
	certified := certifiedEntries(image)
	if len(certified) > 0 {
		w.newestHeight.Store(certified[len(certified)-1].Candidate.Number)
	}
	if readBacks != nil {
		// The planned run is read back from the acknowledging replicas in chain reads (bft-core#1071) before the loop below checks it block
		// by block; the read-backs stand for single reads only within this advance.
		defer readBacks.clear()
		w.readBackPlanned(ctx, readBacks, image, certified, height, finalized, max)
	}
	for _, entry := range certified {
		if entry.Candidate.Number <= height {
			continue
		}
		stopped = fmt.Sprintf("block %d is the first above the frontier anchor %d", entry.Candidate.Number, height)
		if w.Finalized != nil && entry.Candidate.Number > finalized.Number {
			stopped = fmt.Sprintf("block %d is above local execution finality %d", entry.Candidate.Number, finalized.Number)
			break
		}
		if w.Finalized != nil && entry.Candidate.Number == finalized.Number && !bytes.Equal(entry.Candidate.Hash, finalized.Hash) {
			return ErrBinding
		}
		// the root position of the block's ARCHIVE representation: the selected pair's if the journal adopted another one (bft-core#876), else the association's
		resultUC, _ := entry.ArchiveResult()
		if entry.Candidate.Number != height+1 || resultUC.GetRootEpoch() < epoch || resultUC.GetRootEpoch() == epoch && resultUC.GetRootRoundNumber() <= round {
			stopped = fmt.Sprintf("block %d does not follow the frontier anchor %d (root position %d/%d against the anchor's %d/%d)", entry.Candidate.Number, height, resultUC.GetRootEpoch(), resultUC.GetRootRoundNumber(), epoch, round)
			break
		}
		var hash, state [32]byte
		copy(hash[:], entry.Candidate.Hash)
		copy(state[:], entry.Candidate.StateRoot)
		q := archive.Request{Context: w.Subject, BlockHash: hash}
		_, expected, err := FromJournal(ctx, w.Context, w.Subject, nil, entry)
		if err != nil {
			return err
		}
		rec, err := journalCopy(w.Archive, CertifiedBinding{Context: w.Context, Subject: w.Subject}, q, entry, expected)
		if err != nil {
			if errors.Is(err, archive.ErrUnavailable) {
				if len(covered) == 0 {
					return fmt.Errorf("%w: receipt-complete archive record missing for block %x", archive.ErrUnavailable, q.BlockHash)
				}
				stopped = fmt.Sprintf("block %d has no receipt-complete local archive record", entry.Candidate.Number)
				break
			}
			return err
		}
		digest, err := archive.ManifestDigest(q, rec)
		if err != nil {
			return err
		}
		request, err := archive.EncodeRequest(q)
		if err != nil {
			return err
		}
		ack := sha256.Sum256(request)
		holders, err := w.holders(availability, q, digest, unreachable)
		if err != nil {
			if len(covered) == 0 {
				// The oldest uncovered block cannot get two matching copies. Another valid representation of it may be the one the replicas hold (bft-core#876): probe, and
				// adopt it if the rules of adoption.go hold; the next pass plans with the selected one.
				if errors.Is(err, frontier.ErrAcknowledgment) {
					if adopted, aerr := w.adoptEquivalent(ctx, entry, q, rec, digest); aerr != nil {
						if w.Log != nil {
							w.Log.WarnContext(ctx, "archive adoption failed", "err", aerr)
						}
					} else if adopted {
						return nil
					}
				}
				return err
			}
			stopped = fmt.Sprintf("block %d: %v", entry.Candidate.Number, err)
			break
		}
		sequence++
		record := frontier.Record{Sequence: sequence, Height: entry.Candidate.Number, Epoch: resultUC.GetRootEpoch(), Round: resultUC.GetRootRoundNumber(), StateRoot: state, Subject: q, PolicyDigest: w.PolicyDigest}
		for i, index := range holders {
			record.Acks[i] = frontier.Acknowledgment{Replica: w.Replicas[index].String(), RequestDigest: ack, ManifestDigest: digest}
		}
		covered = append(covered, frontier.Coverage{Anchor: record, Material: rec})
		coveredEntries = append(coveredEntries, coveredEntry{entry: entry, q: q, rec: rec, digest: digest})
		height, epoch, round = entry.Candidate.Number, resultUC.GetRootEpoch(), resultUC.GetRootRoundNumber()
		if len(covered) == max {
			break
		}
	}
	if len(covered) == 0 {
		w.warnNoProgress(ctx, image, stopped, finalized)
		return nil
	}
	if err := w.Journal.AdvanceFrontier(ctx, w.Context, w.Limits, covered); err != nil {
		// The legacy two-replica policy plans a whole pass together, so the block that has no two matching copies is found only here: probe the covered blocks in order
		// for another representation the replicas hold (the derived policy probes at the block itself, above).
		if w.PolicyDigest == ([32]byte{}) && (errors.Is(err, frontier.ErrAcknowledgment) || errors.Is(err, frontier.ErrUnavailable)) {
			for _, ce := range coveredEntries {
				if adopted, aerr := w.adoptEquivalent(ctx, ce.entry, ce.q, ce.rec, ce.digest); aerr != nil {
					if w.Log != nil {
						w.Log.WarnContext(ctx, "archive adoption failed", "err", aerr)
					}
				} else if adopted {
					return nil
				}
			}
		}
		return fmt.Errorf("frontier advance: %w", err)
	}
	w.nextHeight.Store(height + 1) // the last covered block
	return w.Journal.PruneFrontier(ctx, w.Context, w.Limits)
}

// readBackPlanned reads back, in chain reads, the run advance is about to check: the consecutive certified blocks above the anchor at
// height, at or below local finality, at most max of them, from the replicas an acknowledgment names first (the first two; a third is
// asked singly only when one of them lacks a copy). A run of one block gains nothing over the single read and is left to it.
func (w *FrontierWorker) readBackPlanned(ctx context.Context, cache *ReadBackCache, image configuredprogress.JournalSnapshot, certified []configuredprogress.JournalEntry, height uint64, finalized shardnode.BlockRef, max int) {
	if w.Host == nil || len(w.Replicas) < replicaCopies {
		return
	}
	var run [][32]byte
	next := height + 1
	for _, entry := range certified {
		if entry.Candidate.Number < next {
			continue
		}
		if entry.Candidate.Number != next || w.Finalized != nil && entry.Candidate.Number > finalized.Number || len(entry.Candidate.Hash) != 32 || len(run) == max {
			break
		}
		run = append(run, [32]byte(entry.Candidate.Hash))
		next++
	}
	if len(run) < 2 {
		return
	}
	var stop [32]byte
	if image.Frontier != nil && image.Frontier.Anchor != nil {
		stop = image.Frontier.Anchor.Subject.BlockHash
	}
	readBackRun(ctx, cache, w.Host, w.Replicas[:replicaCopies], w.Subject, run, stop, w.TransportLimits)
}

// warnCapacity logs once a minute while the hot journal is at or above capacityWarnPercent of any limit. The hard limits stop admission,
// so this is the operator's lead time to restore two archive copies.
func (w *FrontierWorker) warnCapacity(ctx context.Context, image configuredprogress.JournalSnapshot) {
	usage := JournalUsage{CandidatesUsed: len(image.Candidates), CandidatesCap: w.Limits.Candidates, ObservationsUsed: len(image.Observations),
		ObservationsCap: w.Limits.Observations, BytesUsed: image.Bytes, BytesCap: w.Limits.Bytes}
	pct := usage.Percent()
	if w.Log == nil || pct < capacityWarnPercent || time.Since(w.lastCapacityWarn) < time.Minute {
		return
	}
	w.lastCapacityWarn = time.Now()
	w.Log.WarnContext(ctx, "execution journal is near its limit: pruning needs two verified archive copies", "percent", pct,
		"candidates", usage.CandidatesUsed, "candidatesCap", usage.CandidatesCap, "observations", usage.ObservationsUsed, "observationsCap", usage.ObservationsCap,
		"bytes", usage.BytesUsed, "bytesCap", usage.BytesCap)
}

// warnNoProgress says why a pass that found the journal near a limit covered nothing: without it a full journal with a worker that
// silently covers zero blocks looks the same as a healthy one (#843: a rejoined node's journal filled and stayed full).
func (w *FrontierWorker) warnNoProgress(ctx context.Context, image configuredprogress.JournalSnapshot, stopped string, finalized shardnode.BlockRef) {
	usage := JournalUsage{CandidatesUsed: len(image.Candidates), CandidatesCap: w.Limits.Candidates, ObservationsUsed: len(image.Observations),
		ObservationsCap: w.Limits.Observations, BytesUsed: image.Bytes, BytesCap: w.Limits.Bytes}
	if w.Log == nil || usage.Percent() < capacityWarnPercent || time.Since(w.lastNoProgressWarn) < 10*time.Second {
		return
	}
	w.lastNoProgressWarn = time.Now()
	w.Log.WarnContext(ctx, "certified frontier covered nothing while the journal is near its limit", "reason", stopped, "percent", usage.Percent(),
		"candidates", usage.CandidatesUsed, "certified", len(certifiedEntries(image)), "finalized", finalized.Number)
}

// holders names, as indexes into Replicas in canonical order, the two replicas whose verified read-back returned this exact record: the
// acknowledgments the frontier record will carry. A third replica is consulted only when one of the first two does not hold the copy, and
// one that failed earlier in the pass is not asked again, so a stopped peer costs one dial per pass rather than one per block. Legacy
// two-replica records are verified by the journal when it plans the advance, as before.
func (w *FrontierWorker) holders(availability ReplicaAvailability, q archive.Request, digest [32]byte, unreachable map[int]bool) ([2]int, error) {
	if w.PolicyDigest == ([32]byte{}) {
		return [2]int{0, 1}, nil
	}
	var found []int
	for i, id := range w.Replicas {
		if unreachable[i] {
			continue
		}
		if err := availability.VerifyAvailable(id.String(), q, digest); err != nil {
			unreachable[i] = true
			continue
		}
		if found = append(found, i); len(found) == replicaCopies {
			return [2]int{found[0], found[1]}, nil
		}
	}
	return [2]int{}, fmt.Errorf("%w: %d of %d archive replicas hold a verified copy, two required", frontier.ErrAcknowledgment, len(found), len(w.Replicas))
}

// replicaReader is a snapshot of the replica sets under the advance lock. Audit reads and
// repairs existing promises outside that lock, while coverage can adopt another policy.
type replicaReader struct {
	store              *archive.Store
	host               shardnode.EvidenceHost
	limits             Limits
	replicas, retained []peer.ID
}

func (w *FrontierWorker) replicaReader() replicaReader {
	return replicaReader{store: w.Archive, host: w.Host, limits: w.TransportLimits,
		replicas: slices.Clone(w.Replicas), retained: slices.Clone(w.retained)}
}

// promisedMaterial is the exact representation a promise names: the local copy, else one read back from a current or retained replica
// and verified against the certified binding, which then restores the local copy.
func (rdr replicaReader) promisedMaterial(ctx context.Context, binding CertifiedBinding, r frontier.Record) (*archive.Record, error) {
	rec, err := rdr.store.GetExact(r.Subject, r.Acks[0].ManifestDigest)
	if err != nil {
		verified := false
		for _, id := range rdr.readable() {
			rec, err = readReplica(ctx, rdr.host, id, r.Subject, r.Acks[0].ManifestDigest, rdr.limits)
			if err == nil && binding.VerifyCertified(r, rec) == nil {
				verified = true
				break
			}
		}
		if !verified {
			return nil, frontier.ErrUnavailable
		}
		if err := putExact(rdr.store, r.Subject, rec); err != nil {
			return nil, err
		}
	}
	digest, err := archive.ManifestDigest(r.Subject, rec)
	if err != nil || digest != r.Acks[0].ManifestDigest || binding.VerifyCertified(r, rec) != nil {
		return nil, frontier.ErrInvalid
	}
	return rec, nil
}

// readable is the current replicas, then the retained holders of earlier policies.
func (rdr replicaReader) readable() []peer.ID {
	out := slices.Clone(rdr.replicas)
	for _, id := range rdr.retained {
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out
}

// ensureCopies verifies or repairs copies for policy migration. Only the current replicas count toward transferring the promise.
// Acknowledgers go first and down tracks replicas that failed both the read and repair for the rest of the pass.
func (rdr replicaReader) ensureCopies(ctx context.Context, availability ReplicaAvailability, down map[peer.ID]bool, r frontier.Record, rec *archive.Record) int {
	ackers := make(map[peer.ID]bool, len(r.Acks))
	var order []peer.ID
	for _, ack := range r.Acks {
		for _, configured := range rdr.replicas {
			if !ack.Dropped() && configured.String() == ack.Replica {
				ackers[configured] = true
				order = append(order, configured)
			}
		}
	}
	for _, configured := range rdr.replicas {
		if !ackers[configured] {
			order = append(order, configured)
		}
	}
	copies := 0
	for _, id := range order {
		if down[id] {
			continue
		}
		if availability.VerifyAvailable(id.String(), r.Subject, r.Acks[0].ManifestDigest) != nil &&
			PutAndReadBack(ctx, rdr.host, id, r.Subject, rec, rdr.limits) != nil {
			down[id] = true // neither a read nor a rewrite worked: a stopped peer costs one dial per pass, not one per position
			continue
		}
		copies++
	}
	return copies
}

func readReplica(ctx context.Context, host shardnode.EvidenceHost, id peer.ID, q archive.Request, want [32]byte, limits Limits) (*archive.Record, error) {
	rec, err := FetchExact(ctx, host, id, q, want, limits)
	if err != nil {
		return nil, frontier.ErrUnavailable
	}
	return rec, nil
}

// putExact stores a representation a promise names: the block's own record when none is stored, else (another representation already holds the request's base object) a variant
// object. Nothing stored is ever replaced.
func putExact(store *archive.Store, q archive.Request, rec *archive.Record) error {
	err := store.Put(q, rec)
	if errors.Is(err, archive.ErrInvalid) {
		return store.PutVariant(q, rec)
	}
	return err
}
