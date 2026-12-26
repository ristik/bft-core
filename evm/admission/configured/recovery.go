package configuredadmission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

// RecoveryExecutor is the Engine adapter's recovery surface. The ordinary
// Executor interface stays unchanged for fake and non-journal deployments.
type RecoveryExecutor interface {
	shardnode.Executor
	Finalized(context.Context) (shardnode.BlockRef, error)
	Header(context.Context, shardnode.Hash) (shardnode.BlockRef, shardnode.Hash, error)
	RecoveryForkchoice(context.Context, shardnode.Hash, shardnode.Hash) (shardnode.Status, error)
	CheckParentWitness(context.Context, shardnode.BlockRef) error
	CheckBlockBinding(context.Context, shardnode.Block, shardnode.RoundParams) error
	// CheckHeldBlock is CheckBlockBinding and then the check of the companion the client retains under the block's hash, for a block recovery does
	// not import because the client holds it
	CheckHeldBlock(context.Context, shardnode.Block, shardnode.RoundParams) error
}

// HeadAdmitter is the execution client's restart admission (engineapi.Adapter): after the client restarts, the tokens it restored from disk are
// not admitted, and it answers SYNCING to every import until this node has re-authenticated its canonical head from its own trust
// (engine_admitParentV1). Executors without a paired execution client do not have it.
type HeadAdmitter interface {
	PairEnabled() bool
	AdmitHead(context.Context) error
}

type RecoveryLimits struct {
	Blocks   int
	Bytes    int64
	Deadline time.Duration
	Retries  int
}

func DefaultRecoveryLimits() RecoveryLimits {
	return RecoveryLimits{Blocks: 256, Bytes: 64 << 20, Deadline: 30 * time.Second, Retries: 3}
}

// ExecutionRecovery selects authority only from the independently verified
// journal. It never promotes a candidate or an executor head into authority.
type ExecutionRecovery struct {
	mu               sync.Mutex
	holder           atomic.Pointer[recoveryHolder] // the call holding mu, for the timing trace
	prefixDiagAt     atomic.Int64                   // unix nanoseconds of the last logged refusal of a prefix replay
	walkMu           sync.Mutex
	walkLimitForTest int
	walk             *heldWalk // a walk of the client's chain that goes on across calls (recovery_prefix.go)
	Store            *configuredprogress.Store
	Context          configuredprogress.Context
	JournalLimits    configuredprogress.JournalLimits
	Executor         RecoveryExecutor
	Gate             *shardnode.FinalityGate
	Log              *slog.Logger
	Genesis          shardnode.BlockRef
	Limits           RecoveryLimits
	// Freshness gates bootstrap readiness on a live root-quorum receipt (#350). Nil disables the
	// gate, as in fixtures with no root network.
	Freshness *Freshness
	Host      shardnode.EvidenceHost
	Providers []peer.ID
	// ProviderSource, when set, names the providers at the time they are needed (the active assignment's validators); Providers is the
	// fixed list of a deployment that follows no assignment.
	ProviderSource  interface{ Peers() []peer.ID }
	TransportLimits shardnode.JournalTransportLimits
	snapshot        func(context.Context) (configuredprogress.JournalSnapshot, error) // deterministic fault fixtures
	fetch           func(context.Context, peer.ID, shardnode.JournalFetchRequest) ([]shardnode.JournalFetchEntry, error)
	// FetchArchive retrieves an authenticated suffix after peer hot-journal
	// sources are unavailable. Returned entries pass through admitFetched too.
	FetchArchive func(context.Context, shardnode.BlockRef, []byte) ([]shardnode.JournalFetchEntry, error)
	// ArchiveCatchUp, when set, closes a gap that one recovery cannot (longer than its bounds, or with its newest blocks not archived
	// yet) from the archive, one page per call (#769, catchup.go).
	ArchiveCatchUp ArchiveCatchUp
	// Prefetch, when set, is told the entries a fetched suffix is about to admit before the first is verified, so that what their
	// verification will read from the network (the root-record cut of each block's origin, bft-core#1071) is fetched ahead, several at a
	// time, instead of a round trip per block. It must return at once and decides nothing: every entry is verified as before. The function
	// it returns ends the batch (called when the suffix is admitted, refused or abandoned): what it fetched and nothing used is dropped.
	Prefetch        func(context.Context, []shardnode.JournalFetchEntry) func()
	catchUpSeen     []byte                // the last distinct target a catch-up call was asked for,
	catchUpPrev     []byte                // and the one before it
	catchUpRefused  map[peer.ID]time.Time // providers whose tail's top failed the walk at its first record, and when (rev2 B2)
	catchUpWarned   []byte                // the target of the last catch-up warning, and when it was logged
	catchUpWarnedAt time.Time             // (one a minute per target)
}

var (
	ErrRecoveryUnavailable = errors.New("execution recovery: certified input unavailable")
	ErrRecoveryConflict    = errors.New("execution recovery: finalized-branch conflict")
	ErrRecoveryInvalid     = errors.New("execution recovery: invalid peer candidate")
	ErrRecoveryBudget      = errors.New("execution recovery: bounded replay budget exhausted")
	ErrRecoveryIdentity    = errors.New("execution recovery: executor identity differs from certified anchor")
)

func (*ExecutionRecovery) Terminal(err error) bool {
	return errors.Is(err, ErrRecoveryConflict) || errors.Is(err, ErrRecoveryBudget) || errors.Is(err, configuredprogress.ErrBounds) || errors.Is(err, configuredprogress.ErrConflict) || errors.Is(err, configuredprogress.ErrUntrusted)
}

// confirmedLocalJournalError is whether err says the node's own durable journal is damaged or out of bounds: the classes Terminal already stops
// on for the store (an untrusted record, a record beyond its bounds), as opposed to a frontier that has to wait for the archive replicas.
func confirmedLocalJournalError(err error) bool {
	return errors.Is(err, configuredprogress.ErrUntrusted) || errors.Is(err, configuredprogress.ErrBounds)
}

type recoveryChain struct {
	base   shardnode.BlockRef
	anchor shardnode.BlockRef
	blocks []configuredprogress.JournalEntry // ordered from the retained base to anchor
	byHash map[string]int
	latest *types.UnicityCertificate
}

func (r *ExecutionRecovery) load(ctx context.Context) (recoveryChain, error) {
	if r.Store == nil && r.snapshot == nil || r.Executor == nil || r.Gate == nil || len(r.Genesis.Hash) != 32 {
		return recoveryChain{}, fmt.Errorf("%w: incomplete coordinator wiring", ErrRecoveryUnavailable)
	}
	image, err := r.loadImage(ctx)
	if err != nil {
		return recoveryChain{}, fmt.Errorf("%w: verifying journal: %w", ErrRecoveryUnavailable, err)
	}
	return r.chainFromImage(image)
}

// loadImage reads the verified journal image: the store's, or the deterministic fixture's.
func (r *ExecutionRecovery) loadImage(ctx context.Context) (configuredprogress.JournalSnapshot, error) {
	if r.snapshot != nil {
		return r.snapshot(ctx)
	}
	return r.Store.LoadJournal(ctx, r.Context, r.JournalLimits)
}

func (r *ExecutionRecovery) chainFromImage(image configuredprogress.JournalSnapshot) (recoveryChain, error) {
	c := recoveryChain{base: r.Genesis, anchor: r.Genesis, byHash: make(map[string]int)}
	if image.Restored != nil {
		a := image.Restored
		c.base = shardnode.BlockRef{Number: a.Height, Hash: a.Hash[:], StateRoot: a.StateRoot[:]}
		c.anchor = c.base
	}
	if image.Frontier != nil && image.Frontier.Anchor != nil {
		anchor := image.Frontier.Anchor
		if anchor.Height >= c.base.Number {
			c.base = shardnode.BlockRef{Number: anchor.Height, Hash: anchor.Subject.BlockHash[:], StateRoot: anchor.StateRoot[:]}
			c.anchor = c.base
		}
		c.latest = image.Frontier.ResultingUC
	}
	frontierEpoch := uint64(0)
	if c.latest != nil {
		frontierEpoch = c.latest.GetRootEpoch()
	}
	entries := make(map[string]configuredprogress.JournalEntry)
	for _, e := range image.Candidates {
		if e.Certified {
			entries[string(e.Candidate.Hash)] = e
		}
	}
	for _, o := range image.Observations {
		if image.Frontier != nil && image.Frontier.Anchor != nil && c.latest != nil && rootPositionAtOrBefore(o.UC.GetRootEpoch(), o.UC.GetRootRoundNumber(), frontierEpoch, image.Frontier.Anchor.Round) {
			// Pruning may retain an older certificate solely because it
			// authorizes a hot local proposal. The frontier already covers
			// its body; it is not the recovery target.
			continue
		}
		if o.Unresolved {
			return recoveryChain{}, fmt.Errorf("%w: missing certified body %x at round %d", ErrRecoveryUnavailable, o.TargetHash, o.UC.GetRoundNumber())
		}
		c.latest = o.UC
		if len(o.TargetHash) == 0 {
			continue
		}
		e, ok := entries[string(o.TargetHash)]
		if !ok {
			return recoveryChain{}, fmt.Errorf("%w: missing certified body %x", ErrRecoveryUnavailable, o.TargetHash)
		}
		c.anchor = shardnode.BlockRef{Number: e.Candidate.Number, Hash: e.Candidate.Hash, StateRoot: e.Candidate.StateRoot}
	}
	if c.latest != nil && c.anchor.Number > 0 && !bytes.Equal(c.latest.InputRecord.Hash, c.anchor.StateRoot) {
		return recoveryChain{}, fmt.Errorf("%w: quiet tail state differs from retained anchor %x; certified source body may be missing", ErrRecoveryUnavailable, c.anchor.Hash)
	}
	// Walk the target's ancestors, not all candidates. A same-height side
	// branch remains inert even when its payload is present locally.
	cur := c.anchor
	for cur.Number > c.base.Number {
		if len(c.blocks) >= r.walkLimit() {
			return recoveryChain{}, fmt.Errorf("%w: target %x exceeds %d retained ancestors", ErrRecoveryBudget, c.anchor.Hash, r.walkLimit())
		}
		e, ok := entries[string(cur.Hash)]
		if !ok {
			return recoveryChain{}, fmt.Errorf("%w: missing certified ancestor %x at height %d", ErrRecoveryUnavailable, cur.Hash, cur.Number)
		}
		b := e.Candidate
		if b.Number != cur.Number || !bytes.Equal(b.StateRoot, cur.StateRoot) || b.ParentNumber+1 != b.Number {
			return recoveryChain{}, fmt.Errorf("%w: broken certified link at %x", ErrRecoveryConflict, b.Hash)
		}
		c.blocks = append(c.blocks, e)
		cur = shardnode.BlockRef{Number: b.ParentNumber, Hash: b.ParentHash, StateRoot: b.ParentState}
	}
	if !equalRef(cur, c.base) {
		return recoveryChain{}, fmt.Errorf("%w: certified chain does not reach retained frontier from %x", ErrRecoveryConflict, c.anchor.Hash)
	}
	for i, j := 0, len(c.blocks)-1; i < j; i, j = i+1, j-1 {
		c.blocks[i], c.blocks[j] = c.blocks[j], c.blocks[i]
	}
	for i, e := range c.blocks {
		c.byHash[string(e.Candidate.Hash)] = i + 1
	}
	return c, nil
}

func rootPositionAfter(epoch, round, otherEpoch, otherRound uint64) bool {
	return epoch > otherEpoch || epoch == otherEpoch && round > otherRound
}

func rootPositionAtOrBefore(epoch, round, otherEpoch, otherRound uint64) bool {
	return epoch < otherEpoch || epoch == otherEpoch && round <= otherRound
}

func (r *ExecutionRecovery) walkLimit() int {
	if r.JournalLimits.Candidates > 0 && r.JournalLimits.Candidates <= configuredprogress.MaxJournalCandidates {
		return r.JournalLimits.Candidates
	}
	return configuredprogress.MaxJournalCandidates
}

func (r *ExecutionRecovery) limits() RecoveryLimits {
	l := r.Limits
	if l.Blocks <= 0 || l.Bytes <= 0 || l.Deadline <= 0 || l.Retries < 0 {
		return DefaultRecoveryLimits()
	}
	return l
}

func equalRef(a, b shardnode.BlockRef) bool {
	return a.Number == b.Number && bytes.Equal(a.Hash, b.Hash) && bytes.Equal(a.StateRoot, b.StateRoot)
}

func (c recoveryChain) index(ref shardnode.BlockRef) (int, bool) {
	if equalRef(ref, c.base) {
		return 0, true
	}
	i := c.byHash[string(ref.Hash)]
	if i == 0 {
		return 0, false
	}
	b := c.blocks[i-1].Candidate
	return i, b.Number == ref.Number && bytes.Equal(b.StateRoot, ref.StateRoot)
}

func (r *ExecutionRecovery) ancestry(ctx context.Context, c recoveryChain, head shardnode.BlockRef) (int, error) {
	for n := 0; n <= r.walkLimit(); n++ {
		if i, ok := c.index(head); ok {
			return i, nil
		}
		if head.Number == 0 {
			break
		}
		ref, parent, err := r.Executor.Header(ctx, head.Hash)
		if err != nil {
			return 0, fmt.Errorf("%w: missing executor header %x: %w", ErrRecoveryUnavailable, head.Hash, err)
		}
		if !equalRef(ref, head) {
			return 0, fmt.Errorf("%w: executor header identity changed at %x", ErrRecoveryIdentity, head.Hash)
		}
		head, _, err = r.Executor.Header(ctx, parent)
		if err != nil {
			return 0, fmt.Errorf("%w: missing executor parent header %x: %w", ErrRecoveryUnavailable, parent, err)
		}
	}
	return 0, fmt.Errorf("%w: no retained common ancestor with executor head", ErrRecoveryConflict)
}

func (r *ExecutionRecovery) status(ctx context.Context, label string, fn func() (shardnode.Status, error)) error {
	for attempt := 0; attempt <= r.limits().Retries; attempt++ {
		s, err := fn()
		if err == nil && s == shardnode.StatusValid {
			return nil
		}
		if s == shardnode.StatusInvalid {
			return fmt.Errorf("%w: %s returned INVALID: %v", ErrRecoveryConflict, label, err)
		}
		if attempt == r.limits().Retries {
			if err != nil && r.Log != nil {
				r.Log.WarnContext(ctx, "execution recovery deferred after retries", "operation", label, "error", err)
			}
			if err != nil {
				return fmt.Errorf("%w: %s remains %s after %d retries: %w", ErrRecoveryUnavailable, label, s, attempt, err)
			}
			return fmt.Errorf("%w: %s remains %s after %d retries", ErrRecoveryUnavailable, label, s, attempt)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(150 * time.Millisecond):
		}
	}
	return ErrRecoveryUnavailable
}

func (r *ExecutionRecovery) finality(ctx context.Context, c recoveryChain) (shardnode.BlockRef, error) {
	f, err := r.Executor.Finalized(ctx)
	if err != nil {
		return f, fmt.Errorf("%w: finalized identity unavailable: %w", ErrRecoveryUnavailable, err)
	}
	if _, ok := c.index(f); !ok {
		if f.Number < c.base.Number {
			// below what the journal retains: the archive holds the history in between, whether this block is on it is for replayPrefix to prove
			return f, fmt.Errorf("%w: %w: finalized %d/%x, retained base %d/%x", ErrRecoveryUnavailable, errBehindBase, f.Number, f.Hash, c.base.Number, c.base.Hash)
		}
		return f, fmt.Errorf("%w: finalized %d/%x is outside certified chain to %d/%x", ErrRecoveryConflict, f.Number, f.Hash, c.anchor.Number, c.anchor.Hash)
	}
	return f, nil
}

func (r *ExecutionRecovery) Recover(ctx context.Context, held *types.UnicityCertificate) (shardnode.BlockRef, error) {
	trace := r.startTrace("Recover")
	r.mu.Lock()
	defer r.mu.Unlock()
	defer trace.enter(r)()
	defer func() { trace.log(ctx, r.Log, held) }()
	ctx, cancel := context.WithTimeout(ctx, r.limits().Deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return shardnode.BlockRef{}, err
	}
	loadStart := time.Now()
	c, err := r.load(ctx)
	trace.load = time.Since(loadStart)
	if err != nil {
		// Acquisition needs somewhere to ask: hot-journal peers (a transport and at least one provider), or the authenticated archive. After
		// an assignment shrinks the set to {self} there are no peers, and the archive alone must still be tried; retired peers are never
		// used in its place.
		if !r.canAcquire() || !errors.Is(err, ErrRecoveryUnavailable) {
			return shardnode.BlockRef{}, err
		}
		acquireStart := time.Now()
		fetchErr := r.acquireMissing(ctx)
		trace.acquire, trace.acquired = time.Since(acquireStart), true
		if fetchErr != nil {
			trace.acquireErr = fetchErr.Error()
			if errors.Is(fetchErr, ErrRecoveryConflict) {
				// a proven conflict is not "certified input unavailable": health must tell them apart
				return shardnode.BlockRef{}, fmt.Errorf("peer catch-up after %v: %w", err, fetchErr)
			}
			return shardnode.BlockRef{}, fmt.Errorf("%w: peer catch-up: %w", err, fetchErr)
		}
		c, err = r.load(ctx)
		if err != nil {
			return shardnode.BlockRef{}, err
		}
	}
	if held != nil && c.latest != nil && rootPositionAfter(held.GetRootEpoch(), held.GetRootRoundNumber(), c.latest.GetRootEpoch(), c.latest.GetRootRoundNumber()) {
		return shardnode.BlockRef{}, fmt.Errorf("%w: held certificate is newer than durable journal", ErrRecoveryUnavailable)
	}
	chainStart := time.Now()
	head, chainErr := r.recoverChain(ctx, c, true)
	trace.chain = time.Since(chainStart)
	return head, chainErr
}

func (r *ExecutionRecovery) recoverChain(ctx context.Context, c recoveryChain, checkCurrent bool) (shardnode.BlockRef, error) {
	rpcStart := time.Now()
	head, err := r.Executor.Head(ctx)
	headTook := time.Since(rpcStart)
	if err != nil {
		return head, fmt.Errorf("%w: executor head RPC: %w", ErrRecoveryUnavailable, err)
	}
	finStart := time.Now()
	f, err := r.finality(ctx, c)
	if errors.Is(err, errBehindBase) {
		if err = r.replayPrefix(ctx, c, head, f); err != nil {
			return head, r.prefixRefused(ctx, c, head, f, err)
		}
		if head, err = r.Executor.Head(ctx); err != nil {
			return head, fmt.Errorf("%w: executor head RPC: %w", ErrRecoveryUnavailable, err)
		}
		f, err = r.finality(ctx, c)
	}
	if d := headTook + time.Since(finStart); d >= slowRecoveryStep && r.Log != nil {
		r.Log.LogAttrs(ctx, slog.LevelDebug, "recovery: slow executor reads", slog.Duration("head", headTook), slog.Duration("finality", time.Since(finStart)))
	}
	if err != nil {
		return head, err
	}
	if equalRef(head, c.anchor) {
		if !equalRef(f, c.anchor) {
			if err := r.commit(ctx, c.anchor); err != nil {
				return head, err
			}
		}
		return head, nil
	}
	// A descendant head may be speculative. It is never finalized by this
	// coordinator; the certified target is selected solely from the journal.
	common, err := r.ancestry(ctx, c, head)
	if err != nil {
		return head, err
	}
	if common == len(c.blocks) && head.Number > c.anchor.Number {
		return r.move(ctx, c.anchor, f, false)
	}
	// A locally built payload can be present in the engine with an unwitnessed
	// companion. Forkchoice alone would make that companion canonical, even
	// when the local build is an ancestor of the target. Replay the certified
	// suffix in that case so Verify imports each witnessed companion first.
	if !slices.ContainsFunc(c.blocks[common:], func(e configuredprogress.JournalEntry) bool {
		return e.Candidate.LocallyBuilt
	}) {
		// Try retained payloads first when a local build cannot be promoted.
		// Commit cannot rewind finality, and an exact reread resolves a lost reply.
		if err = r.commit(ctx, c.anchor); err == nil {
			return c.anchor, nil
		}
		if !errors.Is(err, ErrRecoveryUnavailable) {
			return head, err
		}
	}
	if err = r.admitHead(ctx, head); err != nil {
		return head, err
	}
	var used int64
	for i := common; i < len(c.blocks); i++ {
		if err := ctx.Err(); err != nil {
			return head, err
		}
		e := c.blocks[i].Candidate
		if i-common >= r.limits().Blocks {
			return head, fmt.Errorf("%w: replay suffix to %x exceeds %d blocks", ErrRecoveryBudget, c.anchor.Hash, r.limits().Blocks)
		}
		used += int64(len(e.Raw))
		if used > r.limits().Bytes {
			return head, fmt.Errorf("%w: suffix to %x exceeds %d bytes", ErrRecoveryBudget, c.anchor.Hash, r.limits().Bytes)
		}
		if f.Number > e.Number {
			return head, fmt.Errorf("%w: replay would move below finalized %d/%x", ErrRecoveryConflict, f.Number, f.Hash)
		}
		parent := c.base
		if i > 0 {
			b := c.blocks[i-1].Candidate
			parent = shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}
		}
		seal, sealErr := shardnode.SealHash(e.AuthorizingUC)
		if sealErr != nil {
			return head, fmt.Errorf("%w: authorizing seal for %x: %w", ErrRecoveryConflict, e.Hash, sealErr)
		}
		p := shardnode.RoundParams{Round: e.Round, Epoch: e.AuthorizingTR.Epoch, Timestamp: e.AuthorizingUC.UnicitySeal.Timestamp, SealHash: seal, Leader: e.AuthorizingTR.Leader, Parent: parent, AuthorizingCertificate: e.AuthorizingUC, AuthorizingTechnicalRecord: e.AuthorizingTR}
		b := shardnode.Block{Number: e.Number, Hash: e.Hash, ParentHash: e.ParentHash, StateRoot: e.StateRoot, Raw: e.Raw, BlockSize: e.BlockSize, StateSize: e.StateSize}
		verifyCtx := ctx
		if historical, ok := r.Executor.(interface {
			HistoricalContext(context.Context) context.Context
		}); ok {
			verifyCtx = historical.HistoricalContext(ctx)
		}
		if err := r.status(ctx, fmt.Sprintf("Verify %d/%x", e.Number, e.Hash), func() (shardnode.Status, error) { return r.Executor.Verify(verifyCtx, b, p) }); err != nil {
			return head, err
		}
		head, err = r.move(ctx, shardnode.BlockRef{Number: e.Number, Hash: e.Hash, StateRoot: e.StateRoot}, f, false)
		if err != nil {
			return head, err
		}
		if checkCurrent {
			next, loadErr := r.load(ctx)
			if loadErr != nil {
				return head, loadErr
			}
			if !equalRef(next.anchor, c.anchor) {
				return head, fmt.Errorf("%w: certified target changed during replay from %x to %x; retry with new target", ErrRecoveryUnavailable, c.anchor.Hash, next.anchor.Hash)
			}
		}
	}
	return r.move(ctx, c.anchor, f, true)
}

// acquireMissing asks configured shard peers for the exact certified suffix.
// A response is only a source of bytes: every link, both UC/TR pairs, the raw
// header hash, and adapter execution are checked before journal backfill.
func (r *ExecutionRecovery) acquireMissing(ctx context.Context) error {
	if r.Store == nil && r.snapshot == nil {
		return ErrRecoveryUnavailable
	}
	image, err := r.loadImage(ctx)
	if err != nil {
		return err
	}
	var target []byte
	for _, o := range image.Observations {
		if len(o.TargetHash) == 32 {
			target = o.TargetHash
		}
	}
	if len(target) != 32 {
		return fmt.Errorf("%w: no certified target hash to request", ErrRecoveryUnavailable)
	}
	partial, found := r.retainedChain(image)
	if !found {
		return fmt.Errorf("%w: no retained certified ancestor before target %x", ErrRecoveryUnavailable, target)
	}
	var quietHeld *types.UnicityCertificate
	if bytes.Equal(partial.anchor.Hash, target) && len(image.Observations) > 0 {
		latest := image.Observations[len(image.Observations)-1]
		if len(latest.TargetHash) == 0 && !bytes.Equal(latest.UC.InputRecord.Hash, partial.anchor.StateRoot) {
			target = nil
			quietHeld = latest.UC
		}
	}
	if bytes.Equal(partial.anchor.Hash, target) {
		return fmt.Errorf("%w: no retained certified ancestor before target %x", ErrRecoveryUnavailable, target)
	}
	finalized, finalErr := r.Executor.Finalized(ctx)
	if finalErr != nil {
		return fmt.Errorf("%w: reading finality before catch-up: %w", ErrRecoveryUnavailable, finalErr)
	}
	if finalized.Number <= partial.anchor.Number {
		if _, err = r.recoverChain(ctx, partial, false); err != nil {
			if errors.Is(err, ErrRecoveryConflict) {
				return fmt.Errorf("reaching retained ancestor %x: %w", partial.anchor.Hash, err)
			}
			return fmt.Errorf("%w: reaching retained ancestor %x: %w", ErrRecoveryUnavailable, partial.anchor.Hash, err)
		}
	}
	return r.fetchFromPeers(ctx, partial.anchor, target, false, quietHeld)
}

// retainedChain is the longest certified chain the journal holds behind its newest observations: all of it while the journal loads as
// a chain, else the chain behind a retained certificate whose body is still missing.
func (r *ExecutionRecovery) retainedChain(image configuredprogress.JournalSnapshot) (recoveryChain, bool) {
	for end := len(image.Observations); end >= 0; end-- {
		prefix := image
		prefix.Observations = image.Observations[:end]
		if c, err := r.chainFromImage(prefix); err == nil {
			return c, true
		}
	}
	return recoveryChain{}, false
}

// AcquireForCertificate fills a gap before the newer root certificate is
// admitted. It is invoked only after the normal root observation check has
// authenticated that certificate and found the stored predecessor missing.
func (r *ExecutionRecovery) AcquireForCertificate(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	trace := r.startTrace("AcquireForCertificate")
	r.mu.Lock()
	defer r.mu.Unlock()
	defer trace.enter(r)()
	defer func() { trace.log(ctx, r.Log, uc) }()
	ctx, cancel := context.WithTimeout(ctx, r.limits().Deadline)
	defer cancel()
	if _, err := rootinput.AuthenticateObservationV2(ctx, r.Context.Observation, uc, tr); err != nil {
		return err
	}
	if uc.InputRecord == nil || len(uc.InputRecord.BlockHash) != 0 && len(uc.InputRecord.BlockHash) != 32 {
		return fmt.Errorf("%w: gap target has invalid block hash", ErrRecoveryUnavailable)
	}
	c, err := r.load(ctx)
	if err != nil {
		if !errors.Is(err, ErrRecoveryUnavailable) {
			return err
		}
		if fetchErr := r.acquireMissing(ctx); fetchErr != nil {
			return fetchErr
		}
		return nil
	}
	finalized, finalErr := r.Executor.Finalized(ctx)
	if finalErr != nil {
		return fmt.Errorf("%w: reading finality before catch-up: %w", ErrRecoveryUnavailable, finalErr)
	}
	if finalized.Number <= c.anchor.Number {
		if _, err = r.recoverChain(ctx, c, true); err != nil {
			return err
		}
	}
	return r.fetchFromPeers(ctx, c.anchor, uc.InputRecord.BlockHash, true, uc)
}

func (r *ExecutionRecovery) fetchFromPeers(ctx context.Context, after shardnode.BlockRef, target []byte, advance bool, expected *types.UnicityCertificate) error {
	limits := r.TransportLimits
	if limits.MaxBlocks == 0 {
		limits = shardnode.DefaultJournalTransportLimits()
	}
	var last error
	var spent int64
	for index, provider := range r.providerList() {
		if index >= 4 {
			break
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		req := shardnode.JournalFetchRequest{TargetHash: target, AfterHash: after.Hash}
		if len(target) == 0 && expected != nil {
			req.HeldRound = expected.GetRoundNumber()
			req.HeldIdentity, _ = expected.InputRecord.Bytes()
		}
		var entries []shardnode.JournalFetchEntry
		var fetchErr error
		fetchStart := time.Now()
		if r.fetch != nil {
			entries, fetchErr = r.fetch(ctx, provider, req)
		} else {
			entries, fetchErr = shardnode.RequestJournalEntries(ctx, r.Host, provider, req, limits)
		}
		if r.Log != nil {
			attrs := []slog.Attr{slog.String("provider", provider.String()), slog.Duration("took", time.Since(fetchStart)), slog.Int("entries", len(entries))}
			if fetchErr != nil {
				attrs = append(attrs, slog.String("err", fetchErr.Error()))
			}
			r.Log.LogAttrs(ctx, slog.LevelDebug, "recovery: journal fetch from a peer", attrs...)
		}
		if fetchErr != nil {
			last = fetchErr
			continue
		}
		for _, entry := range entries {
			spent += int64(len(entry.Block.Raw))
		}
		if spent > 2*r.limits().Bytes {
			return fmt.Errorf("%w: total peer fetch bytes exceed %d", ErrRecoveryUnavailable, 2*r.limits().Bytes)
		}
		if expected != nil {
			if len(entries) == 0 || entries[len(entries)-1].ResultingUC == nil {
				last = fmt.Errorf("provider %s omitted terminal certificate", provider)
				continue
			}
			want, _ := types.Cbor.Marshal(expected)
			got, _ := types.Cbor.Marshal(entries[len(entries)-1].ResultingUC)
			if len(target) != 0 && !bytes.Equal(want, got) {
				last = fmt.Errorf("provider %s returned another terminal certificate", provider)
				continue
			}
			if len(target) == 0 && (!bytes.Equal(entries[len(entries)-1].Block.StateRoot, expected.InputRecord.Hash) || rootinput.CheckEpochCertificates(entries[len(entries)-1].ResultingUC, expected) != nil) {
				last = fmt.Errorf("provider %s returned a source incompatible with held quiet certificate", provider)
				continue
			}
		}
		actualTarget := target
		if len(actualTarget) == 0 && len(entries) > 0 {
			actualTarget = entries[len(entries)-1].Block.Hash
		}
		if _, err := r.catchUpRoomFor(ctx, len(entries), target); err != nil {
			return err
		}
		if err := r.admitFetched(ctx, after, actualTarget, entries, advance, "peer_recovery"); err == nil {
			return nil
		} else {
			// A peer controls its response bytes. Never propagate its conflict or
			// budget classification into the local terminal-stop classifier.
			// Durable store faults are local and retain their original class.
			if errors.Is(err, configuredprogress.ErrBounds) || errors.Is(err, configuredprogress.ErrConflict) || errors.Is(err, configuredprogress.ErrUntrusted) {
				return err
			}
			last = fmt.Errorf("provider %s: %v", provider, err)
		}
	}
	if r.FetchArchive != nil {
		return r.archiveFallback(ctx, after, target, advance, expected, last)
	}
	if last != nil {
		return fmt.Errorf("%w: target %x unavailable from %d peers: %v", ErrRecoveryUnavailable, target, len(r.providerList()), last)
	}
	return fmt.Errorf("%w: target %x unavailable from %d peers", ErrRecoveryUnavailable, target, len(r.providerList()))
}

// archiveFallback asks the archive for the suffix the peers could not supply. A suffix longer than one recovery, or one whose newest
// blocks are not archived yet, goes on as a long catch-up when one is wired (#769); a refusal of the data itself keeps its class.
func (r *ExecutionRecovery) archiveFallback(ctx context.Context, after shardnode.BlockRef, target []byte, advance bool, expected *types.UnicityCertificate, peerErr error) error {
	catchUp := r.ArchiveCatchUp != nil
	entries, archiveErr := r.FetchArchive(ctx, after, target)
	if archiveErr == nil && catchUp {
		// A suffix one recovery could take may still not fit the journal while the frontier lags: admitting it would stop half way
		// (or at the journal's bounds); the catch-up pages it instead.
		if room, err := r.catchUpRoom(ctx, len(entries)); err != nil {
			return err
		} else if !room {
			return r.catchUpPage(ctx, after, target, expected, advance)
		}
	}
	if archiveErr == nil {
		archiveErr = r.admitArchive(ctx, after, target, entries, advance)
	}
	if archiveErr == nil {
		return nil
	}
	if errors.Is(archiveErr, ErrRecoveryBudget) {
		if catchUp {
			return r.catchUpPage(ctx, after, target, expected, advance)
		}
		return r.archiveBudgetUnavailable(ctx, target, archiveErr)
	}
	if errors.Is(archiveErr, ErrRecoveryInvalid) || errors.Is(archiveErr, ErrRecoveryConflict) {
		return archiveErr
	}
	if catchUp {
		return r.catchUpPage(ctx, after, target, expected, advance)
	}
	if peerErr != nil {
		return fmt.Errorf("%w: target %x unavailable from peers (%v) and archive: %v", ErrRecoveryUnavailable, target, peerErr, archiveErr)
	}
	return fmt.Errorf("%w: target %x unavailable from peers and archive: %v", ErrRecoveryUnavailable, target, archiveErr)
}

func (r *ExecutionRecovery) archiveBudgetUnavailable(ctx context.Context, target []byte, err error) error {
	retryErr := fmt.Errorf("%w: archive recovery budget exceeded for target %x: %v", ErrRecoveryUnavailable, target, err)
	if r.Log != nil {
		r.Log.WarnContext(ctx, "archive recovery deferred", "target", fmt.Sprintf("%x", target), "error", retryErr)
	}
	return retryErr
}

func (r *ExecutionRecovery) admitArchive(ctx context.Context, after shardnode.BlockRef, target []byte, entries []shardnode.JournalFetchEntry, advance bool) error {
	if err := r.admitFetched(ctx, after, target, entries, advance, "archive_recovery"); err != nil {
		return err
	}
	if r.Log != nil {
		r.Log.InfoContext(ctx, "certificate suffix recovered", slog.String("source", "archive_recovery"), slog.String("target", fmt.Sprintf("%x", target)))
	}
	return nil
}

func (r *ExecutionRecovery) admitFetched(ctx context.Context, after shardnode.BlockRef, target []byte, entries []shardnode.JournalFetchEntry, advance bool, source string) error {
	if len(entries) == 0 || len(entries) > r.limits().Blocks {
		return fmt.Errorf("%w: peer suffix block count", ErrRecoveryBudget)
	}
	if !bytes.Equal(entries[len(entries)-1].Block.Hash, target) {
		return fmt.Errorf("%w: peer suffix ends at %x, requested %x", ErrRecoveryConflict, entries[len(entries)-1].Block.Hash, target)
	}
	parent := after
	if r.Prefetch != nil {
		defer r.Prefetch(ctx, entries)()
	}
	f, err := r.Executor.Finalized(ctx)
	if err != nil {
		return fmt.Errorf("%w: finalized identity: %w", ErrRecoveryUnavailable, err)
	}
	// The byte budget is judged before anything is admitted (bft-core#1480): a suffix refused half way had already moved the executor's head
	// and the journal, and the catch-up that follows a budget refusal plans from the old anchor again.
	var total int64
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := checkEntryBounds(e); err != nil {
			return err
		}
		total += int64(len(e.Block.Raw))
		if total > r.limits().Bytes {
			return fmt.Errorf("%w: peer suffix exceeds byte limit", ErrRecoveryBudget)
		}
	}
	// The archive catch-up page is committed as one journal transaction (bft-core#1867):
	// either the whole page is durable or none of it is. Every entry is still
	// verified before anything is written. Other recovery paths keep the per-block
	// write order, and the live path is unchanged.
	batch := source == "archive_catchup"
	if batch {
		enrichFetchedQuality(entries)
	}
	var fetched []configuredprogress.FetchedJournalEntry
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		b := e.Block
		if _, _, err := r.verifyFetched(ctx, parent, e); err != nil {
			return err
		}
		candidate := configuredprogress.JournalCandidate{Round: e.Round, Number: b.Number, ParentNumber: parent.Number, Hash: b.Hash, StateRoot: b.StateRoot, ParentHash: b.ParentHash, ParentState: e.ParentState, Raw: b.Raw, BlockSize: b.BlockSize, StateSize: b.StateSize, AuthorizingUC: e.AuthorizingUC, AuthorizingTR: e.AuthorizingTR}
		if batch {
			fetched = append(fetched, configuredprogress.FetchedJournalEntry{Candidate: candidate, ResultUC: e.ResultingUC, ResultTR: e.ResultingTR})
		} else if err := r.retainFetched(ctx, candidate, e, advance); err != nil {
			return err
		}
		if !batch && r.Log != nil {
			r.Log.InfoContext(ctx, "certificate admitted", slog.String("source", source),
				slog.String("block", fmt.Sprintf("%x", b.Hash)), slog.Uint64("height", b.Number),
				slog.Uint64("round", e.ResultingUC.GetRoundNumber()), slog.Uint64("rootRound", e.ResultingUC.GetRootRoundNumber()))
		}
		ref := shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}
		if b.Number <= f.Number {
			known, _, headerErr := r.Executor.Header(ctx, b.Hash)
			if headerErr != nil && (ctx.Err() != nil || readTimedOut(headerErr)) {
				// a read that ended with the call, or timed out (the executor client's own deadline), proves nothing about the block: only a
				// successful read that contradicts is a conflict (bft-core#1481). A header the client does not have stays as it was.
				return fmt.Errorf("%w: reading the header of fetched block %d/%x: %w", ErrRecoveryUnavailable, b.Number, b.Hash, headerErr)
			}
			if headerErr != nil || !equalRef(known, ref) {
				return fmt.Errorf("%w: fetched block %d/%x lies below finalized %d/%x but its exact header is unavailable: %v", ErrRecoveryConflict, b.Number, b.Hash, f.Number, f.Hash, headerErr)
			}
			parent = ref
			continue
		}
		parent, err = r.move(ctx, ref, f, false)
		if err != nil {
			return err
		}
	}
	if batch {
		if err := ctx.Err(); err != nil {
			return err
		}
		commitErr := func() error {
			if !advance {
				return r.Store.CommitFetchedPage(ctx, r.Context, r.JournalLimits, fetched, advance)
			}
			release, gateErr := r.Gate.Hold(ctx, "journal-peer-admission")
			if gateErr != nil {
				return gateErr
			}
			defer release()
			return r.Store.CommitFetchedPage(ctx, r.Context, r.JournalLimits, fetched, advance)
		}()
		if commitErr != nil {
			if errors.Is(commitErr, configuredprogress.ErrConflict) {
				return fmt.Errorf("%w: fetched page conflicts with retained journal: %w", ErrRecoveryUnavailable, commitErr)
			}
			return fmt.Errorf("%w: retaining fetched page: %w", ErrRecoveryUnavailable, commitErr)
		}
		if r.Log != nil {
			for _, e := range entries {
				b := e.Block
				r.Log.InfoContext(ctx, "certificate admitted", slog.String("source", source),
					slog.String("block", fmt.Sprintf("%x", b.Hash)), slog.Uint64("height", b.Number),
					slog.Uint64("round", e.ResultingUC.GetRoundNumber()), slog.Uint64("rootRound", e.ResultingUC.GetRootRoundNumber()))
			}
		}
	}
	return nil
}

// enrichFetchedQuality fills a missing authorizing pair from the previous
// entry's resulting record of the same certificate (a block can hold two records).
func enrichFetchedQuality(entries []shardnode.JournalFetchEntry) {
	for i := 1; i < len(entries); i++ {
		prev, cur := entries[i-1], entries[i]
		if len(cur.AuthorizingTR.QualityPair) != 0 || len(prev.ResultingTR.QualityPair) == 0 {
			continue
		}
		a, errA := types.Cbor.Marshal(prev.ResultingUC)
		b, errB := types.Cbor.Marshal(cur.AuthorizingUC)
		if errA == nil && errB == nil && bytes.Equal(a, b) {
			tr := *cur.AuthorizingTR
			tr.QualityPair = bytes.Clone(prev.ResultingTR.QualityPair)
			entries[i].AuthorizingTR = &tr
		}
	}
}

// fitJournalBytes cuts a page at the journal's remaining encoded byte budget (#1867).
func (r *ExecutionRecovery) fitJournalBytes(entries []shardnode.JournalFetchEntry, target []byte) ([]shardnode.JournalFetchEntry, error) {
	if r.JournalLimits.Bytes <= 0 || r.Store == nil {
		return entries, nil
	}
	_, _, used, err := r.Store.JournalUsage()
	if err != nil {
		return nil, fmt.Errorf("%w: reading journal usage for target %x: %w", ErrRecoveryUnavailable, target, err)
	}
	budget := r.JournalLimits.Bytes - used
	var total int64
	for i, e := range entries {
		b := e.Block
		candidate := configuredprogress.JournalCandidate{Round: e.Round, Number: b.Number, ParentNumber: b.Number - 1, Hash: b.Hash, StateRoot: b.StateRoot, ParentHash: b.ParentHash, ParentState: e.ParentState, Raw: b.Raw, BlockSize: b.BlockSize, StateSize: b.StateSize, AuthorizingUC: e.AuthorizingUC, AuthorizingTR: e.AuthorizingTR}
		size, sizeErr := configuredprogress.FetchedEntryBytes(candidate, e.ResultingUC, e.ResultingTR)
		if sizeErr != nil {
			return entries, nil // verification classifies malformed entries
		}
		if total+size > budget {
			return entries[:i], nil
		}
		total += size
	}
	return entries, nil
}

func (r *ExecutionRecovery) retainFetched(ctx context.Context, candidate configuredprogress.JournalCandidate, e shardnode.JournalFetchEntry, advance bool) error {
	b := e.Block
	if err := r.Store.PutHistoricalCertifiedJournalCandidate(ctx, r.Context, r.JournalLimits, candidate, e.ResultingUC, e.ResultingTR); err != nil {
		if errors.Is(err, configuredprogress.ErrConflict) {
			return fmt.Errorf("%w: peer candidate metadata conflicts with retained body %x: %v", ErrRecoveryUnavailable, b.Hash, err)
		}
		return fmt.Errorf("%w: retaining fetched body %x: %w", ErrRecoveryUnavailable, b.Hash, err)
	}
	if advance {
		o, authErr := rootinput.AuthenticateHistoricalObservationV2(ctx, r.Context.Observation, e.ResultingUC, e.ResultingTR)
		if authErr != nil {
			return authErr
		}
		p, _, prepareErr := r.Store.PrepareObservation(ctx, r.Context, o)
		if prepareErr != nil {
			return fmt.Errorf("%w: preparing fetched certificate %x: %w", ErrRecoveryUnavailable, b.Hash, prepareErr)
		}
		release, gateErr := r.Gate.Hold(ctx, "journal-peer-admission")
		if gateErr != nil {
			return gateErr
		}
		_, _, gateErr = r.Store.CommitObservation(p)
		release()
		if gateErr != nil {
			return fmt.Errorf("%w: admitting fetched certificate %x: %w", ErrRecoveryUnavailable, b.Hash, gateErr)
		}
	} else if err := r.Store.BackfillJournalObservation(ctx, r.Context, r.JournalLimits, e.ResultingUC, e.ResultingTR); err != nil {
		return fmt.Errorf("%w: backfilling fetched certificate %x: %w", ErrRecoveryUnavailable, b.Hash, err)
	}
	return nil
}

// checkEntryBounds refuses a fetched entry whose body or identity fields are out of bounds.
func checkEntryBounds(e shardnode.JournalFetchEntry) error {
	b := e.Block
	if len(b.Raw) == 0 || len(b.Raw) > configuredprogress.MaxCandidateBytes || len(b.Hash) != 32 || len(b.StateRoot) != 32 || len(b.ParentHash) != 32 || len(e.ParentState) != 32 {
		return fmt.Errorf("%w: peer candidate has invalid body or identity bounds", ErrRecoveryUnavailable)
	}
	return nil
}

// verifyFetched is the part of admitting a fetched entry that touches no store: the link to parent, both certificate pairs against the
// historical context, the certificate/body association, the block binding and the execution client's Verify. Replaying the archived prefix
// below the journal's base shares it with admission (#843); admission then writes the entry, the prefix replay does not.
func (r *ExecutionRecovery) verifyFetched(ctx context.Context, parent shardnode.BlockRef, e shardnode.JournalFetchEntry) (shardnode.Block, shardnode.RoundParams, error) {
	return r.checkFetched(ctx, parent, e, false)
}

// verifyHeld is verifyFetched for a block the execution client already holds in its canonical chain: every check of the archive entry and the
// local block binding (header hash recomputed from the body, the witnessed companion against the authorization and the derived root input)
// is made, and only the import is left out, because there is nothing to execute (bft-core#1502).
func (r *ExecutionRecovery) verifyHeld(ctx context.Context, parent shardnode.BlockRef, e shardnode.JournalFetchEntry) error {
	b, _, err := r.checkFetched(ctx, parent, e, true)
	if err != nil {
		return err
	}
	// The companion the client stored for this block is not the archive's: the witness it holds has to verify against the certified state root
	// (a local build can have the same hash and no witness). If it does not, recovery stays unavailable before it passes the block; a block
	// the client cannot prove cannot be repaired by an import either, its parent accounting being out of reach.
	ref := shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}
	if err := r.Executor.CheckParentWitness(ctx, ref); err != nil {
		return fmt.Errorf("%w: the witness the client holds for skipped block %d/%x: %w", ErrRecoveryUnavailable, ref.Number, ref.Hash, err)
	}
	return nil
}

// pairWrite is the one write of the prefix replay to the client's head and finality. Under the shared gate it reads the live pair first:
// a pair that is neither the one the plan expects nor the result of this very write means that something else moved the client since it was
// sampled, and the plan is dropped (ErrRecoveryUnavailable; the next recovery samples again), because Ureth accepts a lower finalized block on
// a forkchoice with the same head. Before each retry the live pair is compared with the wanted one again, so a reply that was lost is
// recognized as applied and not sent twice. commit selects Commit (head and finality both the target) over RecoveryForkchoice.
func (r *ExecutionRecovery) pairWrite(ctx context.Context, expHead, expFin, wantHead, wantFin shardnode.BlockRef, commit bool) error {
	release, err := r.Gate.Hold(ctx, "journal-recovery-prefix-write")
	if err != nil {
		return err
	}
	defer release()
	if commit {
		wantFin = wantHead
	}
	var drift error
	rpcValid := false // the write RPC itself answered VALID with no error (not a state that was found already applied)
	err = r.status(ctx, fmt.Sprintf("prefix write head %x finalized %x", wantHead.Hash, wantFin.Hash), func() (shardnode.Status, error) {
		head, he := r.Executor.Head(ctx)
		fin, fe := r.Executor.Finalized(ctx)
		if he != nil || fe != nil {
			return shardnode.StatusSyncing, errors.Join(he, fe)
		}
		if equalRef(head, wantHead) && equalRef(fin, wantFin) {
			return shardnode.StatusValid, nil // already applied
		}
		if !equalRef(head, expHead) || !equalRef(fin, expFin) {
			drift = fmt.Errorf("%w: the client's head and finality are %d/%x and %d/%x, the plan expected %d/%x and %d/%x: the plan is abandoned and sampled again",
				ErrRecoveryUnavailable, head.Number, head.Hash, fin.Number, fin.Hash, expHead.Number, expHead.Hash, expFin.Number, expFin.Hash)
			return shardnode.StatusValid, nil
		}
		var st shardnode.Status
		var werr error
		if commit {
			st, werr = r.Executor.Commit(ctx, wantHead.Hash)
		} else {
			st, werr = r.Executor.RecoveryForkchoice(ctx, wantHead.Hash, wantFin.Hash)
		}
		rpcValid = st == shardnode.StatusValid && werr == nil
		return st, werr
	})
	if drift != nil {
		return drift
	}
	if err != nil && !errors.Is(err, ErrRecoveryUnavailable) {
		return err
	}
	head, readErr := r.Executor.Head(ctx)
	f, finalErr := r.Executor.Finalized(ctx)
	if verdict := readBackVerdict("prefix write", err, head, readErr, wantHead, f, finalErr, wantFin); verdict != errReadBackMatches {
		if rpcValid && err == nil && readErr == nil && finalErr == nil && equalRef(head, expHead) && equalRef(f, expFin) {
			// this write RPC answered VALID and a complete read-back shows exactly the old pair: the client did not apply the write. A pair found
			// applied on a retry after a lost reply is not this evidence (the first attempt may have applied and then been lost with a restart)
			return fmt.Errorf("%w: %w", errWriteIgnored, verdict)
		}
		return verdict
	}
	if r.Log != nil && wantFin.Number != expFin.Number {
		r.Log.InfoContext(ctx, "recovery: prefix replay wrote the client's head and finality",
			slog.Uint64("head", wantHead.Number), slog.Uint64("finalized", wantFin.Number), slog.Uint64("headBefore", expHead.Number), slog.Uint64("finalizedBefore", expFin.Number))
	}
	return nil
}

func (r *ExecutionRecovery) checkFetched(ctx context.Context, parent shardnode.BlockRef, e shardnode.JournalFetchEntry, held bool) (shardnode.Block, shardnode.RoundParams, error) {
	b := e.Block
	none := func(err error) (shardnode.Block, shardnode.RoundParams, error) {
		return shardnode.Block{}, shardnode.RoundParams{}, err
	}
	if b.Number != parent.Number+1 || !bytes.Equal(b.ParentHash, parent.Hash) || !bytes.Equal(e.ParentState, parent.StateRoot) {
		return none(fmt.Errorf("%w: peer suffix broken at %d/%x", ErrRecoveryConflict, b.Number, b.Hash))
	}
	if e.AuthorizingUC == nil || e.AuthorizingTR == nil || e.ResultingUC == nil || e.ResultingTR == nil {
		return none(fmt.Errorf("%w: missing original or resulting UC/TR for %x", ErrRecoveryUnavailable, b.Hash))
	}
	if err := r.authenticateFetchedCertificates(ctx, e); err != nil {
		return none(err)
	}
	if rootinput.CheckEpochCertificates(e.AuthorizingUC, e.ResultingUC) != nil || !rootPositionAfter(e.ResultingUC.GetRootEpoch(), e.ResultingUC.GetRootRoundNumber(), e.AuthorizingUC.GetRootEpoch(), e.AuthorizingUC.GetRootRoundNumber()) {
		return none(fmt.Errorf("%w: authorizing and resulting certificates for %x do not share a forward root history", ErrRecoveryConflict, b.Hash))
	}
	ir := e.ResultingUC.InputRecord
	if e.Round != e.AuthorizingTR.Round || ir == nil || ir.RoundNumber != e.Round || !bytes.Equal(ir.BlockHash, b.Hash) || !bytes.Equal(ir.Hash, b.StateRoot) {
		return none(fmt.Errorf("%w: certificate/body association for %x", ErrRecoveryConflict, b.Hash))
	}
	if !bytes.Equal(e.AuthorizingUC.InputRecord.Hash, parent.StateRoot) && parent.Number > 0 {
		return none(fmt.Errorf("%w: authorizing state differs from parent %x", ErrRecoveryConflict, parent.Hash))
	}
	seal, err := shardnode.SealHash(e.AuthorizingUC)
	if err != nil {
		return none(err)
	}
	p := shardnode.RoundParams{Round: e.Round, Epoch: e.AuthorizingTR.Epoch, Timestamp: e.AuthorizingUC.UnicitySeal.Timestamp, SealHash: seal, Leader: e.AuthorizingTR.Leader, Parent: parent, AuthorizingCertificate: e.AuthorizingUC, AuthorizingTechnicalRecord: e.AuthorizingTR}
	bindingCtx := ctx
	if historical, ok := r.Executor.(interface {
		HistoricalContext(context.Context) context.Context
	}); ok {
		bindingCtx = historical.HistoricalContext(ctx)
	}
	if held {
		if err := shardnode.RetryBlockBinding(bindingCtx, func(ctx context.Context) error { return r.Executor.CheckHeldBlock(ctx, b, p) }); err != nil {
			return none(r.bindingFailure(ctx, b, err))
		}
		return b, p, nil
	}
	verify := func() (shardnode.Status, error) { return r.Executor.Verify(bindingCtx, b, p) }
	importBlock := verify
	bind := func(ctx context.Context) error { return r.Executor.CheckBlockBinding(ctx, b, p) }
	if executor, ok := r.Executor.(interface {
		VerifyFetched(context.Context, shardnode.Block, shardnode.RoundParams) (shardnode.Status, error, error)
	}); ok {
		bind = func(ctx context.Context) error {
			status, verifyErr, bindingErr := executor.VerifyFetched(ctx, b, p)
			if bindingErr == nil {
				importBlock = func() (shardnode.Status, error) {
					importBlock = verify
					return status, verifyErr
				}
			}
			return bindingErr
		}
	}
	err = shardnode.RetryBlockBinding(bindingCtx, bind)
	if err != nil {
		return none(r.bindingFailure(ctx, b, err))
	}
	// A client that restarted alone answers SYNCING, with no error, to this import until its head is admitted again from this node's own
	// verification, and the shard node, which keeps running, did that only at its own start and in the replays above (bft-core#1491, #843).
	// This is the one place every fetched suffix passes (peers, archive, the long catch-up), so the admission is made here, once per
	// import, when the import is refused that way: a client that answers anything else (an error, VALID) is not asked. A failed admission
	// is the cause of every later answer of this import, also when status retries (production: Retries 3): the plain SYNCING says nothing.
	var admitErr error
	admitted := false
	verifyWithReadmission := func() (shardnode.Status, error) {
		s, err := importBlock()
		if admitErr != nil && (s != shardnode.StatusValid || err != nil) {
			return s, errors.Join(admitErr, err)
		}
		if s != shardnode.StatusSyncing || err != nil || admitted {
			return s, err
		}
		if a, ok := r.Executor.(HeadAdmitter); !ok || !a.PairEnabled() {
			return s, err
		}
		admitted = true
		if admitErr = r.admitHead(ctx, parent); admitErr != nil {
			return s, admitErr
		}
		return verify()
	}
	lastPlain := false
	counted := func() (shardnode.Status, error) {
		s, err := verifyWithReadmission()
		lastPlain = s == shardnode.StatusSyncing && err == nil && admitErr == nil
		return s, err
	}
	if err := r.status(ctx, fmt.Sprintf("fetched Verify %d/%x", b.Number, b.Hash), counted); err != nil {
		if lastPlain && errors.Is(err, ErrRecoveryUnavailable) {
			// the Engine import itself answered SYNCING, without an error, to its last attempt (a retry signal: the parent's accounting may be
			// missing, or the parent unknown, or the client syncing). A binding failure before the import, a transport error or a failed admission never carries this.
			err = fmt.Errorf("%w: %w", err, errParentAccountingRefused)
		}
		return none(err)
	}
	return b, p, nil
}

// authenticateFetchedCertificates overlaps the two independent historical
// authentications with one worker. The authorizing failure keeps precedence.
func (r *ExecutionRecovery) authenticateFetchedCertificates(ctx context.Context, e shardnode.JournalFetchEntry) error {
	checkCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var checks sync.WaitGroup
	var resultErr error
	checks.Go(func() {
		_, resultErr = rootinput.AuthenticateHistoricalObservationV2(checkCtx, r.Context.Observation, e.ResultingUC, e.ResultingTR)
	})
	_, authErr := rootinput.AuthenticateHistoricalObservationV2(checkCtx, r.Context.Observation, e.AuthorizingUC, e.AuthorizingTR)
	if authErr != nil {
		cancel()
	}
	checks.Wait()
	if authErr != nil {
		return fmt.Errorf("%w: original authorization for %x: %w", ErrRecoveryConflict, e.Block.Hash, authErr)
	}
	if resultErr != nil {
		return fmt.Errorf("%w: resulting certificate for %x: %w", ErrRecoveryConflict, e.Block.Hash, resultErr)
	}
	return nil
}

func (r *ExecutionRecovery) commit(ctx context.Context, target shardnode.BlockRef) error {
	release, err := r.Gate.Hold(ctx, "journal-recovery-commit")
	if err != nil {
		return err
	}
	defer release()
	err = r.status(ctx, fmt.Sprintf("Commit %x", target.Hash), func() (shardnode.Status, error) { return r.Executor.Commit(ctx, target.Hash) })
	if err != nil && !errors.Is(err, ErrRecoveryUnavailable) {
		return err
	}
	head, readErr := r.Executor.Head(ctx)
	f, finalErr := r.Executor.Finalized(ctx)
	if verdict := readBackVerdict("Commit", err, head, readErr, target, f, finalErr, target); verdict != errReadBackMatches {
		return verdict
	}
	return nil
}

func (r *ExecutionRecovery) move(ctx context.Context, target, finalized shardnode.BlockRef, commit bool) (shardnode.BlockRef, error) {
	if commit {
		if err := r.commit(ctx, target); err != nil {
			return shardnode.BlockRef{}, err
		}
		return target, nil
	}
	release, err := r.Gate.Hold(ctx, "journal-recovery-forkchoice")
	if err != nil {
		return shardnode.BlockRef{}, err
	}
	defer release()
	err = r.status(ctx, fmt.Sprintf("forkchoice %x", target.Hash), func() (shardnode.Status, error) {
		return r.Executor.RecoveryForkchoice(ctx, target.Hash, finalized.Hash)
	})
	if err != nil && !errors.Is(err, ErrRecoveryUnavailable) {
		return shardnode.BlockRef{}, err
	}
	head, readErr := r.Executor.Head(ctx)
	f, finalErr := r.Executor.Finalized(ctx)
	if verdict := readBackVerdict("forkchoice", err, head, readErr, target, f, finalErr, finalized); verdict != errReadBackMatches {
		return head, verdict
	}
	return head, nil
}

// errReadBackMatches is readBackVerdict's answer when both reads succeeded and show the expected identities.
var errReadBackMatches = errors.New("read-back matches")

// readBackVerdict judges the head and finality read back after an executor operation (Commit, forkchoice), the same for both. statusErr is what
// the operation itself ended with (nil for VALID). In this order (bft-core#1481): both reads succeeded and match, errReadBackMatches; the
// operation did not end VALID, its error; a read that succeeded and shows another identity is a proven mismatch, ErrRecoveryIdentity, whatever
// became of the other read; otherwise a read failed (the call ended, the client timed out, any other error), which proves nothing:
// ErrRecoveryUnavailable carrying the cause.
func readBackVerdict(op string, statusErr error, head shardnode.BlockRef, readErr error, wantHead, finalized shardnode.BlockRef, finalErr error, wantFinalized shardnode.BlockRef) error {
	if readErr == nil && finalErr == nil && equalRef(head, wantHead) && equalRef(finalized, wantFinalized) {
		return errReadBackMatches
	}
	if statusErr != nil {
		return statusErr
	}
	if readErr == nil && !equalRef(head, wantHead) || finalErr == nil && !equalRef(finalized, wantFinalized) {
		return fmt.Errorf("%w: %s returned VALID but head is %d/%x (read error %v) and finalized is %d/%x (read error %v), expected head %d/%x finalized %d/%x",
			ErrRecoveryIdentity, op, head.Number, head.Hash, readErr, finalized.Number, finalized.Hash, finalErr, wantHead.Number, wantHead.Hash, wantFinalized.Number, wantFinalized.Hash)
	}
	return fmt.Errorf("%w: reading head and finality after %s: %w", ErrRecoveryUnavailable, op, errors.Join(readErr, finalErr))
}

// readTimedOut is whether a read failed by its context ending or by a timeout, wherever in the chain it happened.
func readTimedOut(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.As(err, &netErr) && netErr.Timeout()
}

type recoveryTicket struct {
	anchor    shardnode.BlockRef
	rootEpoch uint64
	rootRound uint64
	sealHash  []byte
}

func (t recoveryTicket) Valid() bool { return len(t.anchor.Hash) == 32 }

func (r *ExecutionRecovery) Prepare(ctx context.Context, held *types.UnicityCertificate) (shardnode.ReadinessTicket, error) {
	if err := r.Freshness.Require(); err != nil {
		return nil, err
	}
	c, err := r.load(ctx)
	if err != nil {
		return nil, err
	}
	if c.latest != nil && (held == nil || held.GetRootEpoch() != c.latest.GetRootEpoch() || held.GetRootRoundNumber() != c.latest.GetRootRoundNumber() || held.UnicitySeal == nil || !bytes.Equal(held.UnicitySeal.Hash, c.latest.UnicitySeal.Hash)) {
		return nil, fmt.Errorf("%w: held certificate differs from latest durable journal observation", ErrRecoveryUnavailable)
	}
	head, err := r.Executor.Head(ctx)
	if err != nil {
		return nil, err
	}
	if !equalRef(head, c.anchor) {
		return nil, fmt.Errorf("%w: head %d/%x, certified %d/%x", ErrRecoveryIdentity, head.Number, head.Hash, c.anchor.Number, c.anchor.Hash)
	}
	if _, err = r.finality(ctx, c); err != nil {
		return nil, err
	}
	if err = r.Executor.CheckParentWitness(ctx, c.anchor); err != nil {
		return nil, fmt.Errorf("%w: parent witness for %d/%x: %w", ErrRecoveryUnavailable, c.anchor.Number, c.anchor.Hash, err)
	}
	var round uint64
	var epoch uint64
	if c.latest != nil {
		round = c.latest.GetRootRoundNumber()
		epoch = c.latest.GetRootEpoch()
	}
	var seal []byte
	if c.latest != nil {
		seal = bytes.Clone(c.latest.UnicitySeal.Hash)
	}
	return recoveryTicket{anchor: c.anchor, rootEpoch: epoch, rootRound: round, sealHash: seal}, nil
}

func (r *ExecutionRecovery) Revalidate(ctx context.Context, ticket shardnode.ReadinessTicket, held *types.UnicityCertificate) error {
	t, ok := ticket.(recoveryTicket)
	if !ok || !t.Valid() {
		return ErrRecoveryIdentity
	}
	if err := r.Freshness.Require(); err != nil {
		return err
	}
	c, err := r.load(ctx)
	if err != nil {
		return err
	}
	if !equalRef(t.anchor, c.anchor) || c.latest != nil && (t.rootEpoch != c.latest.GetRootEpoch() || t.rootRound != c.latest.GetRootRoundNumber() || held == nil || held.GetRootEpoch() != t.rootEpoch || held.GetRootRoundNumber() != t.rootRound || held.UnicitySeal == nil || !bytes.Equal(held.UnicitySeal.Hash, t.sealHash) || !bytes.Equal(c.latest.UnicitySeal.Hash, t.sealHash)) {
		return fmt.Errorf("%w: certified target changed", ErrRecoveryIdentity)
	}
	head, err := r.Executor.Head(ctx)
	if err != nil {
		return fmt.Errorf("%w: executor head RPC: %w", ErrRecoveryUnavailable, err)
	}
	if !equalRef(head, c.anchor) {
		return fmt.Errorf("%w: head %d/%x, certified %d/%x", ErrRecoveryIdentity, head.Number, head.Hash, c.anchor.Number, c.anchor.Hash)
	}
	_, err = r.finality(ctx, c)
	return err
}

var _ shardnode.JournalRecovery = (*ExecutionRecovery)(nil)
var _ shardnode.ChildReadiness = (*ExecutionRecovery)(nil)

// providerList is the peers to ask for a journal suffix: the source's current answer, else the fixed list.
func (r *ExecutionRecovery) providerList() []peer.ID {
	if r.ProviderSource != nil {
		return r.ProviderSource.Peers()
	}
	return r.Providers
}

// canAcquire: there is something to ask for a missing journal body: peers over a transport, or the authenticated archive source.
func (r *ExecutionRecovery) canAcquire() bool {
	peers := (r.Host != nil || r.fetch != nil) && len(r.providerList()) > 0
	return peers || r.FetchArchive != nil
}

// slowRecoveryStep is the duration from which an executor read inside recovery is logged.
const slowRecoveryStep = 50 * time.Millisecond

type recoveryHolder struct {
	op    string
	since time.Time
}

// recoveryTrace times one Recover or AcquireForCertificate call for the bft-core#728 trace: the wait for the coordinator's lock (and who held it), then the journal load,
// the peer catch-up it triggered (the part that dials other validators and the archive) and the chain recovery. Debug level; no behaviour change.
type recoveryTrace struct {
	op                   string
	asked, locked        time.Time
	holderOp             string
	holderFor            time.Duration
	load, acquire, chain time.Duration
	acquired             bool
	acquireErr           string
}

func (r *ExecutionRecovery) startTrace(op string) *recoveryTrace {
	t := &recoveryTrace{op: op, asked: time.Now()}
	if h := r.holder.Load(); h != nil {
		t.holderOp, t.holderFor = h.op, t.asked.Sub(h.since)
	}
	return t
}

// enter records that the lock is now held and returns the function that records its release.
func (t *recoveryTrace) enter(r *ExecutionRecovery) func() {
	t.locked = time.Now()
	me := &recoveryHolder{op: t.op, since: t.locked}
	r.holder.Store(me)
	return func() { r.holder.CompareAndSwap(me, nil) }
}

func (t *recoveryTrace) log(ctx context.Context, l *slog.Logger, uc *types.UnicityCertificate) {
	if l == nil {
		return
	}
	attrs := []slog.Attr{
		slog.String("op", t.op),
		slog.Duration("lockWait", t.locked.Sub(t.asked)), slog.Duration("total", time.Since(t.asked)),
		slog.Duration("load", t.load), slog.Duration("chain", t.chain),
	}
	if uc != nil {
		attrs = append(attrs, slog.Uint64("rootRound", uc.GetRootRoundNumber()), slog.Uint64("shardRound", uc.GetRoundNumber()))
	}
	if t.holderOp != "" {
		attrs = append(attrs, slog.String("holderWhenAsked", t.holderOp), slog.Duration("heldForWhenAsked", t.holderFor))
	}
	if t.acquired {
		attrs = append(attrs, slog.Duration("peerCatchUp", t.acquire))
		if t.acquireErr != "" {
			attrs = append(attrs, slog.String("peerCatchUpErr", t.acquireErr))
		}
	}
	l.LogAttrs(ctx, slog.LevelDebug, "recovery: call timing", attrs...)
}

// bindingFailure classes the failure of a block binding: a binding that cannot be checked yet (a source is missing) is retried later, one that
// is checked and wrong is invalid.
func (r *ExecutionRecovery) bindingFailure(ctx context.Context, b shardnode.Block, err error) error {
	if errors.Is(err, shardnode.ErrBlockBindingUnavailable) {
		if r.Log != nil {
			r.Log.WarnContext(ctx, "execution recovery deferred while local block binding is unavailable", "block", fmt.Sprintf("%x", b.Hash), "error", err)
		}
		return fmt.Errorf("%w: fetched block binding for %x: %w", ErrRecoveryUnavailable, b.Hash, err)
	}
	return fmt.Errorf("%w: fetched block binding for %x: %w", ErrRecoveryInvalid, b.Hash, err)
}

// errParentAccountingRefused marks a fetched block whose last Engine import attempt was answered SYNCING with no error, after the binding was
// checked and the admission, if one was needed, succeeded. A bare SYNCING is a retry signal and not proof of missing accounting (an unknown
// parent or an ordinary sync answer the same); it is the condition on which a forked head is tried back on the common block (bft-core#1502),
// whose result is then read back. It is not set by a binding that could not be checked, an RPC error on the last attempt, or a failed admission:
// those defer the rewind to a later clean pass.
var errParentAccountingRefused = errors.New("execution recovery: the Engine import was answered SYNCING")

// errWriteIgnored marks a prefix write whose own RPC answered VALID with no error and whose complete read-back shows exactly the pair it had before.
var errWriteIgnored = errors.New("execution recovery: the client accepted the write and kept its head and finality")
