// Package posreject is every root validator's side of the RejectResult of an abandoned election result (contracts#73): at each candidate proposal parent it discovers Election's open result at the EVM state the parent
// certified, collects the three-account witness, and once the proven facts make the result due (lost, or reserved
// storage.ResultReservationLifetimeProgress rounds ago) it hands the leader the control for exactly that parent and offers it to the other
// roots through the signed submission path. Nothing here decides anything: every voter judges the control by the full rule
// (storage/pos_control.go). RPC answers are discovery hints; only the witness verified against the certified state root counts.
//
// Nothing blocks the consensus loop, and nothing is persisted: Prepare starts bounded background work, Ready only reads the cache, and a
// restart rediscovers everything from chain state.
//
// In validator-registry mode (Config.VR, ristik/bft-core#1311) the same service builds RejectResult v2 instead: it discovers VR's open
// output at the parent's certified EVM state, collects the two-account witness (VR and the SealRegistry's progress, vrstate.BuildRejectWitness),
// checks it against the certified state root, and once the due table makes the output due (Expired for a Reserved or Published output at
// progress >= expiresAtProgress, Invalidated immediately) hands the leader the OutputRejected control under the VR tag.
package posreject

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/rpc"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/evm/pos/state"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
)

// Bounds. Every one of them is a cap on work or memory, never a correctness rule.
const (
	MaxCache       = 16  // prepared rejections retained
	MaxNegative    = 256 // contexts remembered as "nothing to reject here"
	MaxResolved    = 64  // results the committed root resolved
	MaxInflight    = 2   // witnesses being collected at once
	MaxWaiting     = 4   // contexts waiting for their certified EVM block to become visible
	VisibilityPoll = 250 * time.Millisecond
	// VisibilityBudget is how long one context waits for the execution client to serve the block its proofs are pinned to. A shard's
	// certified EVM block reaches a validator's client 3.7-8.6 s after its own timestamp (ristik/bft-core#1606), so a read that starts
	// right after the parent was added is early, not wrong: the witness is collected a few seconds later instead of failed.
	VisibilityBudget       = 12 * time.Second
	ProofBudget            = 5 * time.Second
	maxRootBlocks          = 256 // state root -> block hash memory (for quiet parents)
	maxWitnessWarnings     = 256
	witnessWarningInterval = time.Minute
	// Resubmit is how long a submitted rejection waits before the same one is offered again: a submission expires from the leaders'
	// queue after posSubmissionTTL rounds, and on a quiet chain the context it was built for can outlive it.
	Resubmit = time.Minute
)

// Proofs returns the eth_getProof source for one EVM block.
type Proofs func(blockHash [32]byte) evmstate.ProofSource

// RPCProofs retries a missing pinned block within the collection budget even if the visibility probe already saw its header.
func RPCProofs(client *rpc.Client) Proofs {
	return func(blockHash [32]byte) evmstate.ProofSource {
		return evmstate.RPCProofSource{Client: client, BlockHash: blockHash, RetryMissingBlock: true}
	}
}

// Visibility asks this root's execution client whether it can serve the proofs of one EVM block yet. nil means every certified block is
// assumed to be servable at once (tests, and a deployment without an execution client).
type Visibility func(ctx context.Context, blockHash [32]byte) (bool, error)

// Config wires a Service.
type Config struct {
	Deployment storage.PosDeployment
	Pins       evmstate.Pins
	Proofs     Proofs
	// Submit offers a ready rejection to every root (ConsensusManager.SubmitPosControl); nil only offers it to this root's own proposals.
	Submit func(ctx context.Context, control rctypes.PosControl, witness []byte) error
	// Open and Build are seams for tests (defaults evmstate.OpenResult and evmstate.BuildRejectWitness).
	Open  func(ctx context.Context, src evmstate.ProofSource, pins evmstate.Pins) ([32]byte, error)
	Build func(ctx context.Context, src evmstate.ProofSource, pins evmstate.Pins, resultID [32]byte) ([]byte, storage.RejectFacts, error)
	// VR, when set, makes the service build RejectResult v2 of a validator-registry generation over these pins (Pins and Election are
	// then unused, and Deployment.Custody is VR's address).
	VR *vrstate.Pins
	// Visible reports whether this root's execution client can already answer proofs at a block (evmstate.RPCBlockVisibility). A block
	// that is not there yet is waited for, not failed: see VisibilityBudget.
	Visible Visibility
	// VisibilityBudget overrides VisibilityBudget for this service (tests); zero keeps the constant.
	VisibilityBudget time.Duration
	// Ready, VR mode only, is the readyBitmap of an expiry (schema-v1 section 4.1: bit i, the i-th successor by ascending id, was ready):
	// presence only, never evidence (design 3.7.4). PoaElection parks the expired output's joiners whose bit is clear. The executor does
	// not judge it; nil gives an empty bitmap.
	Ready func(resultID [32]byte) uint16
	Log   *slog.Logger
	Now   func() time.Time
}

type entry struct {
	ctx       storage.RejectionContext
	prepared  storage.PreparedRejection
	submitted time.Time
}

type witnessWarning struct {
	result [32]byte
	class  string
}

var errOpenOutputMismatch = errors.New("posreject: discovery disagrees with the certified open output")

// attempt is one context's work: first waiting for its certified EVM block, then collecting the witness. The generation is what keeps a
// cancelled attempt's cleanup from erasing the attempt that replaced it.
type attempt struct {
	gen    uint64
	cancel context.CancelFunc
	proof  bool // the wait is over and this attempt owns a proof slot
}

// Service implements storage.RejectProposer.
type Service struct {
	cfg Config
	log *slog.Logger

	mu         sync.Mutex
	cache      []*entry
	negative   []storage.RejectionContext
	resolved   [][32]byte
	roots      map[[32]byte][32]byte
	rootsOrd   [][32]byte
	warnings   map[witnessWarning]time.Time
	attempts   map[storage.RejectionContext]*attempt
	nextGen    uint64
	collecting int
	slots      chan struct{}
	wg         sync.WaitGroup
}

var _ storage.RejectProposer = (*Service)(nil)

// New makes the service. It needs a proof source and the pinned election.
func New(cfg Config) (*Service, error) {
	if cfg.VR != nil {
		if cfg.Proofs == nil || cfg.VR.Registry == ([20]byte{}) || cfg.VR.SealRegistry == ([20]byte{}) {
			return nil, errors.New("posreject: a proof source and the pinned VR and SealRegistry are required")
		}
	} else if cfg.Proofs == nil || cfg.Pins.Election == ([20]byte{}) {
		return nil, errors.New("posreject: a proof source and a pinned election are required")
	}
	if cfg.Open == nil {
		cfg.Open = evmstate.OpenResult
	}
	if cfg.Build == nil {
		cfg.Build = evmstate.BuildRejectWitness
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Service{cfg: cfg, log: cfg.Log.With("component", "posreject"),
		roots: map[[32]byte][32]byte{}, warnings: map[witnessWarning]time.Time{}, attempts: map[storage.RejectionContext]*attempt{},
		slots: make(chan struct{}, MaxInflight)}, nil
}

// Wait waits for the collections in flight.
func (s *Service) Wait() { s.wg.Wait() }

// blockHashFor returns the EVM block hash proofs for the parent are fetched at: the certified block's, or for a quiet parent (no block hash
// in the input record) the block that certified the same state root earlier. The control still names the parent's own (zero) hash.
func (s *Service) blockHashFor(parent storage.EVMParent) ([32]byte, bool) {
	if parent.BlockHash != ([32]byte{}) {
		if _, known := s.roots[parent.StateRoot]; !known {
			if len(s.rootsOrd) >= maxRootBlocks {
				delete(s.roots, s.rootsOrd[0])
				s.rootsOrd = s.rootsOrd[1:]
			}
			s.roots[parent.StateRoot] = parent.BlockHash
			s.rootsOrd = append(s.rootsOrd, parent.StateRoot)
		}
		return parent.BlockHash, true
	}
	h, ok := s.roots[parent.StateRoot]
	return h, ok
}

func (s *Service) cachedLocked(ctx storage.RejectionContext) *entry {
	for _, e := range s.cache {
		if e.ctx == ctx {
			return e
		}
	}
	return nil
}

// Prepare implements storage.RejectProposer.
func (s *Service) Prepare(ctx storage.RejectionContext) {
	s.mu.Lock()
	// always learn the root -> block mapping: a later quiet parent carries the same root
	fetchAt, ok := s.blockHashFor(ctx.Parent)
	if !ok {
		s.mu.Unlock()
		return // a quiet parent whose state root this root never saw certified with a block: nothing to fetch proofs at
	}
	if e := s.cachedLocked(ctx); e != nil {
		resubmit := s.cfg.Submit != nil && s.cfg.Now().Sub(e.submitted) >= Resubmit
		if resubmit {
			e.submitted = s.cfg.Now()
		}
		prepared := e.prepared
		s.mu.Unlock()
		if resubmit {
			s.submit(prepared)
		}
		return
	}
	if _, busy := s.attempts[ctx]; busy || slices.Contains(s.negative, ctx) {
		s.mu.Unlock()
		return
	}
	// Only the context of the parent the next proposal names can be used (Ready matches it exactly), so a wait for an older parent is
	// wasted work: the oldest waiter gives up its place to the newer parent. Collectors are never evicted: a proof slot is already spent on
	// them and their contexts do not wait for anything.
	for s.waitingLocked() >= MaxWaiting && s.evictOldestWaiterLocked() {
	}
	if s.waitingLocked() >= MaxWaiting {
		s.mu.Unlock()
		return // MaxWaiting contexts are already waiting for their block: a later parent tries again
	}
	s.nextGen++
	a := &attempt{gen: s.nextGen}
	// the wait is created here, under the lock, so that a newer parent can give up this one before its goroutine ever runs
	vctx, vdone := context.WithTimeout(context.Background(), s.visibilityBudget())
	a.cancel = vdone
	s.attempts[ctx] = a
	s.mu.Unlock()
	s.wg.Add(1)
	go s.collect(vctx, ctx, a.gen, fetchAt)
}

// waitingLocked counts the attempts that are still waiting for their block.
func (s *Service) waitingLocked() int {
	n := 0
	for _, a := range s.attempts {
		if !a.proof {
			n++
		}
	}
	return n
}

// evictOldestWaiterLocked cancels the oldest attempt that is still waiting for its block (never one that owns a proof slot) and reports
// whether it found one. The order is the attempt generation over the live waiters -- at most MaxWaiting of them -- so a context that stopped
// waiting leaves nothing behind that could evict its own retry later.
func (s *Service) evictOldestWaiterLocked() bool {
	var oldest storage.RejectionContext
	var gen uint64
	found := false
	for ctx, a := range s.attempts {
		if a.proof || (found && a.gen >= gen) {
			continue
		}
		oldest, gen, found = ctx, a.gen, true
	}
	if !found {
		return false
	}
	s.attempts[oldest].cancel()
	delete(s.attempts, oldest)
	return true
}

// collect discovers the open result at the parent's EVM state and, when the witness shows it due, caches and offers the rejection. A source
// that fails leaves nothing behind (the next Prepare of the same context tries again); a result that is not due, or no result, is remembered
// for the context only: a newer EVM state is a new context.
func (s *Service) collect(vctx context.Context, ctx storage.RejectionContext, gen uint64, fetchAt [32]byte) {
	defer s.wg.Done()
	visible := s.awaitBlock(vctx, ctx, fetchAt)

	s.mu.Lock()
	a := s.attempts[ctx]
	if a == nil || a.gen != gen {
		s.mu.Unlock()
		return // superseded: whatever replaced this attempt owns the context now, and its cleanup is not ours
	}
	if !visible || vctx.Err() != nil {
		delete(s.attempts, ctx)
		s.mu.Unlock()
		a.cancel()
		return
	}
	select {
	case s.slots <- struct{}{}:
		a.proof = true
		s.collecting++
	default:
		delete(s.attempts, ctx)
		s.mu.Unlock()
		a.cancel()
		return // MaxInflight collections are running: a later parent tries again
	}
	s.mu.Unlock()
	defer func() {
		<-s.slots
		s.mu.Lock()
		s.collecting--
		if a2 := s.attempts[ctx]; a2 == a {
			delete(s.attempts, ctx)
		}
		s.mu.Unlock()
		a.cancel()
	}()

	cctx, cancel := context.WithTimeout(context.Background(), ProofBudget)
	defer cancel()
	src := s.cfg.Proofs(fetchAt)
	prepared, negative, err := s.build(cctx, src, ctx)

	s.mu.Lock()
	switch {
	case err != nil:
		s.mu.Unlock()
		s.warnWitnessFailure(prepared.ResultID, err)
		return
	case negative:
		if len(s.negative) >= MaxNegative {
			s.negative = s.negative[1:]
		}
		s.negative = append(s.negative, ctx)
		s.mu.Unlock()
		return
	}
	if len(s.cache) >= MaxCache {
		s.cache = s.cache[1:]
	}
	e := &entry{ctx: ctx, prepared: prepared, submitted: s.cfg.Now()}
	s.cache = append(s.cache, e)
	s.mu.Unlock()
	attrs := []any{"result", fmt.Sprintf("%x", prepared.ResultID), "attempt", ctx.Attempt, "registry", s.cfg.VR != nil}
	if s.cfg.VR != nil {
		// the reason and the ready bitmap this root built (#1303: an Expired rejection parks the joiners whose bit is clear)
		if d, err := recordcodec.DecodeOutputRejected(prepared.Control.Data); err == nil {
			attrs = append(attrs, "reason", d.Reason, "readyBitmap", fmt.Sprintf("0x%04x", d.ReadyBitmap))
		}
	}
	s.log.Info("election result due for rejection", attrs...)
	s.submit(prepared)
}

// errVisibility reports a certified EVM block this root's execution client could not serve within the visibility budget.
var errVisibility = errors.New("posreject: the certified EVM block is not visible to this root's execution client")

// awaitBlock waits until this root's execution client can serve proofs at the context's block: a certified EVM block the client has not
// imported yet is the ordinary case (#1606), and the witness is collected once it is there. It reports false only when the wait ran out or
// was superseded, and leaves nothing behind then: a newer parent collects its own witness.
func (s *Service) awaitBlock(ctx context.Context, rc storage.RejectionContext, block [32]byte) bool {
	if s.cfg.Visible == nil || s.cfg.VisibilityBudget < 0 {
		return true
	}
	waited := false
	for {
		ok, err := s.cfg.Visible(ctx, block)
		if ok {
			if waited {
				s.log.Info("the certified EVM block became visible to this root's execution client; collecting its witness now",
					"block", fmt.Sprintf("%x", block), "stateRoot", fmt.Sprintf("%x", rc.Parent.StateRoot))
			}
			return true
		}
		waited = true
		select {
		case <-ctx.Done():
			s.warnWitnessFailure([32]byte{}, errors.Join(errVisibility, err, fmt.Errorf("block %x of the parent %x", block, rc.Parent.StateRoot)))
			return false
		case <-time.After(VisibilityPoll):
		}
	}
}

func witnessFailureClass(id [32]byte, err error) string {
	switch {
	case errors.Is(err, errVisibility), errors.Is(err, evmstate.ErrProofBlockUnavailable):
		return "visibility"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, vrstate.ErrPins):
		return "pins"
	case errors.Is(err, errOpenOutputMismatch):
		return "open-output"
	case errors.Is(err, evmstate.ErrProof), errors.Is(err, evmstate.ErrWitness), errors.Is(err, vrstate.ErrState):
		return "verification"
	case id == ([32]byte{}):
		return "discovery"
	default:
		return "collection"
	}
}

func (s *Service) warnWitnessFailure(id [32]byte, err error) {
	key := witnessWarning{result: id, class: witnessFailureClass(id, err)}
	now := s.cfg.Now()
	s.mu.Lock()
	if last, ok := s.warnings[key]; ok && now.Sub(last) < witnessWarningInterval {
		s.mu.Unlock()
		return
	}
	if len(s.warnings) >= maxWitnessWarnings {
		for k, last := range s.warnings {
			if now.Sub(last) >= witnessWarningInterval {
				delete(s.warnings, k)
			}
		}
		if len(s.warnings) >= maxWitnessWarnings {
			s.mu.Unlock()
			return
		}
	}
	s.warnings[key] = now
	s.mu.Unlock()
	result := "unknown"
	if id != ([32]byte{}) {
		result = fmt.Sprintf("%x", id)
	}
	s.log.Warn("rejection witness not collected; retried at a later parent", "result", result, "class", key.class, "error", err)
}

// visibilityBudget is how long this service waits for a certified block to become visible: the constant, or the tests' override.
func (s *Service) visibilityBudget() time.Duration {
	if s.cfg.VisibilityBudget > 0 {
		return s.cfg.VisibilityBudget
	}
	return VisibilityBudget
}

func (s *Service) build(ctx context.Context, src evmstate.ProofSource, rc storage.RejectionContext) (storage.PreparedRejection, bool, error) {
	if s.cfg.VR != nil {
		return s.buildVR(ctx, src, rc)
	}
	var out storage.PreparedRejection
	id, err := s.cfg.Open(ctx, src, s.cfg.Pins)
	if err != nil {
		return out, false, err
	}
	if id == ([32]byte{}) || s.isResolved(id) {
		return out, true, nil
	}
	out.ResultID = id
	witness, f, err := s.cfg.Build(ctx, src, s.cfg.Pins, id)
	if err != nil {
		return out, false, err
	}
	if f.ResultID != id || !f.Reserved || !f.Unresolved || !f.Bound || !f.NoInstalledSession || !storage.RejectDue(f) {
		return out, true, nil
	}
	dep := s.cfg.Deployment
	c := rctypes.PosControl{Network: dep.RootNetwork, ChainID: dep.ChainID, Custody: dep.Custody, Op: rctypes.OpRejectResult,
		WitnessHash: sha256.Sum256(witness), Data: append([]byte(nil), id[:]...),
		Reject: &rctypes.RejectContext{PredecessorBodyID: rc.Predecessor, Attempt: rc.Attempt, EVMBlockHash: rc.Parent.BlockHash,
			EVMStateRoot: rc.Parent.StateRoot}}
	if err := c.Validate(); err != nil {
		return out, false, err
	}
	return storage.PreparedRejection{ResultID: id, Control: c, Witness: witness}, false, nil
}

// buildVR is build in validator-registry mode: VR's open output at the parent, its RejectResult v2 witness checked against the parent's
// certified state root, and the reason the due table gives. Only the reasons the proven state alone establishes are built (Expired and
// Invalidated); an Invalid rejection needs the root's acknowledged committee, and such an output is rejected as Expired at its expiry.
func (s *Service) buildVR(ctx context.Context, src evmstate.ProofSource, rc storage.RejectionContext) (storage.PreparedRejection, bool, error) {
	var out storage.PreparedRejection
	pins := *s.cfg.VR
	var open vrword.Word
	if _, err := evmstate.BuildAccounts(ctx, src, [][20]byte{pins.Registry}, func(a []evmstate.SlotReader) error {
		var err error
		open, err = vrstate.Reader{W: a[0]}.Scalar(vrschema.SlotOpenOutput)
		return err
	}); err != nil {
		return out, false, err
	}
	id := [32]byte(open)
	if id == ([32]byte{}) || s.isResolved(id) {
		return out, true, nil
	}
	out.ResultID = id
	witness, _, err := vrstate.BuildRejectWitness(ctx, src, pins, open)
	if err != nil {
		return out, false, err
	}
	// the facts are the verifier's, read back from the witness against the certified root (a proof source at an earlier block of a quiet
	// parent, or one that moved, is caught here rather than by every voter)
	st, err := vrstate.VerifyReject(witness, rc.Parent.StateRoot, pins, open)
	if err != nil {
		return out, false, err
	}
	if st.Output.OpenOutput != open {
		return out, false, fmt.Errorf("%w: authenticated value %x", errOpenOutputMismatch, st.Output.OpenOutput)
	}
	o := st.Output.Output
	reason, due := vrschema.RejectDue(o.State, st.Progress, o.ExpiresAtProgress, false)
	if !due {
		return out, true, nil
	}
	data := recordcodec.OutputRejected{ResultID: open, Reason: reason}
	if reason == recordcodec.RejExpired && s.cfg.Ready != nil {
		data.ReadyBitmap = s.cfg.Ready(id)
	}
	dep := s.cfg.Deployment
	c := rctypes.PosControl{Registry: true, Network: dep.RootNetwork, ChainID: dep.ChainID, Custody: dep.Custody, Op: rctypes.OpRejectResult,
		WitnessHash: sha256.Sum256(witness), Data: data.Encode(),
		Reject: &rctypes.RejectContext{PredecessorBodyID: rc.Predecessor, Attempt: rc.Attempt, EVMBlockHash: rc.Parent.BlockHash,
			EVMStateRoot: rc.Parent.StateRoot}}
	if err := c.Validate(); err != nil {
		return out, false, err
	}
	return storage.PreparedRejection{ResultID: id, Control: c, Witness: witness}, false, nil
}

func (s *Service) submit(p storage.PreparedRejection) {
	if s.cfg.Submit == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), ProofBudget)
	defer cancel()
	if err := s.cfg.Submit(ctx, p.Control, p.Witness); err != nil {
		s.log.Warn("rejection not submitted; offered again later", "result", p.ResultID, "error", err)
	}
}

func (s *Service) isResolved(id [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Contains(s.resolved, id)
}

// Ready implements storage.RejectProposer.
func (s *Service) Ready(ctx storage.RejectionContext) (storage.PreparedRejection, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e := s.cachedLocked(ctx); e != nil && !slices.Contains(s.resolved, e.prepared.ResultID) {
		return e.prepared, true
	}
	return storage.PreparedRejection{}, false
}

// Resolved implements storage.RejectProposer: nothing more is offered for the result, even before the EVM imports its record.
func (s *Service) Resolved(resultID [32]byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !slices.Contains(s.resolved, resultID) {
		if len(s.resolved) >= MaxResolved {
			s.resolved = s.resolved[1:]
		}
		s.resolved = append(s.resolved, resultID)
	}
	s.cache = slices.DeleteFunc(s.cache, func(e *entry) bool { return e.prepared.ResultID == resultID })
}

// Pending reports the results with a prepared rejection, so the caller can tell which of them a committed block has resolved.
func (s *Service) Pending() [][32]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][32]byte
	for _, e := range s.cache {
		if !slices.Contains(out, e.prepared.ResultID) {
			out = append(out, e.prepared.ResultID)
		}
	}
	return out
}
