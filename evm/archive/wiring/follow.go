package archivewiring

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"math"
	"time"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-go-base/types"
)

// HeadFollower is the root-free certificate source of a non-active node (phase 1 follower). It asks its sources (archive replicas and
// shard validators, never roots) for their newest certified record, authenticates the record's resulting certificate and its block
// against the node's verified history (the same CertifiedBinding as every archive read), and offers the newest such certificate to the
// node. The node admits it exactly like a root's response: its journal admission authenticates it again, fetches any missing suffix
// from the archive and executes it, and its round commits what is certified and, while non-active, never builds or signs.
//
// A source's head advertisement is only a locator: an unverifiable or older record is ignored, and nothing a source says is trusted. A
// record of an epoch whose activation the node has not installed yet fails verification until the Q3 follower installs it.
type HeadFollower struct {
	Binding CertifiedBinding
	Host    shardnode.EvidenceHost
	Sources func() []peer.ID
	Limits  Limits
	// QualityLookup recovers missing evidence only after native archive verification.
	QualityLookup func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) ([]byte, error)
	// Active reports whether the node is an active validator; while it is, the follower offers nothing (roots are the fastest path).
	Active func() bool
	// Offer hands a verified certificate to the node (Node.FollowCertificate) and reports whether it was queued.
	Offer func(*types.UnicityCertificate, *certification.TechnicalRecord) bool
	// Accepted reports whether the node durably holds a certificate at or past the given one (Node.Holds). An offered head that is not
	// accepted (its admission failed, say, on a transient missing dependency) is offered again after Retry; nil never re-offers.
	Accepted func(*types.UnicityCertificate) bool
	// NeedsBootstrap reports whether the node's journal still lacks its bootstrap certificate (a fresh journal must begin with it). While it
	// does, the follower first offers the bootstrap certificate taken from its sources' first certified record, instead of asking a root
	// quorum for it (#1050). Nil: the journal is never fresh here.
	NeedsBootstrap func() bool
	// Retry is the wait before re-offering an unaccepted head; zero is five seconds.
	Retry time.Duration
	// Interval is the pause between polls; zero is 500 ms.
	Interval time.Duration
	Log      *slog.Logger

	offered   *types.UnicityCertificate
	offeredAt time.Time
	now       func() time.Time
}

func (f *HeadFollower) clock() time.Time {
	if f.now != nil {
		return f.now()
	}
	return time.Now()
}

// due reports whether the offered head is unaccepted and its retry wait has passed.
func (f *HeadFollower) due() bool {
	if f.offered == nil || f.Accepted == nil || f.Accepted(f.offered) {
		return false
	}
	retry := f.Retry
	if retry <= 0 {
		retry = 5 * time.Second
	}
	return f.clock().Sub(f.offeredAt) >= retry
}

// ErrFollowConfig is returned for a follower without its sources, host, binding or offer.
var ErrFollowConfig = errors.New("archive follower: incomplete configuration")

// Run polls until ctx ends. It returns nil on cancellation.
func (f *HeadFollower) Run(ctx context.Context) error {
	if f == nil || f.Sources == nil || f.Host == nil || f.Offer == nil || !f.Limits.valid() {
		return ErrFollowConfig
	}
	interval := f.Interval
	if interval <= 0 {
		interval = 500 * time.Millisecond
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-timer.C:
		}
		if f.Active == nil || !f.Active() {
			f.Poll(ctx)
		}
		timer.Reset(interval)
	}
}

// Poll asks every source once and offers the newest verified certificate that is newer than the last one offered. It reports whether
// one was offered.
func (f *HeadFollower) Poll(ctx context.Context) bool {
	sources := f.Sources()
	ctx, cancel := context.WithTimeout(ctx, f.Limits.Deadline)
	defer cancel()
	if f.NeedsBootstrap != nil && f.NeedsBootstrap() {
		return f.bootstrap(ctx, sources)
	}
	type headResult struct {
		source peer.ID
		uc     *types.UnicityCertificate
		tr     *certification.TechnicalRecord
		err    error
	}
	results := make(chan headResult, len(sources))
	for _, id := range sources {
		go func() {
			uc, tr, err := f.head(ctx, id)
			results <- headResult{id, uc, tr, err}
		}()
	}
	var best *types.UnicityCertificate
	var bestTR *certification.TechnicalRecord
	for range sources {
		result := <-results
		if result.err != nil {
			if f.Log != nil {
				f.Log.DebugContext(ctx, "follow source head not usable", "source", result.source.String(), "error", result.err)
			}
			continue
		}
		if newer(result.uc, best) {
			best, bestTR = result.uc, result.tr
		}
	}
	if best == nil {
		return false
	}
	if !newer(best, f.offered) && !(sameRound(best, f.offered) && f.due()) {
		return false
	}
	if !f.Offer(best, bestTR) {
		return false
	}
	f.offered, f.offeredAt = best, f.clock()
	if f.Log != nil {
		f.Log.InfoContext(ctx, "archive head offered", "rootEpoch", best.GetRootEpoch(), "rootRound", best.GetRootRoundNumber(), "round", best.GetRoundNumber())
	}
	return true
}

// CheckHandoff keeps a live follower on the bootstrap committee until
// the first observation is durable. Q3 retries before staging a handoff.
func (f *HeadFollower) CheckHandoff(ctx context.Context, store *configuredprogress.Store) error {
	if f.Active != nil && f.Active() {
		// An active validator does not wait. With an empty journal it cannot
		// follow the change until restarted, so tell the operator.
		if state, _, err := store.Load(ctx, f.Binding.Context); err == nil && f.Log != nil {
			if _, ok := state.Observed(); !ok {
				f.Log.WarnContext(ctx, "committee change while the execution journal holds no certificate: if this validator was started with empty data, restart it, or restore it with shard-node restore")
			}
		}
		return nil
	}
	state, _, err := store.Load(ctx, f.Binding.Context)
	if err != nil {
		return err
	}
	if _, ok := state.Observed(); !ok {
		return configuredprogress.ErrUnavailable
	}
	return nil
}

// RepairBootstrap is used only during startup after replaying a saved
// handoff. A retired bootstrap cannot go through current-round admission.
// Recover it from the same verified first block as an ordinary follower.
func (f *HeadFollower) RepairBootstrap(ctx context.Context, store *configuredprogress.Store, limits configuredprogress.JournalLimits) error {
	c := f.Binding.Context
	state, _, err := store.Load(ctx, c)
	if err != nil {
		return err
	}
	if _, ok := state.Observed(); ok {
		return nil
	}
	// Retry late sources under the startup context. Stop immediately on a
	// journal error, and never publish this historical pair as a live head.
	wait, cancel := context.WithCancel(ctx)
	defer cancel()
	repair := *f
	repair.Active = nil
	repair.NeedsBootstrap = func() bool { return true }
	repair.Offer = func(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) bool {
		err = store.BackfillJournalObservation(ctx, c, limits, uc, tr)
		cancel()
		return err == nil
	}
	if runErr := repair.Run(wait); runErr != nil {
		return runErr
	}
	return errors.Join(err, ctx.Err())
}

// The quality extension may be absent from an older archive representation.
// A source with no usable evidence must not win over a complete one.
func (f *HeadFollower) checkQuality(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	verify := f.Binding.Context.Observation.QualityVerifier
	if verify == nil {
		return nil
	}
	err := verify(ctx, uc, tr, tr.QualityPair)
	if err == nil || f.QualityLookup == nil {
		return err
	}
	raw, err := f.QualityLookup(ctx, uc, tr)
	if err != nil {
		return err
	}
	if err := verify(ctx, uc, tr, raw); err != nil {
		return err
	}
	tr.QualityPair = bytes.Clone(raw)
	return nil
}

// maxBootstrapRound bounds the search for the first certified record (its first block is certified in one of the first rounds).
const maxBootstrapRound = 16

// bootstrap offers the shard's bootstrap certificate: the authorizing certificate of block 1, taken from a source's first certified
// record and verified with it (CertifiedBinding authenticates both certificates against the node's verified history and binds the block
// to them). The journal then admits it only as the configured bootstrap certificate: a fresh journal refuses anything else. It reports
// whether one was offered.
func (f *HeadFollower) bootstrap(ctx context.Context, sources []peer.ID) bool {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type bootstrapResult struct {
		source peer.ID
		uc     *types.UnicityCertificate
		tr     *certification.TechnicalRecord
	}
	results := make(chan bootstrapResult, len(sources))
	for _, id := range sources {
		// Each source searches rounds 1–16 within the full poll budget. Keep
		// one stream in flight per source so the search fits public read limits.
		go func() {
			uc, tr := f.bootstrapFrom(ctx, id)
			results <- bootstrapResult{id, uc, tr}
		}()
	}
	for remaining := len(sources); remaining > 0; remaining-- {
		result := <-results
		original, tr := result.uc, result.tr
		if original != nil {
			// Finish cancelling these reads before the next poll can open more streams.
			cancel()
			for range remaining - 1 {
				<-results
			}
			if f.Offer(original, tr) {
				if f.Log != nil {
					f.Log.InfoContext(ctx, "bootstrap certificate offered from a follow source", "source", result.source.String(), "rootRound", original.GetRootRoundNumber())
				}
				return true
			}
			return false
		}
	}
	if f.Log != nil {
		f.Log.WarnContext(ctx, "no follow source served a verified first record: the journal still lacks its bootstrap certificate")
	}
	return false
}

func (f *HeadFollower) bootstrapFrom(ctx context.Context, id peer.ID) (*types.UnicityCertificate, *certification.TechnicalRecord) {
	for round := uint64(1); round <= maxBootstrapRound && ctx.Err() == nil; round++ {
		q, rec, err := FetchLatest(ctx, f.Host, id, archive.RoundRequest{Context: f.Binding.Subject, Round: round}, f.Limits)
		if err != nil {
			continue
		}
		original, originalTR, result, _, err := decodeRestorePairs(rec)
		if err != nil {
			break
		}
		var header gethtypes.Header
		if rlp.DecodeBytes(rec.Header, &header) != nil || header.Number == nil || header.Number.Uint64() != 1 {
			break // the source's first record is not the first block: it holds no bootstrap evidence for this node
		}
		r := frontier.Record{Height: 1, Epoch: result.GetRootEpoch(), Round: result.GetRootRoundNumber(), StateRoot: [32]byte(header.Root), Subject: q}
		if err := f.Binding.VerifyCertified(r, rec); err != nil {
			if f.Log != nil {
				f.Log.WarnContext(ctx, "follow source bootstrap record not verified", "source", id.String(), "error", err)
			}
			break
		}
		if err := f.checkQuality(ctx, original, originalTR); err != nil {
			break
		}
		return original, originalTR
	}
	return nil, nil
}

// head is one source's newest certified record, verified.
func (f *HeadFollower) head(ctx context.Context, id peer.ID) (*types.UnicityCertificate, *certification.TechnicalRecord, error) {
	q, rec, err := FetchLatest(ctx, f.Host, id, archive.RoundRequest{Context: f.Binding.Subject, Round: math.MaxUint64}, f.Limits)
	if err != nil {
		return nil, nil, err
	}
	_, _, result, resultTR, err := decodeRestorePairs(rec)
	if err != nil {
		return nil, nil, err
	}
	var header gethtypes.Header
	if rlp.DecodeBytes(rec.Header, &header) != nil || header.Number == nil {
		return nil, nil, archive.ErrInvalid
	}
	r := frontier.Record{Height: header.Number.Uint64(), Epoch: result.GetRootEpoch(), Round: result.GetRootRoundNumber(), StateRoot: [32]byte(header.Root), Subject: q}
	if err := f.Binding.VerifyCertified(r, rec); err != nil {
		return nil, nil, err
	}
	if err := f.checkQuality(ctx, result, resultTR); err != nil {
		return nil, nil, err
	}
	return result, resultTR, nil
}

func sameRound(a, b *types.UnicityCertificate) bool {
	return a != nil && b != nil && a.GetRootEpoch() == b.GetRootEpoch() && a.GetRootRoundNumber() == b.GetRootRoundNumber()
}

// newer orders certificates by root epoch, then root round.
func newer(a, b *types.UnicityCertificate) bool {
	if a == nil {
		return false
	}
	if b == nil {
		return true
	}
	if a.GetRootEpoch() != b.GetRootEpoch() {
		return a.GetRootEpoch() > b.GetRootEpoch()
	}
	return a.GetRootRoundNumber() > b.GetRootRoundNumber()
}
