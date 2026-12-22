package configuredadmission

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/frontierclient"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/frontierrequester"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/frontiertransport"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrFreshnessRequired means bootstrap is still the only known state and no live
	// root-quorum receipt vouches for it: the node must not lead or sign (F6e section 5).
	ErrFreshnessRequired = errors.New("configuredadmission: bootstrap needs a live fresh root-quorum receipt")
	// ErrFreshnessUnavailable means the receipt mechanism cannot run at all in this process
	// (not started, stopped, or its fixed profile was refused). It never falls back to genesis.
	ErrFreshnessUnavailable = errors.New("configuredadmission: bootstrap freshness is unavailable")
	// ErrBootstrapRefused means authenticated unsupported evidence was seen: bootstrap is
	// refused for this process and there is no ordinary progress to continue from.
	ErrBootstrapRefused = errors.New("configuredadmission: bootstrap is refused after unsupported root evidence")
)

const (
	guardAuthTimeout = 10 * time.Second
	bootstrapClass   = observation.OriginBootstrapV2
)

// Freshness is the shard node's automatic root-quorum bootstrap freshness (F6f, #350). It is
// created before the node runs, handed to the journal admission factory (which starts it) and to
// the execution-recovery readiness gate (which consults it). Nothing here is persisted: a
// restarted process begins without a receipt, and a store that already holds ordinary progress
// never needs one.
type Freshness struct {
	Opener    frontiertransport.StreamOpener
	TrustBase *types.RootTrustBaseV1
	Logger    *slog.Logger
	// Signing is the signing configuration of a root epoch, from the verified history: the wire form of the QCs the requester accepts. Nil is the legacy scheme.
	Signing func(epoch uint64) (votesig.Config, error)
	// Mode is the validation rule from the pinned root epoch, not inferred from its weights. Zero is the legacy unit rule.
	Mode weightvalidation.Mode
	// RootFree, when set and true at start, is a root-free follower (#1050): it never asks a root quorum for a bootstrap receipt (its role
	// gater refuses the roots). Its bootstrap certificate comes from its follow sources, and readiness requires authenticated ordinary
	// progress, which it reaches by following; until then Require reports the freshness unavailable.
	RootFree func() bool

	mu        sync.Mutex
	guard     *bootstrapGuard
	requester receiptSource
	startErr  error
	// ordinary latches that authenticated ordinary progress is known. It lives here, not only in the
	// guard, so it survives a guard or requester that cannot be constructed: ordinary operation never
	// depends on the bootstrap receipt machinery.
	ordinary bool
}

// receiptSource is the part of the requester that readiness consults.
type receiptSource interface {
	Current() frontierrequester.Receipt
	Validate(frontierrequester.Receipt) error
}

// RootPeers derives the root requester peers from a trust base: a root's node ID is its peer ID.
func RootPeers(tb *types.RootTrustBaseV1) ([]frontierrequester.RootPeer, error) {
	if tb == nil {
		return nil, frontierrequester.ErrSettings
	}
	peers := make([]frontierrequester.RootPeer, 0, len(tb.RootNodes))
	for _, n := range tb.RootNodes {
		id, err := peer.Decode(n.NodeID)
		if err != nil {
			return nil, fmt.Errorf("%w: root node %q is not a peer ID: %v", frontierrequester.ErrSettings, n.NodeID, err)
		}
		peers = append(peers, frontierrequester.RootPeer{Author: n.NodeID, PeerID: id})
	}
	return peers, nil
}

// start builds the guard and requester for one admission and, unless ordinary progress is already
// durable, runs the requester until bootstrap is superseded or ctx ends. It never fails the node:
// a profile the protocol cannot serve leaves bootstrap unready with the reason reported, because
// ordinary operation does not need a receipt.
func (f *Freshness) start(ctx context.Context, c configuredprogress.Context, store *configuredprogress.Store, submit func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error) *bootstrapGuard {
	f.mu.Lock()
	defer f.mu.Unlock()
	fail := func(err error) *bootstrapGuard {
		f.startErr = fmt.Errorf("%w: %v", ErrFreshnessUnavailable, err)
		if f.Logger != nil {
			f.Logger.ErrorContext(ctx, "bootstrap freshness cannot start; a node with no ordinary progress stays unready", slog.String("error", err.Error()))
		}
		return f.guard
	}
	st, _, err := store.Load(ctx, c)
	if err != nil {
		return fail(err)
	}
	if st.Ordinary() {
		f.ordinary = true
	}
	if f.Opener == nil || f.TrustBase == nil {
		return fail(frontierrequester.ErrSettings)
	}
	g, err := newBootstrapGuard(ctx, c, f.TrustBase, f.ordinary, submit, f.Logger)
	if err != nil {
		return fail(err)
	}
	// The guard is kept from here on, even if the requester cannot be built: it carries the ordinary
	// latch for the journal admission.
	f.guard = g
	if f.RootFree != nil && f.RootFree() {
		f.startErr = fmt.Errorf("%w: root-free follower: ready once authenticated ordinary progress is admitted", ErrFreshnessUnavailable)
		if f.Logger != nil {
			f.Logger.InfoContext(ctx, "root-free follower: no root-quorum bootstrap receipt is asked; readiness follows authenticated ordinary progress")
		}
		return g
	}
	peers, err := RootPeers(f.TrustBase)
	if err != nil {
		return fail(err)
	}
	o := c.Observation
	var signing votesig.Config
	if f.Signing != nil {
		if signing, err = f.Signing(o.RootEpoch); err != nil {
			return fail(fmt.Errorf("signing configuration of root epoch %d: %w", o.RootEpoch, err))
		}
	}
	r, err := frontierrequester.New(frontierrequester.Config{
		Process: ctx,
		Profile: frontierclient.Profile{TrustBase: f.TrustBase, NetworkID: o.NetworkID, PartitionID: o.PartitionID, ShardID: o.ShardID, FullShardConfHash: o.ShardConfHash, RootEpoch: o.RootEpoch, GenesisOriginIdentity: c.Origin.Identity().Bytes(), Signing: signing, Mode: f.Mode},
		Peers:   peers, Opener: f.Opener, Admission: g,
		Report: func(err error) {
			if f.Logger == nil {
				return
			}
			if err != nil {
				f.Logger.WarnContext(ctx, "bootstrap receipt acquisition failed; the node stays unready until a root quorum confirms the initial state", slog.String("error", err.Error()))
				return
			}
			f.Logger.InfoContext(ctx, "bootstrap receipt acquired from a fresh root quorum")
		},
	})
	if err != nil {
		return fail(err)
	}
	f.requester = r
	if g.BootstrapState().Allowed() {
		go func() {
			err := r.Maintain(ctx)
			if f.Logger != nil && !errors.Is(err, context.Canceled) {
				f.Logger.InfoContext(ctx, "bootstrap freshness acquisition ended", slog.String("reason", err.Error()))
			}
		}()
	}
	return g
}

// Require is the readiness predicate. It is nil when the node may act on its held certificate as far
// as bootstrap freshness goes: either ordinary progress is known (it never needs a receipt), or
// bootstrap is the only known state and a live receipt exists. It is cheap and is called both when
// readiness is prepared and again inside the finality gate before building or signing.
func (f *Freshness) Require() error {
	if f == nil {
		return nil
	}
	f.mu.Lock()
	g, r, startErr, ordinary := f.guard, f.requester, f.startErr, f.ordinary
	f.mu.Unlock()
	if ordinary || g.OrdinaryKnown() {
		return nil // authenticated ordinary progress supersedes any bootstrap or unsupported evidence
	}
	if g == nil || r == nil {
		if startErr != nil {
			return startErr
		}
		return fmt.Errorf("%w: not started", ErrFreshnessUnavailable)
	}
	state := g.BootstrapState()
	if state.Closed || state.ProcessStopped {
		return fmt.Errorf("%w: stopped", ErrFreshnessUnavailable)
	}
	if state.Allowed() {
		if err := r.Validate(r.Current()); err != nil {
			return fmt.Errorf("%w: %v", ErrFreshnessRequired, err)
		}
		return nil
	}
	return ErrBootstrapRefused // unsupported evidence and no ordinary progress
}

// noteOrdinary records authenticated ordinary progress, in the Freshness itself and in the guard
// when one exists. It is the journal admission's entry point and is safe on a nil receiver.
func (f *Freshness) noteOrdinary() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.ordinary = true
	g := f.guard
	f.mu.Unlock()
	g.NoteOrdinary()
}

// Status is a diagnostic snapshot of the guard (nil when freshness never started).
func (f *Freshness) Status() (BootstrapGuardStatus, bool) {
	f.mu.Lock()
	g := f.guard
	f.mu.Unlock()
	if g == nil {
		return BootstrapGuardStatus{}, false
	}
	return g.Status(), true
}

type fixedTrust struct{ trust *types.RootTrustBaseV1 }

func (t fixedTrust) GetByEpoch(context.Context, uint64) (*types.RootTrustBaseV1, error) {
	b, err := types.Cbor.Marshal(t.trust)
	if err != nil {
		return nil, err
	}
	var out types.RootTrustBaseV1
	if err = types.Cbor.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BootstrapGuardStatus is a process-local diagnostic. No field grants readiness.
type BootstrapGuardStatus struct {
	Invalidated     bool
	UnsupportedSeen bool
	Ordinary        bool
	FirstOrdinary   []byte
	LatestOrdinary  []byte
}

// bootstrapGuard is the journal path's counterpart of configuredprogress.AdmissionCoordinator for
// the requester: the live sticky bootstrap-invalidation latch and the acknowledged retention
// boundary for authenticated negative evidence. It owns no persistence: ordinary evidence is
// forwarded to the journal admission, which persists it exactly as it persists any certificate.
type bootstrapGuard struct {
	process context.Context
	obs     observation.ObservationContextV2
	binding [32]byte
	forward func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error
	log     *slog.Logger

	mu          sync.Mutex
	invalidated bool
	unsupported bool
	ordinary    bool
	first       []byte
	latest      []byte
	queued      *pairValue
	forwarding  bool
}

type pairValue struct {
	uc *types.UnicityCertificate
	tr *certification.TechnicalRecord
}

func newBootstrapGuard(process context.Context, c configuredprogress.Context, trust *types.RootTrustBaseV1, ordinaryKnown bool, forward func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error, log *slog.Logger) (*bootstrapGuard, error) {
	if c.Observation.RootEpoch != trust.Epoch {
		return nil, fmt.Errorf("%w: trust base epoch %d differs from the pinned root epoch %d", frontierrequester.ErrSettings, trust.Epoch, c.Observation.RootEpoch)
	}
	b, err := types.Cbor.Marshal(trust)
	if err != nil {
		return nil, err
	}
	var owned types.RootTrustBaseV1
	if err = types.Cbor.Unmarshal(b, &owned); err != nil {
		return nil, err
	}
	// Like the coordinator, authenticate against the one fixed trust snapshot: a claim of another
	// root epoch must surface as unsupported evidence, not be resolved by epoch history.
	obs := c.Observation
	obs.ShardConfHash = bytes.Clone(obs.ShardConfHash)
	obs.TrustBases = fixedTrust{trust: &owned}
	obs.EpochAuthority = nil
	binding, err := observation.AdmissionProfileBindingV2(obs, &owned, c.Origin.Identity().Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: %v", frontierrequester.ErrSettings, err)
	}
	return &bootstrapGuard{process: process, obs: obs, binding: binding, forward: forward, log: log, invalidated: ordinaryKnown, ordinary: ordinaryKnown}, nil
}

func (g *bootstrapGuard) EvidenceProfileBinding() [32]byte { return g.binding }

func (g *bootstrapGuard) BootstrapState() observation.BootstrapAdmissionState {
	g.mu.Lock()
	defer g.mu.Unlock()
	return observation.BootstrapAdmissionState{BootstrapInvalidated: g.invalidated, UnsupportedSeen: g.unsupported, ProcessStopped: g.process.Err() != nil}
}

// NoteOrdinary latches bootstrap invalidation. The journal admission calls it as soon as it has
// authenticated an ordinary certificate, before that certificate is persisted: learning ordinary
// progress ends bootstrap eligibility whether or not the write succeeds.
func (g *bootstrapGuard) NoteOrdinary() {
	if g == nil {
		return
	}
	g.mu.Lock()
	g.invalidated, g.ordinary = true, true
	g.mu.Unlock()
}

// OrdinaryKnown reports whether authenticated ordinary progress is known. Unsupported evidence alone
// does not set it, so a node whose only evidence is unsupported keeps refusing bootstrap.
func (g *bootstrapGuard) OrdinaryKnown() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ordinary
}

func (g *bootstrapGuard) Status() BootstrapGuardStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	return BootstrapGuardStatus{Invalidated: g.invalidated, UnsupportedSeen: g.unsupported, Ordinary: g.ordinary, FirstOrdinary: bytes.Clone(g.first), LatestOrdinary: bytes.Clone(g.latest)}
}

// AcknowledgePair reauthenticates evidence the requester collected under the fixed local trust and
// latches the invalidation before returning. Ordinary evidence is retained (first and latest
// only) and handed to the journal admission in the background; the hand-off needs neither the
// requester's context nor a successful write for the latch to hold.
func (g *bootstrapGuard) AcknowledgePair(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (bool, error) {
	if g == nil || uc == nil || tr == nil {
		return false, configuredprogress.ErrSettings
	}
	if g.process.Err() != nil {
		return false, configuredprogress.ErrAdmissionClosed
	}
	raw, err := pairBytes(uc, tr)
	if err != nil {
		return false, err
	}
	authCtx, cancel := context.WithTimeout(context.WithoutCancel(g.process), guardAuthTimeout)
	defer cancel()
	o, err := rootinput.AuthenticateObservationV2(authCtx, g.obs, uc, tr)
	if err != nil {
		if rootinput.IsUnsupportedObservationV2(err) {
			g.mu.Lock()
			g.invalidated, g.unsupported = true, true
			g.mu.Unlock()
			return true, err
		}
		return false, err
	}
	if o.Class() == bootstrapClass {
		return false, fmt.Errorf("%w: bootstrap evidence is not negative", configuredprogress.ErrConflict)
	}
	g.mu.Lock()
	g.invalidated, g.ordinary = true, true
	if len(g.first) == 0 {
		g.first = bytes.Clone(raw)
	}
	g.latest = bytes.Clone(raw)
	g.queued = &pairValue{uc: o.Certificate(), tr: o.TechnicalRecord()}
	start := !g.forwarding && g.forward != nil
	if start {
		g.forwarding = true
	}
	g.mu.Unlock()
	if start {
		go g.drain()
	}
	return true, nil
}

// drain submits only the newest retained ordinary pair to the journal admission, one at a time.
// A failed submission is not retried here: the journal admission keeps its own pending retry for
// authenticated certificates, and the root feeds the same progress through the normal path.
func (g *bootstrapGuard) drain() {
	for {
		g.mu.Lock()
		next := g.queued
		g.queued = nil
		if next == nil || g.process.Err() != nil {
			g.forwarding = false
			g.mu.Unlock()
			return
		}
		g.mu.Unlock()
		if err := g.forward(g.process, next.uc, next.tr); err != nil && g.log != nil {
			g.log.WarnContext(g.process, "ordinary evidence found during bootstrap acquisition was not admitted", slog.String("error", err.Error()))
		}
	}
}

func pairBytes(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) ([]byte, error) {
	ub, err := types.Cbor.Marshal(uc)
	if err != nil {
		return nil, err
	}
	tb, err := types.Cbor.Marshal(tr)
	if err != nil {
		return nil, err
	}
	if len(ub)+len(tb) > configuredprogress.MaxPairBytes {
		return nil, configuredprogress.ErrBounds
	}
	return append(ub, tb...), nil
}
