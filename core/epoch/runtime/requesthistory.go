package q3active

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"sync"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrRequestHistory is returned when the committed request history of a shard cannot be served from the verified history: a
	// missing or conflicting retained candidate, or a shard whose assignment history this source does not serve. It is also
	// storage.ErrAssignmentHistory, so a resolver never falls back to the last committed state.
	ErrRequestHistory = fmt.Errorf("q3active: no verified request history for the shard: %w", storage.ErrAssignmentHistory)
)

// CandidateSource is the root's durable store of retained handoff candidates, by committed body identity (a BlockStore).
type CandidateSource interface {
	HandoffCandidate(bodyID []byte) ([]byte, error)
}

// CommittedCandidateSource is the capability of a CandidateSource that serves the committed candidate in the form the successor body
// binds: the candidate v6 of a VR handoff (storage.BlockStore.HandoffCommittedPreimage), whose v5 view HandoffCandidate holds. A source
// without it serves the evmassign preimage only, so a VR epoch fails closed (the v5 view is not what the body binds).
type CommittedCandidateSource interface {
	HandoffCommittedPreimage(bodyID []byte) ([]byte, error)
}

// committedPreimage is the committed candidate of a body, as its body binds it.
func committedPreimage(src CandidateSource, bodyID []byte) ([]byte, error) {
	if c, ok := src.(CommittedCandidateSource); ok {
		return c.HandoffCommittedPreimage(bodyID)
	}
	return src.HandoffCandidate(bodyID)
}

// AnchorSource is the trusted configuration a shard started with, before any committed assignment (the genesis shard config).
type AnchorSource func(partition types.PartitionID, shard types.ShardID) (*types.PartitionDescriptionRecord, error)

// RequestHistoryConfig names everything a request history is built from. Nothing in it selects a policy: the weighted request
// context of an activation comes from the verified history's entry and its committed candidate alone.
type RequestHistoryConfig struct {
	Candidates        CandidateSource
	GenesisIdentities func(types.PartitionID, types.ShardID, uint64) ([]assignment.Identity, [32]byte, error)
	Anchor            AnchorSource
	HashAlg           crypto.Hash
	Network           uint64
	// Version is the certified request protocol version the contexts are labelled with.
	Version uint64
}

// RequestHistory is the storage.RequestHistory of a runtime: the committed activation chain of a shard, derived from the verified
// Q3 history, the retained candidates and the trusted anchor. An activation is minted only by storage.ActivationFromVerifiedV3 from the
// entry the history verified and the candidate the entry's committed record binds: the weighted mirrored context is derived from the
// coupling, not asserted.
//
// The chain of a shard is derived incrementally (#1032): each installed epoch is admitted, its candidate loaded, decoded and verified,
// and its link validated exactly once, and the validated storage.RequestChain is kept per shard together with the claims of the epochs
// it covers. A resolution under the same verified history is then a map lookup; a history extended by an activation only derives the
// new epochs. A history whose covered claims differ from the remembered ones (it is not an extension of the history the chain was
// derived from) discards the shard's chain and derives it again from the anchor; Invalidate discards every chain (recovery).
type RequestHistory struct {
	rt  *Runtime
	cfg RequestHistoryConfig

	mu     sync.Mutex
	chains map[types.PartitionShardID]*shardChain
}

// shardChain is the validated chain of one shard and the verified history entries it was derived from.
type shardChain struct {
	hist   *q3format.History // the immutable history the chain was last checked against
	claims []q3format.Claim  // claims[i] is the claim of epoch i+1, for every epoch the chain covers
	chain  *storage.RequestChain
}

var (
	_ storage.RequestHistory     = (*RequestHistory)(nil)
	_ storage.RequestChainSource = (*RequestHistory)(nil)
)

// RequestHistory is the weighted request-view history of this runtime.
func (r *Runtime) RequestHistory(cfg RequestHistoryConfig) (*RequestHistory, error) {
	if cfg.Candidates == nil || cfg.Anchor == nil || cfg.Network == 0 || cfg.Version == 0 || cfg.HashAlg == 0 {
		return nil, fmt.Errorf("%w: incomplete configuration", ErrRequestHistory)
	}
	return &RequestHistory{rt: r, cfg: cfg, chains: make(map[types.PartitionShardID]*shardChain)}, nil
}

// Invalidate forgets every derived chain: the next resolution of each shard derives it again from the anchor. A recovery that replaces
// the root's committed state calls it, so nothing derived before the recovery is served after it without being derived again.
func (h *RequestHistory) Invalidate() {
	h.mu.Lock()
	defer h.mu.Unlock()
	clear(h.chains)
}

func (h *RequestHistory) Network() uint64 { return h.cfg.Network }
func (h *RequestHistory) Version() uint64 { return h.cfg.Version }

// RootIdentity is the root epoch and body identity of the assignment that authorises the given root round, from the verified
// history's own intervals. A round before the history's first epoch, or of an epoch whose installation is not complete, is an error.
func (h *RequestHistory) RootIdentity(round uint64) (uint64, []byte, error) {
	e, err := h.rt.History().ForRound(round)
	if err != nil {
		return 0, nil, errors.Join(ErrRequestHistory, err)
	}
	if err := h.rt.Admit(e.Epoch()); err != nil {
		return 0, nil, errors.Join(ErrRequestHistory, err)
	}
	id := e.BodyID()
	return e.Epoch(), id[:], nil
}

// Chain is the shard's committed request-authorization history: its anchor, then, for every root epoch the verified history activated, either the
// real assignment the activation installs for this shard or a continuation of the assignment already in force, whose authorising root
// identity is the activation's. A continuation is issued exactly when the activation leaves this shard unchanged: a root-only activation
// (the commitment of its operator candidate proves it), or a coupled one whose retained candidate designates another shard and replaces none
// of this shard's validators. A candidate that is not retained, or not the committed one, is missing history, never a reason to continue.
// An activation that replaces the validators of this shard is not served (ErrRequestHistory): that history is not derived here.
func (h *RequestHistory) Chain(partition types.PartitionID, shard types.ShardID) ([]*storage.RequestActivation, error) {
	c, err := h.RequestChain(partition, shard)
	if err != nil {
		return nil, err
	}
	return c.Activations(), nil
}

// RequestChain is Chain as the validated storage.RequestChain, maintained incrementally: see RequestHistory. The chain returned is
// immutable and covers every epoch of the verified history; an epoch that cannot be served is the same error Chain returns, and the
// epochs before it stay derived.
func (h *RequestHistory) RequestChain(partition types.PartitionID, shard types.ShardID) (*storage.RequestChain, error) {
	return h.requestChain(partition, shard, ^uint64(0))
}

// requestChain is RequestChain derived through root epoch through at most: the later epochs of the history are not derived for it, so one that
// cannot be served yet does not stop it. The chain returned may cover later epochs already derived.
func (h *RequestHistory) requestChain(partition types.PartitionID, shard types.ShardID, through uint64) (*storage.RequestChain, error) {
	key := types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}
	h.mu.Lock()
	defer h.mu.Unlock()
	// read under the lock: a reader that loaded the history before an Invalidate never stores a chain derived from it after the Invalidate
	hist := h.rt.History() // one immutable view for the whole derivation
	sc := h.chains[key]
	if sc != nil && sc.hist != hist && !extends(hist, sc.claims) {
		sc = nil // not an extension of what the chain was derived from: derive it again from the anchor
		delete(h.chains, key)
	}
	if sc == nil {
		claims, chain, err := h.anchor(hist, partition, shard)
		if err != nil {
			return nil, err
		}
		sc = &shardChain{hist: hist, claims: claims, chain: chain}
		h.chains[key] = sc
	}
	sc.hist = hist
	// the missing epochs are derived in turn and appended in one Extend: a cold derivation copies the chain once, not once per epoch
	tip := min(hist.Tip().Epoch(), through)
	var (
		next   []*storage.RequestActivation
		claims []q3format.Claim
		last   = sc.chain.Tip()
		failed error
	)
	for epoch := uint64(len(sc.claims)) + 1; epoch <= tip; epoch++ {
		e, act, err := h.derive(hist, last, partition, shard, epoch)
		if err != nil {
			failed = err
			break
		}
		next, claims, last = append(next, act), append(claims, e.Claim()), act
	}
	if len(next) > 0 {
		chain, err := sc.chain.Extend(next...)
		if err != nil {
			return nil, errors.Join(ErrRequestHistory, err)
		}
		sc.chain, sc.claims = chain, append(sc.claims, claims...)
	}
	if failed != nil {
		return nil, failed // the epochs before it stay derived
	}
	return sc.chain, nil
}

// extends reports whether the history holds exactly the given claims for its first epochs.
func extends(hist *q3format.History, claims []q3format.Claim) bool {
	if hist.Tip().Epoch() < uint64(len(claims)) {
		return false
	}
	for i, c := range claims {
		e, err := hist.ForEpoch(uint64(i) + 1)
		if err != nil || e.Claim() != c {
			return false
		}
	}
	return true
}

// anchor is the validated one-entry chain of the shard's trusted anchor and the claims of the epochs it covers: the genesis epoch's, or,
// for a partition a VR handoff added (VT-06d), every epoch up to that handoff's, whose committed AddPartition the anchor must be.
func (h *RequestHistory) anchor(hist *q3format.History, partition types.PartitionID, shard types.ShardID) ([]q3format.Claim, *storage.RequestChain, error) {
	genesis, err := hist.ForEpoch(1)
	if err != nil {
		return nil, nil, errors.Join(ErrRequestHistory, err)
	}
	pdr, err := h.cfg.Anchor(partition, shard)
	if err != nil || pdr == nil {
		return nil, nil, errors.Join(ErrRequestHistory, err)
	}
	if pdr.PartitionID != partition || !pdr.ShardID.Equal(shard) {
		return nil, nil, fmt.Errorf("%w: the anchor is of shard %s-%s, not %s-%s", ErrRequestHistory, pdr.PartitionID, pdr.ShardID, partition, shard)
	}
	claims := []q3format.Claim{genesis.Claim()}
	anchor, added, err := h.addedAnchor(hist, pdr, &claims)
	if err != nil {
		return nil, nil, err
	}
	if !added {
		genesisID := genesis.BodyID()
		profile, err := assignment.QualityProfile(pdr)
		if err != nil {
			return nil, nil, err
		}
		if hist.Protocol().GovernedGenesis() && profile != 0 {
			if h.cfg.GenesisIdentities == nil {
				return nil, nil, ErrRequestHistory
			}
			ids, _, err := h.cfg.GenesisIdentities(partition, shard, pdr.Epoch)
			if err != nil {
				return nil, nil, errors.Join(ErrRequestHistory, err)
			}
			anchor, err = storage.NewGovernedRequestAnchor(pdr, h.cfg.HashAlg, genesis.Projection(), genesisID[:], ids, h.cfg.Version)
			if err != nil {
				return nil, nil, err
			}
		} else {
			anchor, err = storage.NewRequestAnchor(pdr, h.cfg.HashAlg, genesis.Epoch(), genesisID[:], h.cfg.Version)
			if err != nil {
				return nil, nil, err
			}
		}
	}
	chain, err := storage.NewRequestChain(h.cfg.Network, anchor)
	if err != nil {
		return nil, nil, errors.Join(ErrRequestHistory, err)
	}
	return claims, chain, nil
}

// addedAnchor finds the activation that added the anchor's partition: the epoch that starts at the anchor's first round, whose committed
// candidate's Accepted AddPartition is exactly that configuration (storage.NewPartitionRequestAnchor). A genesis configuration starts
// before every activation, so it finds none. The claims of the epochs up to that activation are appended.
func (h *RequestHistory) addedAnchor(hist *q3format.History, pdr *types.PartitionDescriptionRecord, claims *[]q3format.Claim) (*storage.RequestActivation, bool, error) {
	tip := hist.Tip().Epoch()
	for epoch := uint64(2); epoch <= tip; epoch++ {
		e, err := hist.ForEpoch(epoch)
		if err != nil {
			return nil, false, errors.Join(ErrRequestHistory, err)
		}
		if e.Start() > pdr.EpochStart {
			return nil, false, nil
		}
		if e.Start() != pdr.EpochStart || e.RootOnly() {
			continue
		}
		if err := h.rt.Admit(epoch); err != nil {
			return nil, false, errors.Join(ErrRequestHistory, err)
		}
		v, _, ok := e.Handoff()
		bodyID := e.BodyID()
		if !ok {
			return nil, false, fmt.Errorf("%w: epoch %d is not an activation", ErrRequestHistory, epoch)
		}
		preimage, err := committedPreimage(h.cfg.Candidates, bodyID[:])
		if err != nil || len(preimage) == 0 {
			return nil, false, errors.Join(fmt.Errorf("%w: epoch %d committed an assignment whose candidate is not retained", ErrRequestHistory, epoch), err)
		}
		anchor, err := storage.NewPartitionRequestAnchor(pdr, e, v.Record, preimage, h.cfg.HashAlg, h.cfg.Version)
		if err != nil {
			return nil, false, errors.Join(ErrRequestHistory, err)
		}
		for i := uint64(2); i <= epoch; i++ {
			c, err := hist.ForEpoch(i)
			if err != nil {
				return nil, false, errors.Join(ErrRequestHistory, err)
			}
			*claims = append(*claims, c.Claim())
		}
		return anchor, true, nil
	}
	return nil, false, nil
}

// derive is the entry of the shard's chain for one activated epoch, following the chain derived so far.
func (h *RequestHistory) derive(hist *q3format.History, last *storage.RequestActivation, partition types.PartitionID, shard types.ShardID, epoch uint64) (q3format.Entry, *storage.RequestActivation, error) {
	e, err := hist.ForEpoch(epoch)
	if err != nil {
		// a missing interior epoch is not the end of the history (defense in depth: a verified history is contiguous, so this is
		// unreachable from a real runtime)
		return e, nil, errors.Join(ErrRequestHistory, err)
	}
	if err := h.rt.Admit(epoch); err != nil {
		return e, nil, errors.Join(ErrRequestHistory, err)
	}
	v, _, ok := e.Handoff()
	if !ok {
		return e, nil, fmt.Errorf("%w: epoch %d is not an activation", ErrRequestHistory, epoch)
	}
	var preimage []byte
	if !e.RootOnly() {
		bodyID := e.BodyID()
		if preimage, err = committedPreimage(h.cfg.Candidates, bodyID[:]); err != nil {
			return e, nil, errors.Join(ErrRequestHistory, err)
		}
		if len(preimage) == 0 {
			return e, nil, fmt.Errorf("%w: epoch %d committed an assignment whose candidate is not retained", ErrRequestHistory, epoch)
		}
	}
	cfg, ok := e.Config()
	act, err := h.step(last, e, v.Record, preimage, ok && cfg.Derived(), partition, shard)
	return e, act, err
}

// ProjectedRequestChain is RequestChain with the successor epoch that a final handoff record commits appended (storage.ProjectedEpoch),
// derived by the same step as an epoch of the verified history (#1511 final review B2). Nothing of the projection is kept: the chain this
// history serves changes only once the epoch is verified and installed.
func (h *RequestHistory) ProjectedRequestChain(partition types.PartitionID, shard types.ShardID, tip storage.ProjectedEpoch) (*storage.RequestChain, error) {
	hist := h.rt.History()
	if verified := hist.Tip().Epoch(); tip.Epoch() <= verified {
		// a root that executes H again after the history verified its epoch (a catch-up): the verified epoch must be the projected one, and
		// the chain is the one through it, whatever later epoch the history holds and this root may not derive yet (#1511 final review round 2)
		e, err := hist.ForEpoch(tip.Epoch())
		if err != nil {
			return nil, errors.Join(ErrRequestHistory, err)
		}
		if e.BodyID() != tip.BodyID() || e.ActivationCommitID() != tip.ActivationCommitID() || e.Start() != tip.Start() {
			return nil, fmt.Errorf("%w: the history verified another epoch %d than the projected one", ErrRequestHistory, tip.Epoch())
		}
		chain, err := h.requestChain(partition, shard, tip.Epoch())
		if err != nil {
			return nil, err
		}
		return chain.Through(tip.Epoch()), nil
	} else if tip.Epoch() != verified+1 {
		return nil, fmt.Errorf("%w: the projected epoch %d does not follow the verified history (epoch %d is next)", ErrRequestHistory, tip.Epoch(), verified+1)
	}
	chain, err := h.RequestChain(partition, shard)
	if err != nil {
		return nil, err
	}
	act, err := h.step(chain.Tip(), tip, tip.Record(), tip.Preimage(), tip.Derived(), partition, shard)
	if err != nil {
		return nil, err
	}
	projected, err := chain.Extend(act)
	if err != nil {
		return nil, errors.Join(ErrRequestHistory, err)
	}
	return projected, nil
}

// step is the entry of the shard's chain for one epoch after last: a continuation for a root-only epoch, else from the committed record and
// candidate, the real activation of the shard's assignment or registry change, or a continuation when the epoch leaves the shard unchanged.
func (h *RequestHistory) step(last *storage.RequestActivation, e storage.VerifiedContinuation, record handoffstate.OrderedHandoffRecord, preimage []byte,
	derived bool, partition types.PartitionID, shard types.ShardID) (*storage.RequestActivation, error) {
	epoch := e.Epoch()
	if e.RootOnly() {
		cont, err := storage.RequestContinuationFromVerifiedV3(last, e, nil, h.cfg.HashAlg, h.cfg.Version)
		if err != nil {
			return nil, errors.Join(ErrRequestHistory, err)
		}
		return cont, nil
	}
	if len(preimage) == 0 {
		return nil, fmt.Errorf("%w: epoch %d committed an assignment whose candidate is not retained", ErrRequestHistory, epoch)
	}
	view, _, err := storage.ResolveCommittedCandidate(preimage) // the v5 view of a candidate v6; the bound bytes stay the preimage
	if err != nil {
		return nil, errors.Join(ErrRequestHistory, err)
	}
	c, err := assignment.DecodeCommittedCandidate(view)
	if err != nil {
		return nil, errors.Join(ErrRequestHistory, err)
	}
	evm, err := c.Successor()
	if err != nil {
		return nil, errors.Join(ErrRequestHistory, err)
	}
	// ruling 4 of #1511: in protocol revision 4 a candidate never replaces another shard's validators itself (q3format.SuccessorRoster refuses it
	// at the plan, the Prepare, the Freeze and the history, so a verified history never reaches this); a registry handoff's kind 6 and 8 changes are
	// derived on their own path below
	if derived && len(c.Changes) != 0 {
		return nil, fmt.Errorf("%w: epoch %d: %w", ErrRequestHistory, epoch, q3format.ErrDirectShardChange)
	}
	for _, ch := range c.Changes {
		if ch.Kind != assignment.ChangeReplaceShardValidators {
			return nil, errors.Join(ErrRequestHistory, assignment.ErrUnsupportedChange)
		}
		_, succ, err := assignment.DecodeReplaceShardValidators(ch.Payload)
		if err != nil {
			return nil, errors.Join(ErrRequestHistory, err)
		}
		if succ.PartitionID == partition && succ.ShardID.Equal(shard) {
			return nil, fmt.Errorf("%w: epoch %d replaces the validators of this shard", ErrRequestHistory, epoch)
		}
	}
	if evm.PartitionID != partition || !evm.ShardID.Equal(shard) {
		// a VR handoff's Accepted kind 6 or 8 change of this shard is its real activation
		if act, ok, err := storage.RegistryActivationFromVerifiedV3(last, e, record, preimage, h.cfg.HashAlg, h.cfg.Version); err != nil {
			return nil, errors.Join(ErrRequestHistory, err)
		} else if ok {
			if !bytes.Equal(record.PredecessorBodyID, last.RootBody()) {
				return nil, fmt.Errorf("%w: epoch %d does not follow the previous root interval", ErrRequestHistory, epoch)
			}
			return act, nil
		}
		// the assignment of the designated EVM shard is not this shard's: its history continues under this root interval
		cont, err := storage.RequestContinuationFromVerifiedV3(last, e, preimage, h.cfg.HashAlg, h.cfg.Version)
		if err != nil {
			return nil, errors.Join(ErrRequestHistory, err)
		}
		return cont, nil
	}
	// defense in depth behind the verified q3format history (contiguous and predecessor-linked): unreachable from a verified runtime
	if !bytes.Equal(record.PredecessorBodyID, last.RootBody()) {
		return nil, fmt.Errorf("%w: epoch %d does not follow the previous root interval", ErrRequestHistory, epoch)
	}
	act, err := storage.ActivationFromVerifiedV3(e, record, preimage, h.cfg.HashAlg, h.cfg.Version)
	if err != nil {
		return nil, errors.Join(ErrRequestHistory, err)
	}
	return act, nil
}
