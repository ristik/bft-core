// Package vrschedule is the root side of the validator-registry (VR) handoff protocol (VT-05b, ristik/bft-core#1159; design section
// 5.3): it observes VR's published outputs at the EVM blocks the committed root chain certifies (stage 0), derives the intent the
// executor judges HandoffView and Freeze v5 against (storage.VRIntents, over vrhandoff), and holds the root's protocol state.
package vrschedule

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync/atomic"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"

	"github.com/unicitynetwork/bft-core/evm/registry/state"
)

// ErrUnavailable reports an intent this root cannot derive yet because an off-consensus input is missing: R's committed source or VR's
// output at the latest certified EVM block has not been observed. It is unavailable, never false: the executor does not vote.
var ErrUnavailable = errors.New("vrschedule: intent input not observed yet")

// Intents is storage.VRIntents over the observed sources and outputs (vrhandoff.NewIntent).
//
// A Freeze v5 query derives the intent from committed history and the VR proof at P alone: the output state is the Freeze's own witness,
// verified here against P's certified state root, the members and changes are the certified candidate's (hash-verified against that
// proof), and the candidate must be exactly the derived unsigned candidate plus valid possession proofs. Only the source (stage 0) is
// read from the observed history. Any other query (a HandoffView, the committed opening) reads VR's output at the latest certified EVM
// block from the observer's cache.
type Intents struct {
	Deployment rootregistry.Deployment
	Pins       vrstate.Pins
	// Config is the chain's Q3 protocol configuration: its Genesis is the intent's genesis, and the successor body carries it.
	Config  func() (q3format.ProtocolConfig, error)
	Sources *Sources
	Outputs *Outputs
	// Fetch reads VR's open output at a certified EVM block the cache does not hold (a HandoffView judged over an executed, uncommitted
	// parent): verified against the state root, then cached. Nil leaves an uncached state unavailable.
	Fetch func(blockHash, stateRoot [32]byte) (*vrhandoff.Output, error)
	// PublicationWitness retrieves the output record for a particular result at the certified EVM head.
	PublicationWitness func(blockHash, stateRoot [32]byte, result vrword.Word) ([]byte, error)
	publication        atomic.Pointer[publicationCommitment]
	// MissingSource is told that a derivation lacked the source of a result this root never observed (it joined or restarted after R's
	// publication): the node asks its peers for it (FetchSource), never blocking the derivation. Nil leaves it unavailable.
	MissingSource func(r vrword.Word)
}

func (p *Intents) Intent(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	d, ok, err := p.Derive(q)
	if err != nil || !ok {
		return storage.VRIntent{}, ok, err
	}
	return d.VRIntent, true, nil
}

type publicationCommitment struct {
	result, stateRoot, commit [32]byte
}

// VerifiedPublication compares the observer's durable first publication with the pinned registry's output for that result at
// the certified EVM head. The lookup works for retained outputs even when no new intent is derivable.
func (p *Intents) VerifiedPublication(result, stateRoot, blockHash [32]byte) (storage.VRSource, bool) {
	if p.Sources == nil || result == ([32]byte{}) || stateRoot == ([32]byte{}) || blockHash == ([32]byte{}) {
		return storage.VRSource{}, false
	}
	source, found := p.Sources.Get(result)
	if !found {
		if p.MissingSource != nil {
			p.MissingSource(result)
		}
		return storage.VRSource{}, false
	}
	if !bytes.Equal(source.ResultID, result[:]) || source.CertRootRound == 0 ||
		len(source.EVMBlockHash) != 32 || [32]byte(source.EVMBlockHash) == ([32]byte{}) ||
		len(source.OutputCommit) != 32 || [32]byte(source.OutputCommit) == ([32]byte{}) {
		return storage.VRSource{}, false
	}
	commit, ok := p.certifiedPublicationCommitment(result, stateRoot, blockHash)
	if !ok || !bytes.Equal(source.OutputCommit, commit[:]) {
		return storage.VRSource{}, false
	}
	return storage.VRSource{Result: result, AnchorRound: source.CertRootRound}, true
}

func (p *Intents) certifiedPublicationCommitment(result, stateRoot, blockHash [32]byte) ([32]byte, bool) {
	if held := p.publication.Load(); held != nil && held.result == result && held.stateRoot == stateRoot {
		return held.commit, true
	}
	if p.PublicationWitness == nil {
		return [32]byte{}, false
	}
	raw, err := p.PublicationWitness(blockHash, stateRoot, result)
	if err != nil {
		return [32]byte{}, false
	}
	proof, err := vrstate.VerifyOutput(raw, stateRoot, p.Pins, result)
	if err != nil || proof.Network != p.Pins.NetworkWord || proof.Output.OutputCommit == ([32]byte{}) {
		return [32]byte{}, false
	}
	commit := proof.Output.OutputCommit
	p.publication.Store(&publicationCommitment{result: result, stateRoot: stateRoot, commit: commit})
	return commit, true
}

// AwaitingResults reports the observer's durable publications awaiting header resolution.
func (p *Intents) AwaitingResults() [][32]byte {
	return p.Sources.AwaitingResults()
}

var (
	_ storage.VRIntentAbsence = (*Intents)(nil)
	_ storage.VRPublications  = (*Intents)(nil)
	_ storage.VRAwaiting      = (*Intents)(nil)
)

// Derived is everything one derivation yields: the executor's view (digest, anchor and, for a Freeze, the body and trust base), the intent
// itself, and the context a successor body of it is derived over.
type Derived struct {
	storage.VRIntent
	Intent    vrhandoff.Intent
	RootEpoch uint64
	Body      vrhandoff.BodyContext
	// ExpiresAtProgress is the output's certified expiry, carried for refusal diagnostics.
	ExpiresAtProgress uint64
}

// Derive is Intent with the intent itself.
func (p *Intents) Derive(q storage.VRIntentQuery) (Derived, bool, error) { return p.derive(q, true) }

// DeriveCached is Derive from the observer's cache only: an uncached output is unavailable, never fetched (a leader's own checks, which
// must not wait on the execution client).
func (p *Intents) DeriveCached(q storage.VRIntentQuery) (Derived, bool, error) {
	return p.derive(q, false)
}

func (p *Intents) derive(q storage.VRIntentQuery, fetch bool) (Derived, bool, error) {
	var none Derived
	if q.Control == nil || q.Root == nil || p.Config == nil || p.Sources == nil {
		return none, false, fmt.Errorf("%w: no context", ErrUnavailable)
	}
	state, err := rootregistry.DecodeRootState(q.Control.VR)
	if err != nil {
		return none, false, err
	}
	b := q.Backoff
	if b.Epoch != q.Epoch {
		return none, false, nil // the epoch's first attempt opens at the end of its first block
	}
	var out vrhandoff.Output
	if q.Candidate != nil {
		c, err := rootregistry.DecodeCandidate(q.Candidate, p.Deployment.StandingConsent)
		if err != nil || len(c.SourceRef) != 32 {
			return none, false, nil
		}
		r := vrword.Word(c.SourceRef)
		var s vradmit.OutputState
		if p.Deployment.StandingConsent {
			members, memberErr := vradmit.MembersOf(c.Identities)
			if memberErr != nil {
				return none, false, nil
			}
			s, err = vrstate.VerifyStandingOutput(q.Witness, q.LatestEVMRoot, p.Pins, r, members)
		} else {
			s, err = vrstate.VerifyOutput(q.Witness, q.LatestEVMRoot, p.Pins, r)
		}
		if err != nil {
			return none, false, nil // admission refuses the witness; no intent rests on it
		}
		changes := append([]rootregistry.RegistryChange(nil), c.RegistryChanges...)
		for i := range changes {
			changes[i].Verdict = 0
		}
		out = vrhandoff.Output{State: s, Members: c.Identities, Changes: changes}
	} else {
		if !q.LatestEVMOK || p.Outputs == nil {
			return none, false, nil
		}
		o, ok := p.Outputs.At(q.LatestEVMRoot)
		if !ok && fetch && p.Fetch != nil && len(q.LatestEVMBlock) == 32 {
			fetched, err := p.Fetch([32]byte(q.LatestEVMBlock), q.LatestEVMRoot)
			if err == nil {
				p.Outputs.Put(q.LatestEVMRoot, fetched)
				o, ok = fetched, true
			}
		}
		if !ok {
			return none, false, fmt.Errorf("%w: VR at the certified EVM state %x", ErrUnavailable, q.LatestEVMRoot[:8])
		}
		if o == nil {
			return none, false, nil // no open Published output there
		}
		out = *o
	}
	r := out.State.ResultID
	if acknowledgedOutput(state, r) {
		return none, false, nil
	}
	src, ok := p.Sources.Get(r)
	if !ok {
		if p.MissingSource != nil {
			p.MissingSource(r)
		}
		return none, false, fmt.Errorf("%w: the source of %x", ErrUnavailable, r[:8])
	}
	rc, facts, cfg, err := p.rootContext(q, state)
	if err != nil {
		return none, false, err
	}
	in, d, err := vrhandoff.NewIntent(rc, src.Source, out)
	if errors.Is(err, vrhandoff.ErrIntent) {
		return none, false, nil
	}
	if err != nil {
		return none, false, err
	}
	v := Derived{VRIntent: storage.VRIntent{Digest: d, Result: r, AnchorRound: in.AnchorRound, AnchorUCTime: AnchorUCTime(src, state)}, Intent: in, RootEpoch: q.Epoch,
		Body: vrhandoff.BodyContext{PredecessorLink: facts.Link, Config: cfg}, ExpiresAtProgress: out.State.Output.ExpiresAtProgress}
	if !p.Deployment.StandingConsent {
		if req, err := PoPRequestOf(in, d, q.Epoch); err == nil {
			v.VRIntent.Request = req
		}
	}
	if q.Candidate == nil {
		return v, true, nil
	}
	if _, err := vrhandoff.VerifyAssembly(in, vrhandoff.Assembly{IntentDigest: d[:], Candidate: q.Candidate}); err != nil {
		return none, false, nil
	}
	if v.VRIntent.Body, err = vrhandoff.DeriveBody(in, q.Epoch, sha256.Sum256(q.Candidate), v.Body); err != nil {
		return none, false, nil
	}
	if _, v.TrustBase, err = vrhandoff.TrustBase(in, q.Epoch); err != nil {
		return none, false, nil
	}
	return v, true, nil
}

// rootContext is the root half of an intent's context over the committed query.
func (p *Intents) rootContext(q storage.VRIntentQuery, state rootregistry.RootState) (vrhandoff.RootContext, storage.VRRootFacts, q3format.ProtocolConfig, error) {
	facts, err := q.Root()
	if err != nil {
		return vrhandoff.RootContext{}, facts, q3format.ProtocolConfig{}, err
	}
	cfg, err := p.Config()
	if err != nil {
		return vrhandoff.RootContext{}, facts, cfg, err
	}
	// the predecessor every record of the epoch names is the authority's (the control state carries zero at the genesis epoch)
	predecessor := facts.Predecessor
	if predecessor == nil {
		predecessor = q.Control.PredecessorBodyID
	}
	if len(predecessor) != 32 {
		return vrhandoff.RootContext{}, facts, cfg, fmt.Errorf("%w: predecessor", ErrUnavailable)
	}
	return vrhandoff.RootContext{Deployment: p.Deployment, Genesis: cfg.Genesis, RootEpoch: q.Epoch, Predecessor: [32]byte(predecessor),
		Attempt: q.Backoff.Attempt, AttemptOpenRound: state.AttemptOpenRound, Installed: facts.Installed, Lifecycle: facts.Lifecycle, Fold: facts.Fold,
		Derived: cfg.Derived()}, facts, cfg, nil
}

// IntentAbsent reports that the committed query (a HandoffView or the committed opening, never a Freeze's candidate) determines that no
// intent is derivable before any source is read: the backoff has not opened in the query's epoch, the committed state designates no EVM
// shard, VR has no open output at the certified state (a verified read, cached or fetched), VR's open output is the result the committed
// state has already acknowledged, or the unsigned candidate is refused under the
// committed root facts with served preimages that hash to the proven record. These are the facts every root's derivation rests on, so a root that lacks R's source reaches the same answer. An unavailable read
// or context, and an output whose candidate is derivable (whose intent then turns on the source), are false.
func (p *Intents) IntentAbsent(q storage.VRIntentQuery) bool {
	if q.Control == nil || q.Root == nil || q.Candidate != nil || p.Config == nil || p.Outputs == nil {
		return false
	}
	state, err := rootregistry.DecodeRootState(q.Control.VR)
	if err != nil {
		return false
	}
	if q.Backoff.Epoch != q.Epoch {
		return true
	}
	if !q.LatestEVMOK {
		return q.NoEVM // only a committed state that designates no EVM shard; an ambiguous or malformed one is incomplete evidence
	}
	o, ok := p.Outputs.At(q.LatestEVMRoot)
	if !ok && p.Fetch != nil && len(q.LatestEVMBlock) == 32 {
		fetched, err := p.Fetch([32]byte(q.LatestEVMBlock), q.LatestEVMRoot)
		if err != nil {
			return false
		}
		p.Outputs.Put(q.LatestEVMRoot, fetched)
		o, ok = fetched, true
	}
	if !ok {
		return false
	}
	if o == nil || acknowledgedOutput(state, o.State.ResultID) {
		return true
	}
	// Absence rests only on complete, verified inputs: served preimages that do not hash to the proven record are an incomplete read. It
	// is dropped so the next read fetches it again, and it proves nothing.
	if err := vrhandoff.VerifyServed(*o); err != nil {
		p.Outputs.Drop(q.LatestEVMRoot)
		return false
	}
	rc, _, _, err := p.rootContext(q, state)
	if err != nil {
		return false
	}
	_, err = vrhandoff.UnsignedCandidate(rc, *o)
	return errors.Is(err, vrhandoff.ErrIntent)
}

// acknowledgedOutput reports that VR's open output is the result the committed root state has already acknowledged. The root projects a
// Boundary at the block that certifies the EVM shard's first block of the new configuration, so its Ack and Boundary records reach VR only
// in a later EVM block. Until a certified EVM state includes them, VR still shows that result as the open Published output with no pending
// pair, and the lifecycle has no pending assignment. An unchanged committee then passes every candidate check. An intent over it would bind
// the new epoch's attempt with a HandoffView. Once the records land the intent is no longer derivable, and the next election's intent
// cannot take a view of its own in that attempt. A result is acknowledged once, so its output never derives an intent.
func acknowledgedOutput(state rootregistry.RootState, result vrword.Word) bool {
	return result != (vrword.Word{}) && result == state.Acknowledged
}

// AnchorUCTime is openTime(0): the committed UC time of the anchor block, which is the source's certifying block or the block that opened
// the attempt, whichever is later.
func AnchorUCTime(src SourceEntry, state rootregistry.RootState) uint64 {
	if src.CertRootRound >= state.AttemptOpenRound {
		return src.CertUCTime
	}
	return state.AttemptOpenUCTime
}

// PoPRequestOf is the PoP request an intent makes (#1319), without its deadline: the network, predecessor, result and attempt the intent
// binds, its candidate's identities (ascending staking id, the order Presence and the records use) as the roster, the intent digest and the
// root epoch it is derived in.
func PoPRequestOf(in vrhandoff.Intent, digest [32]byte, epoch uint64) (possession.PoPRequest, error) {
	cand, err := vrhandoff.CandidateOf(in)
	if err != nil {
		return possession.PoPRequest{}, err
	}
	ids := make([][]byte, len(cand.Identities))
	for i, m := range cand.Identities {
		ids[i] = m.StakingID
	}
	roster, err := possession.RosterOf(ids)
	if err != nil {
		return possession.PoPRequest{}, err
	}
	return possession.PoPRequest{Epoch: epoch, Network: in.Network, Predecessor: bytes.Clone(in.PredecessorBodyID), ResultID: bytes.Clone(in.Source.ResultID),
		Attempt: in.Attempt, Roster: roster, Intent: bytes.Clone(digest[:])}, nil
}
