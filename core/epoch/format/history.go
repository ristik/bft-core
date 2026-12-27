package q3format

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"

	"github.com/fxamacker/cbor/v2"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

var (
	// ErrHistory is returned for a link that does not extend the verified history, or a history that cannot be started.
	ErrHistory = errors.New("q3format: invalid or inconsistent trust history")
	// ErrMissingHistory is returned for a link that skips an epoch the verified history does not hold; the sender must supply it.
	ErrMissingHistory = errors.New("q3format: required trust history is missing")
	// ErrUnknownEpoch is returned for an epoch or round the verified history does not cover. It never means scheme 1.
	ErrUnknownEpoch = errors.New("q3format: epoch outside the verified history")
	// ErrOutsideInterval is returned for ordinary work outside the epoch's [A*, next A*) interval.
	ErrOutsideInterval = errors.New("q3format: round outside the epoch's active interval")
	// ErrNetwork is returned when a body or tuple names a network other than the history authority's.
	ErrNetwork = errors.New("q3format: network differs from the history authority")
	// ErrGenesis is returned when a tuple names a root genesis other than the history's.
	ErrGenesis = errors.New("q3format: root genesis differs from the history authority")
	// ErrActivation is returned when the committed record that would activate a body is not authenticated by the previous
	// epoch's committee. It wraps the verifier's own refusal.
	ErrActivation = errors.New("q3format: activation is not authenticated by a committed record")
	// ErrBinding is returned when an authenticated record does not bind the body, predecessor, boundary or candidate it is
	// presented with.
	ErrBinding = errors.New("q3format: committed record does not bind the presented body or candidate")
	// ErrScheme is returned when the previous epoch's signing scheme has no verifier here yet; there is no fallback to scheme 1.
	ErrScheme = errors.New("q3format: no verifier for the previous epoch's signing scheme")
)

// MaxOldCommitProof bounds one old-commit proof, as trustactivation does.
const MaxOldCommitProof = 1 << 20

// Entry is one verified epoch of the history. It can be built only by NewHistory or WithV3, each of which authenticates it; a
// caller cannot construct an activation.
type Entry struct {
	epoch, start, version, scheme uint64
	earliest                      uint64 // the body's A_min
	priorVersion                  uint64
	config                        *ProtocolConfig
	bodyID, commitID, anchorID    [32]byte
	priorID                       [32]byte
	tb                            *types.RootTrustBaseV1 // verifier projection of this epoch's committee
	// handoff and genesis are what the old committee's verified commit derived, kept for a V3 entry so that an installer takes
	// them from the verified history and never from a caller-built record.
	handoff *handoffmodel.VerifiedHandoff
	genesis *handoffstate.EpochGenesis
	// rootOnly is true when the candidate digest the committed record binds is the operator candidate recomputed from the body's own
	// members: no EVM assignment preimage is committed, so none can be omitted.
	rootOnly bool
	// frozenParent is the revision-4 parent authenticated by the terminal control state.
	frozenParent [32]byte
	// body is the canonical encoding of the V3 body the committed record names: SHA-256 of it is the committed NextBodyID.
	body []byte
	// preimage is the canonical candidate preimage the committed digest names (empty for a root-only entry). The next link's recovery
	// exemption chains to it: a recovery replaces exactly this primary.
	preimage []byte
	// lastAssignment retains a reference to the latest assignment-bearing
	// verified preimage, including across root-only epochs.
	lastAssignment []byte
	// utbEntry is the unsigned signed-trust-base entry of this epoch, derived once when the entry is minted on a chain of the final-handoff endorsement
	// rule and nil on any other: what the old committee must have endorsed, and the predecessor of the next one.
	utbEntry *types.RootTrustBaseV2
}

// RootOnly reports whether the committed record binds exactly the root-only operator candidate of this entry's members. It is
// derived from the authenticated record when the entry is minted; an entry whose committed candidate is anything else (an EVM
// assignment) is not root-only, however its candidate bytes are presented later.
func (e Entry) RootOnly() bool { return e.rootOnly }

func (e Entry) Epoch() uint64 { return e.epoch }
func (e Entry) Start() uint64 { return e.start } // the actual activation boundary A*

// EarliestActivation is the body's A_min, the lower bound A* had to meet.
func (e Entry) EarliestActivation() uint64 { return e.earliest }
func (e Entry) Version() uint64            { return e.version }

// MemberCount is the number of members of this epoch's committee.
func (e Entry) MemberCount() int {
	if e.tb == nil {
		return 0
	}
	return len(e.tb.RootNodes)
}

// Scheme is the explicit signing scheme of the epoch: 1 for every legacy epoch, the tuple's for a V3 epoch.
func (e Entry) Scheme() uint64               { return e.scheme }
func (e Entry) BodyID() [32]byte             { return e.bodyID }
func (e Entry) ActivationCommitID() [32]byte { return e.commitID }
func (e Entry) AnchorID() [32]byte           { return e.anchorID }
func (e Entry) Config() (ProtocolConfig, bool) {
	if e.config == nil {
		return ProtocolConfig{}, false
	}
	return *e.config, true
}

func (e Entry) Derived() bool { return e.config != nil && e.config.Derived() }

// StandingConsent is whether the entry's tuple is the standing-consent profile.
func (e Entry) StandingConsent() bool { return e.config != nil && e.config.StandingConsent() }

// Anchor is the epoch-qualified coordinate the successor's first ordinary work is anchored at: (E, A*-1).
func (e Entry) Anchor() (epoch, round uint64) {
	if e.start == 0 {
		return e.epoch, 0 // the genesis epoch has no predecessor to anchor on
	}
	return e.epoch, e.start - 1
}

// Projection is a private copy of the epoch's verifier projection (members, exact weights, threshold, start). For a V3 entry it
// carries the body's state summary and change-record hash. It is a derived view: it is never the configuration identity.
func (e Entry) Projection() *types.RootTrustBaseV1 { return cloneTrustBase(e.tb) }

// Handoff is the verified old-committee commit this V3 entry was activated by and the epoch genesis derived from it. It is
// false for a legacy entry. The values are copies.
func (e Entry) Handoff() (handoffmodel.VerifiedHandoff, handoffstate.EpochGenesis, bool) {
	if e.handoff == nil || e.genesis == nil {
		return handoffmodel.VerifiedHandoff{}, handoffstate.EpochGenesis{}, false
	}
	v, g := *e.handoff, *e.genesis
	v.RecordID, v.Root, v.ControlDigest = bytes.Clone(v.RecordID), bytes.Clone(v.Root), bytes.Clone(v.ControlDigest)
	v.Record.PredecessorBodyID, v.Record.FrozenID = bytes.Clone(v.Record.PredecessorBodyID), bytes.Clone(v.Record.FrozenID)
	v.Record.NextBodyID, v.Record.SuccessorTRHash = bytes.Clone(v.Record.NextBodyID), bytes.Clone(v.Record.SuccessorTRHash)
	g.NextBodyID, g.RecordID, g.Root, g.ControlDigest = bytes.Clone(g.NextBodyID), bytes.Clone(g.RecordID), bytes.Clone(g.Root), bytes.Clone(g.ControlDigest)
	g.FrozenID, g.SuccessorTRHash = bytes.Clone(g.FrozenID), bytes.Clone(g.SuccessorTRHash)
	return v, g, true
}

// BodyEncoding is a copy of the canonical V3 body bytes this activation's identity is the hash of; nil for a legacy entry. A consumer
// that retains the body for derivation (the root's candidate-bearing install) takes it from here, never from the caller.
func (e Entry) BodyEncoding() []byte { return bytes.Clone(e.body) }

// AssignmentPreimage returns the most recent authenticated assignment-bearing
// candidate at this epoch. A nil value identifies the pinned genesis roster.
func (e Entry) AssignmentPreimage() []byte { return bytes.Clone(e.lastAssignment) }

// Claim is what an envelope asserts about an entry; the verifier derives the same value and compares every field.
type Claim struct {
	Epoch, Start     uint64
	BodyID, CommitID [32]byte
	PriorVersion     uint64
	PriorID          [32]byte
}

func (e Entry) claim() Claim {
	return Claim{e.epoch, e.start, e.bodyID, e.commitID, e.priorVersion, e.priorID}
}

// Claim is the committed record's identity for this verified entry: what a durable install journal binds itself to.
func (e Entry) Claim() Claim { return e.claim() }

// History is the explicit, ordered, verified chain of epochs from the root genesis. Its network and genesis identity are the
// authority every later body is checked against. It is immutable: the With methods return an extended copy.
type History struct {
	network uint64
	genesis [32]byte
	entries []Entry
	// protocol is the deployment's pinned tuple. It governs the genesis epoch too, whose trust base names none (it signs with scheme 1), and every
	// activation must carry exactly it.
	protocol ProtocolConfig
	// tail is claimed by the one extension that may append into the spare capacity after entries (see extend). It is shared by the copies
	// of a history that share its entries (WithProtocol), and nil for a history that must always be copied to extend.
	tail *atomic.Bool
}

// Protocol is the deployment's pinned protocol tuple, the one of every epoch of the chain.
func (h *History) Protocol() ProtocolConfig { return h.protocol }

// WithProtocol returns the history with the deployment's pinned tuple, which must be a valid one of this chain. Without it the chain is one of
// Q3Config.
func (h *History) WithProtocol(cfg ProtocolConfig) (*History, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if cfg.Network != h.network || cfg.Genesis != h.genesis {
		return nil, fmt.Errorf("%w: the pinned tuple is of another network or genesis", ErrConfig)
	}
	if len(h.entries) != 1 {
		return nil, fmt.Errorf("%w: the tuple is pinned at the genesis and the history holds activations", ErrConfig)
	}
	if h.protocol.GovernedGenesis() && cfg != h.protocol {
		return nil, fmt.Errorf("%w: a governed genesis cannot change its pinned protocol", ErrConfig)
	}
	c := *h
	c.protocol = cfg
	if cfg.GovernedGenesis() {
		if err := weightvalidation.RootTrustBase(h.entries[0].tb, weightvalidation.ModeWeighted); err != nil {
			return nil, errors.Join(ErrHistory, err)
		}
		// The first entry is still genesis, not a synthetic activation. It
		// has no successor body, commitment or install journal to validate.
		c.entries = slices.Clone(h.entries)
		c.entries[0].scheme = cfg.SigningScheme
		c.tail = new(atomic.Bool)
	}
	return &c, nil
}

// UTB reports whether this is a UTB chain: its genesis epoch, and so every epoch after it, endorses the successor trust-base entry.
func (h *History) UTB() bool { return h.protocol.UTB() }

// UTBFinal reports whether the chain's epochs endorse the successor entry only once the handoff is final (votesig.Config.UTBFinal).
func (h *History) UTBFinal() bool { return h.protocol.UTBFinal() }

// NewHistory starts a history at the deployment's genesis trust base: epoch 1, self-signed by a unit committee. Its network is the
// authority's, and the root-genesis identity is its hash including signatures. No later bootstrap anchor exists.
func NewHistory(genesis *types.RootTrustBaseV1) (*History, error) {
	return newHistory(genesis, ProtocolConfig{})
}

// NewHistoryWithProtocol admits a fresh weighted genesis only under its exact
// independently pinned governed tuple; legacy histories retain unit genesis.
func NewHistoryWithProtocol(genesis *types.RootTrustBaseV1, cfg ProtocolConfig) (*History, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return newHistory(genesis, cfg)
}

func newHistory(genesis *types.RootTrustBaseV1, cfg ProtocolConfig) (*History, error) {
	mode := weightvalidation.ModeUnit
	if cfg.GovernedGenesis() {
		mode = weightvalidation.ModeWeighted
	}
	if err := weightvalidation.RootTrustBase(genesis, mode); err != nil {
		return nil, errors.Join(ErrHistory, err)
	}
	if err := quorumweight.VerifyTrustBase(genesis, nil); err != nil {
		return nil, errors.Join(ErrHistory, err)
	}
	id, err := genesis.Hash(crypto.SHA256)
	if err != nil {
		return nil, errors.Join(ErrHistory, err)
	}
	owned := cloneTrustBase(genesis) // the history is the owner of its authority: a later change by the caller must not alter it
	h := &History{network: uint64(genesis.NetworkID), tail: new(atomic.Bool)}
	copy(h.genesis[:], id)
	h.protocol = Q3Config(h.network, h.genesis)
	e := Entry{epoch: 1, start: genesis.EpochStart, version: 1, scheme: 1, bodyID: h.genesis, tb: owned}
	h.entries = []Entry{e}
	if cfg != (ProtocolConfig{}) {
		return h.WithProtocol(cfg)
	}
	return h, nil
}

// cloneTrustBase is a deep copy: new node records (not copies of a NodeInfo, which carries a sync.Once), keys, hashes and signatures.
func cloneTrustBase(tb *types.RootTrustBaseV1) *types.RootTrustBaseV1 {
	c := *tb
	c.RootNodes = make([]*types.NodeInfo, len(tb.RootNodes))
	for i, n := range tb.RootNodes {
		if n != nil {
			c.RootNodes[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: bytes.Clone(n.SigKey), Stake: n.Stake}
		}
	}
	c.StateHash, c.ChangeRecordHash, c.PreviousEntryHash = bytes.Clone(tb.StateHash), bytes.Clone(tb.ChangeRecordHash), bytes.Clone(tb.PreviousEntryHash)
	if tb.Signatures != nil {
		c.Signatures = make(map[string]hex.Bytes, len(tb.Signatures))
		for k, v := range tb.Signatures {
			c.Signatures[k] = bytes.Clone(v)
		}
	}
	return &c
}

// Network and Genesis are the authority a body's network and tuple are checked against.
func (h *History) Network() uint64   { return h.network }
func (h *History) Genesis() [32]byte { return h.genesis }
func (h *History) Tip() Entry        { return h.entries[len(h.entries)-1] }

// ForEpoch is the verified entry of an epoch, or ErrUnknownEpoch. An absent epoch is never a legacy default.
func (h *History) ForEpoch(epoch uint64) (Entry, error) {
	// Epochs are consecutive, so the entry is found by offset; a history whose epochs are not (it cannot be built by this package) falls back to the scan.
	if len(h.entries) > 0 && epoch >= h.entries[0].epoch {
		if i := epoch - h.entries[0].epoch; i < uint64(len(h.entries)) && h.entries[i].epoch == epoch {
			return h.entries[i], nil
		}
	}
	for _, e := range h.entries {
		if e.epoch == epoch {
			return e, nil
		}
	}
	return Entry{}, fmt.Errorf("%w: epoch %d", ErrUnknownEpoch, epoch)
}

// Empty reports whether a history holds a verified entry.
func (h *History) Empty() bool { return h == nil || len(h.entries) == 0 }

// FirstEpoch is the epoch of the genesis entry of this history: the epoch a registry installed from it must name as its genesis epoch.
func (h *History) FirstEpoch() uint64 { return h.entries[0].epoch }

// Mode reports the committee validation rules in the authenticated history.
// It does not publish an activation: callers that serve live work also
// require the runtime's completed-install gate.
func (h *History) Mode(epoch uint64) (weightvalidation.Mode, error) {
	e, err := h.ForEpoch(epoch)
	if err != nil {
		return 0, err
	}
	if _, activated := e.Config(); activated || (epoch == h.FirstEpoch() && h.Protocol().GovernedGenesis()) {
		return weightvalidation.ModeWeighted, nil
	}
	return weightvalidation.ModeUnit, nil
}

// Signing is the explicit signing configuration of an epoch's messages: scheme 1 for a verified legacy epoch, the tuple's scheme
// and the chain's genesis identity for a verified V3 epoch. An epoch the history does not hold is ErrUnknownEpoch, never scheme 1.
func (h *History) Signing(epoch uint64) (votesig.Config, error) {
	e, err := h.ForEpoch(epoch)
	if err != nil {
		return votesig.Config{}, err
	}
	if e.config == nil {
		genesis := e.epoch == h.entries[0].epoch
		if genesis && h.protocol.GovernedGenesis() {
			return h.protocol.Signing(), nil
		}
		return votesig.Config{Scheme: votesig.SchemeLegacy, Network: h.network, UTB: genesis && h.UTB(), UTBFinal: genesis && h.UTBFinal()}, nil
	}
	return e.config.Signing(), nil
}

// LeaderPolicy is the leader selection policy of an epoch's rounds: "legacy" for a verified legacy epoch, the tuple's policy for a
// verified V3 epoch. An epoch the history does not hold is ErrUnknownEpoch, never "legacy".
func (h *History) LeaderPolicy(epoch uint64) (string, error) {
	e, err := h.ForEpoch(epoch)
	if err != nil {
		return "", err
	}
	if e.config == nil {
		if e.epoch == h.entries[0].epoch && h.protocol.GovernedGenesis() {
			return h.protocol.LeaderPolicy, nil
		}
		return LeaderPolicyLegacy, nil
	}
	return e.config.LeaderPolicy, nil
}

// ForRound is the entry whose interval [A*, next A*) holds round.
func (h *History) ForRound(round uint64) (Entry, error) {
	for i := len(h.entries) - 1; i >= 0; i-- {
		if round >= h.entries[i].start {
			return h.entries[i], nil
		}
	}
	return Entry{}, fmt.Errorf("%w: round %d", ErrUnknownEpoch, round)
}

// Ordinary admits ordinary work at (epoch, round) only inside the epoch's own interval. Old suffix certificates beyond A*
// are old handoff evidence, authenticated by the commit-proof verifier, never ordinary old work. Bare rounds are never
// compared across epochs.
func (h *History) Ordinary(epoch, round uint64) error {
	e, err := h.ForEpoch(epoch)
	if err != nil {
		return err
	}
	if round < e.start {
		return fmt.Errorf("%w: round %d before A*=%d of epoch %d", ErrOutsideInterval, round, e.start, epoch)
	}
	if next, err := h.ForEpoch(epoch + 1); err == nil && round >= next.start {
		return fmt.Errorf("%w: round %d at or after the boundary %d", ErrOutsideInterval, round, next.start)
	}
	return nil
}

// extend is h with e appended. A history is immutable, so the entries an extension shares with h are never written again. The first
// extension of a history appends into the spare capacity of its backing array, so a replay of N epochs copies O(N) entries in all rather
// than the whole history per epoch. Any further extension of the same history (a second envelope verified against it, a verify racing an
// adopt) copies into an array of its own, so no two extensions ever write the same slot.
func (h *History) extend(e Entry) *History {
	if !e.rootOnly && len(e.preimage) != 0 {
		e.lastAssignment = e.preimage
	} else if len(h.entries) != 0 {
		e.lastAssignment = h.entries[len(h.entries)-1].lastAssignment
	}
	entries := h.entries
	if len(entries) == cap(entries) || h.tail == nil || !h.tail.CompareAndSwap(false, true) {
		entries = append(make([]Entry, 0, 2*len(h.entries)+1), h.entries...)
	}
	return &History{network: h.network, genesis: h.genesis, entries: append(entries, e), protocol: h.protocol, tail: new(atomic.Bool)}
}

// Evidence is the frozen-state input the committed record binds: the pre-freeze summary, the frozen EVM parent and the
// candidate digest.
type Evidence struct {
	Summary, FrozenParent, CandidateDigest []byte
}

// Link is everything one V3 activation needs beyond the history: the body, the evidence its candidate rests on, the canonical
// candidate preimage (empty for a root-only change; it selects the readiness evidence, see readiness), the old committee's commit
// proof (canonical OldCommitProof bytes), the successor readiness receipts (none for a verified exact recovery),
// and the claim the sender makes about the result.
type Link struct {
	Body     BodyV3
	Evidence Evidence
	Preimage []byte
	Proof    []byte
	Receipts []Receipt
	Claim    Claim
}

func decodeProof(proof []byte) (p handoff.OldCommitProof, err error) {
	if len(proof) == 0 || len(proof) > MaxOldCommitProof {
		return p, fmt.Errorf("%w: proof of %d bytes", ErrTooLarge, len(proof))
	}
	if err := types.Cbor.Unmarshal(proof, &p); err != nil {
		return p, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if again, err := types.Cbor.Marshal(p); err != nil || !bytes.Equal(again, proof) {
		return p, fmt.Errorf("%w: proof is not canonical", ErrFormat)
	}
	return p, nil
}

// SuccessorProjection is what a committed handoff record r installs from its body b: the successor root trust base, which starts at the record's
// activation round, and the epoch genesis that names the old checkpoint (its state root and control digest). The history mints its activation
// entries with it, and the old committee's executor runs the same function over the final state of the block that orders r, before any root
// votes for it, so both derive the same bytes. The body is the one r names; the caller has checked that.
func SuccessorProjection(b BodyV3, r handoffstate.OrderedHandoffRecord, root, control []byte) (*types.RootTrustBaseV1, handoffstate.EpochGenesis, error) {
	tb, err := projection(b.Members, b.Network, b.Epoch, r.ActivationRound, b.RootThreshold)
	if err != nil {
		return nil, handoffstate.EpochGenesis{}, errors.Join(ErrBody, err)
	}
	tb.StateHash, tb.ChangeRecordHash = bytes.Clone(b.StateSummary), bytes.Clone(b.ChangeRecordHash)
	id := b.Identity()
	return tb, handoffstate.EpochGenesis{Network: b.Network, Epoch: b.Epoch, Start: r.ActivationRound, OrderedRound: r.OrderedRound, NextBodyID: id[:],
		RecordID: r.ID(), Root: bytes.Clone(root), ControlDigest: bytes.Clone(control), FrozenID: bytes.Clone(r.FrozenID),
		SuccessorTRHash: bytes.Clone(r.SuccessorTRHash)}, nil
}

func projection(members trust.WeightSet, network, epoch, start, threshold uint64) (*types.RootTrustBaseV1, error) {
	nodes := make([]*types.NodeInfo, len(members))
	for i, m := range members {
		nodes[i] = &types.NodeInfo{NodeID: m.NodeID, SigKey: bytes.Clone(m.ConsensusKey), Stake: m.Weight}
	}
	return quorumweight.NewTrustBase(types.NetworkID(network), nodes, types.WithEpoch(epoch), types.WithEpochStart(start), types.WithQuorumThreshold(threshold))
}

// verifyCommit verifies the commit proof of an activation of the epoch after prior under prior's own rule: its committee, weights
// and threshold from the verified entry, and its signing scheme from the history's explicit record of that epoch (scheme 1 for the
// genesis epoch, the tuple's scheme for an activated one), with the endorsement of the successor trust-base entry where that rule demands it. An epoch whose scheme has no verifier is ErrScheme, never scheme 1.
func (h *History) verifyCommit(prior Entry, p handoff.OldCommitProof) (handoff.VerifiedRecord, *rctypes.UTBCertificate, error) {
	cfg, err := h.Signing(prior.epoch)
	if err != nil {
		return handoff.VerifiedRecord{}, nil, err
	}
	if cfg.Scheme != votesig.SchemeLegacy && cfg.Scheme != votesig.SchemeDomainBound {
		return handoff.VerifiedRecord{}, nil, fmt.Errorf("%w: scheme %d", ErrScheme, cfg.Scheme)
	}
	return handoff.VerifyActivationProof(p, prior.tb, cfg)
}

// endorsed derives the unsigned trust-base entry of the epoch tb describes from its predecessor in this history and requires the old committee's endorsement to
// be of exactly it. It is the rule of a chain that endorses final handoffs (UTBFinal), where no certificate of the commit carries the entry: this check is the
// one every consumer of the history passes, a root's install, a staged journal and a signing authority alike. On any other chain it derives nothing.
func (h *History) endorsed(prior Entry, tb *types.RootTrustBaseV1, endorsement *rctypes.UTBCertificate) (*types.RootTrustBaseV2, error) {
	if !h.UTBFinal() {
		return nil, nil
	}
	prev := prior.utbEntry
	if prev == nil { // the genesis entry: nothing endorses it, its identity is the deployment's pin
		var err error
		if prev, err = utb.BuildUnsigned(nil, utb.FromProjection(prior.tb)); err != nil {
			return nil, fmt.Errorf("trust-base entry of epoch %d: %w", prior.epoch, err)
		}
	}
	facts := utb.FromProjection(tb)
	if h.protocol.Checkpoint() {
		commitment, err := endorsedCommitment(endorsement)
		if err != nil {
			return nil, fmt.Errorf("trust-base entry of epoch %d: %w", tb.Epoch, err)
		}
		facts.StateHash = commitment
	}
	entry, err := utb.BuildUnsigned(prev, facts)
	if err != nil {
		return nil, fmt.Errorf("trust-base entry of epoch %d: %w", tb.Epoch, err)
	}
	return entry, handoff.CheckEndorsedEntry(endorsement, entry)
}

// endorsedCommitment is the 32-byte state commitment of the strictly decoded endorsed entry, on a chain of the checkpoint profile (ProtocolConfig.Checkpoint).
// A history holds the verified body and both proofs but no state at H, so it cannot derive the descriptor: it takes only this field from the signed bytes
// and derives every other field itself, and the whole entry is then compared with the endorsement, predecessor link included. The entry it keeps is an
// unopened commitment: it says that the old committee endorsed it, never what it commits to, and the body's state summary never stands in for it.
func endorsedCommitment(endorsement *rctypes.UTBCertificate) ([]byte, error) {
	if endorsement == nil {
		return nil, fmt.Errorf("%w: no endorsement of the successor entry", ErrActivation)
	}
	signed, err := decodeUnsignedEntry(endorsement.Unsigned)
	if err != nil {
		return nil, fmt.Errorf("%w: the endorsed entry: %w", ErrActivation, err)
	}
	if len(signed.StateHash) != 32 {
		return nil, fmt.Errorf("%w: the endorsed entry's state commitment is %d bytes", ErrActivation, len(signed.StateHash))
	}
	return bytes.Clone(signed.StateHash), nil
}

// decodeUnsignedEntry decodes the unsigned bytes of an endorsed entry (types.RootTrustBaseV2.SigBytes: the signatures encoded as null). The strict decoder
// of a signed entry refuses a successor without signatures, so the tagged content is decoded as it is, and only the one byte form SigBytes gives is
// accepted. The caller compares the whole entry it derives with these bytes; this only reads the field it cannot derive.
func decodeUnsignedEntry(raw []byte) (*types.RootTrustBaseV2, error) {
	var tagged cbor.RawTag
	if err := cbor.Unmarshal(raw, &tagged); err != nil {
		return nil, err
	}
	if tagged.Number != types.UnicityTrustBaseTag {
		return nil, fmt.Errorf("%w: tag %d", ErrFormat, tagged.Number)
	}
	type plain types.RootTrustBaseV2
	var out types.RootTrustBaseV2
	if err := cbor.Unmarshal(tagged.Content, (*plain)(&out)); err != nil {
		return nil, err
	}
	again, err := out.SigBytes()
	if err != nil {
		return nil, err
	}
	if len(out.Signatures) != 0 || !bytes.Equal(again, raw) {
		return nil, fmt.Errorf("%w: not the unsigned form of an entry", ErrFormat)
	}
	return &out, nil
}

// WithV3 appends one V3 epoch. An activation is minted only from a record the previous epoch's committee committed: the
// previous epoch's keys, weights and scheme come solely from this history, the commit proof and its control leaf are verified
// under them, and only then are the record's body, predecessor, boundary and candidate compared with the presented link. The
// body's network and tuple are checked against the history authority, never against the link's own claim.
func (h *History) WithV3(l Link) (*History, error) {
	tip, b := h.Tip(), l.Body
	if err := b.Validate(); err != nil {
		return nil, err
	}
	if b.Network != h.network { // the tuple's network is the body's: Validate has checked it
		return nil, fmt.Errorf("%w: body %d, authority %d", ErrNetwork, b.Network, h.network)
	}
	if b.Config.Genesis != h.genesis {
		return nil, ErrGenesis
	}
	// The tuple is one choice for the whole chain, made at the genesis, so no activation can change a rule, not even the first one. A UTB epoch that
	// follows or precedes one without the signed entries, for example, would leave a gap in the signed chain.
	if b.Config != h.protocol {
		return nil, fmt.Errorf("%w: the body's tuple (revision %d, vote codec %d) is not the chain's (revision %d, vote codec %d)", ErrConfig,
			b.Config.Revision, b.Config.VoteCodec, h.protocol.Revision, h.protocol.VoteCodec)
	}
	switch {
	case b.Epoch > tip.epoch+1:
		return nil, fmt.Errorf("%w: epoch %d after %d", ErrMissingHistory, b.Epoch, tip.epoch)
	case b.Epoch != tip.epoch+1:
		return nil, fmt.Errorf("%w: epoch %d does not follow %d", ErrHistory, b.Epoch, tip.epoch)
	}
	prior := Prior{Network: h.network, Epoch: tip.epoch, BodyVersion: tip.version, Identity: tip.bodyID[:]}
	if want, err := prior.Hash(); err != nil || !bytes.Equal(want, b.PredecessorHash) {
		return nil, fmt.Errorf("%w: body predecessor is not the tip's", ErrPrior)
	}
	p, err := decodeProof(l.Proof)
	if err != nil {
		return nil, err
	}
	if err := requireFreezeCompanionHash(b, p.Control); err != nil {
		return nil, err
	}
	v, endorsement, err := h.verifyCommit(tip, p)
	if err != nil {
		return nil, errors.Join(ErrActivation, err)
	}
	r, id := p.Record, b.Identity()
	switch {
	case !bytes.Equal(r.NextBodyID, id[:]):
		return nil, fmt.Errorf("%w: record names another body", ErrBinding)
	case !bytes.Equal(r.PredecessorBodyID, tip.bodyID[:]):
		return nil, fmt.Errorf("%w: record names another predecessor", ErrBinding)
	case r.ActivationRound < b.EarliestActivation:
		return nil, fmt.Errorf("%w: A*=%d before A_min=%d", ErrBinding, r.ActivationRound, b.EarliestActivation)
	case r.ActivationRound <= tip.start:
		return nil, fmt.Errorf("%w: A*=%d does not follow the epoch start %d", ErrBinding, r.ActivationRound, tip.start)
	}
	if err := bindCandidate(b, r, l.Evidence); err != nil {
		return nil, err
	}
	rootOnly, err := h.verifyLinkReadiness(b, r, p.Control, l.Evidence, l.Preimage, tip, l.Receipts)
	if err != nil {
		return nil, err
	}
	tb, anchor, err := SuccessorProjection(b, r, v.StateRoot[:], v.ControlDigest[:])
	if err != nil {
		return nil, err
	}
	entry, err := h.endorsed(tip, tb, endorsement)
	if err != nil {
		return nil, errors.Join(ErrActivation, err)
	}
	cfg := b.Config
	verified := handoffmodel.VerifiedHandoff{RecordID: bytes.Clone(v.RecordID[:]), Root: bytes.Clone(v.StateRoot[:]), ControlDigest: bytes.Clone(v.ControlDigest[:]),
		OrderRound: v.OrderRound, CommitSealRound: v.CommitSealRound, Epoch: v.SignerEpoch, Record: r}
	e := Entry{epoch: b.Epoch, start: r.ActivationRound, earliest: b.EarliestActivation, version: BodyVersion, scheme: cfg.SigningScheme, priorVersion: tip.version, priorID: tip.bodyID,
		config: &cfg, bodyID: id, commitID: v.RecordID, tb: tb, handoff: &verified, genesis: &anchor, rootOnly: rootOnly, body: b.Encode(), preimage: bytes.Clone(l.Preimage), utbEntry: entry}
	copy(e.anchorID[:], anchor.ID())
	copy(e.frozenParent[:], p.Control.FrozenParent)
	return h.extend(e), nil
}

// bindCandidate checks that the committed record's frozen identity and the body's change-record hash are those of the
// evidence: the same candidate, attempt, predecessor and boundary bound before the old committee ordered the commit.
func bindCandidate(b BodyV3, r handoffstate.OrderedHandoffRecord, ev Evidence) error {
	if len(ev.CandidateDigest) != 32 || len(ev.Summary) == 0 || len(ev.FrozenParent) == 0 || len(ev.Summary) > maxField || len(ev.FrozenParent) > maxField {
		return fmt.Errorf("%w: incomplete or oversize evidence", ErrBinding)
	}
	id := b.Identity()
	if !bytes.Equal(handoffstate.D4FrozenID(id[:], ev.Summary, ev.FrozenParent, ev.CandidateDigest, r.Attempt, r.PredecessorBodyID), r.FrozenID) {
		return fmt.Errorf("%w: frozen identity", ErrBinding)
	}
	if !bytes.Equal(handoffstate.D4CandidateContextHash(r.Network, r.PredecessorBodyID, r.Attempt, ev.CandidateDigest, b.EarliestActivation), b.ChangeRecordHash) {
		return fmt.Errorf("%w: candidate context", ErrBinding)
	}
	return nil
}

// BindCandidate is bindCandidate for a verifier that holds the body, the committed record and the evidence but no history: the
// P85 closure verifier, which judges the closed epoch's terminal handoff against its own committee.
func BindCandidate(b BodyV3, r handoffstate.OrderedHandoffRecord, ev Evidence) error {
	return bindCandidate(b, r, ev)
}
