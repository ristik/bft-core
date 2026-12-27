package checkpoint

import (
	"fmt"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// An operator or auditor opens a checkpoint with the deployment identity it obtained itself, never with one a mirror offers (design §3 step 1 and
// 3): the genesis trust base and entry, the two pins, and the entries either side of the handoff. This is the offline half of the audit; it reads no
// network and no store.

// Deployment is what an auditor has from its own release, independently of any evidence source.
type Deployment struct {
	Pins Pins
	// Genesis is the chain's genesis trust base and GenesisEntry the entry it gives; both are what the pins name.
	Genesis      *types.RootTrustBaseV1
	GenesisEntry *types.RootTrustBaseV2
}

// SigningConfig is the signing configuration of an epoch of this deployment, taken from the tuple the pins name: the scheme, the network and the
// genesis identity are the pinned tuple's own fields, so a verification setting is never an argument that could disagree with the configuration.
// The genesis identity is what a scheme-2 signature is bound to, so a certificate cannot be verified against a committee of another chain that
// happens to sign the same bytes.
func SigningConfig(d Deployment) (votesig.Config, error) {
	tuple, _, err := tupleOf(d.Genesis, d.GenesisEntry, d.Pins)
	if err != nil {
		return votesig.Config{}, err
	}
	c := tuple.Signing()
	if err := c.Validate(); err != nil {
		return votesig.Config{}, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	return c, nil
}

// SigningAt is the signing configuration of the outgoing epoch a handoff was sealed in. Legacy deployments sign the genesis epoch's messages with scheme 1 and
// take the pinned tuple's scheme from the second epoch on; governed deployments use the tuple from genesis, so one setting for every epoch would refuse the first handoff's genuine commit proof. The
// endorsement rules stay the tuple's: only the scheme follows the epoch. The genesis identity is always the pinned one, also in the genesis epoch, where
// scheme 1 does not sign against it: it is the root genesis the first handoff's predecessor must be, so the verifier gets it from its own configuration
// and never from the record.
func SigningAt(d Deployment, epoch uint64) (votesig.Config, error) {
	tuple, _, err := tupleOf(d.Genesis, d.GenesisEntry, d.Pins)
	if err != nil {
		return votesig.Config{}, err
	}
	c := tuple.Signing()
	if epoch < 2 && !tuple.GovernedGenesis() {
		c.Scheme = votesig.SchemeLegacy
	}
	if err := c.Validate(); err != nil {
		return votesig.Config{}, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	return c, nil
}

// History is the chain of signed entries an auditor obtained from its own deployment: its pinned entry store, or pages it verified from the pin. It is
// the only place an entry may come from: an entry handed over with an evidence object, or a chain that is merely self-consistent, cannot enter. The
// history keeps its own copies: a caller that changes an entry it passed in, or one it got back, changes neither the history nor the committee a later
// open checks against.
type History struct {
	pins    Pins
	entries map[uint64]*types.RootTrustBaseV2
	tip     uint64
}

// VerifyHistory authenticates a chain of entries from the pinned genesis entry forward. The first entry must be the pinned one, and every later entry
// must be signed by the quorum of the epoch before it (VerifySuccessor), which is the same rule the node applies when it installs one. Entries may be
// given in any order, but a gap, a fork at one epoch, or an entry the pin does not start are refused: a history is one chain, not a bag of entries.
func VerifyHistory(pins Pins, entries []*types.RootTrustBaseV2) (*History, error) {
	refuse := func(format string, a ...any) (*History, error) {
		return nil, fmt.Errorf("%w: history: "+format, append([]any{ErrEntry}, a...)...)
	}
	if pins.GenesisEntryID == [hashLen]byte{} {
		return refuse("the pinned genesis entry id is required")
	}
	h := &History{pins: pins, entries: make(map[uint64]*types.RootTrustBaseV2, len(entries))}
	for _, e := range entries {
		if e == nil {
			return refuse("an empty entry")
		}
		// the history holds detached bytes: what the caller does to its own entry afterwards cannot change what was verified
		copied, err := cloneEntry(e)
		if err != nil {
			return refuse("entry %d: %w", e.Epoch, err)
		}
		if prev, ok := h.entries[copied.Epoch]; ok {
			id, _ := copied.EntryID()
			prevID, _ := prev.EntryID()
			if id != prevID {
				return refuse("two different entries of epoch %d", copied.Epoch)
			}
			continue
		}
		h.entries[copied.Epoch] = copied
	}
	if len(h.entries) == 0 {
		return refuse("no entries")
	}
	genesis, ok := h.entries[1]
	if !ok {
		return refuse("the genesis entry (epoch 1) is required")
	}
	id, err := genesis.EntryID()
	if err != nil {
		return refuse("genesis entry: %w", err)
	}
	if id != pins.GenesisEntryID {
		return refuse("the genesis entry is %x, not the pinned %x", id, pins.GenesisEntryID)
	}
	if err := genesis.VerifyGenesis(); err != nil {
		return refuse("genesis entry: %w", err)
	}
	// one run from the pin: every later entry verified against the one before it, and nothing beyond the first epoch the chain does not reach
	h.tip = 1
	for {
		e, ok := h.entries[h.tip+1]
		if !ok {
			break
		}
		if err := e.VerifySuccessor(h.entries[h.tip]); err != nil {
			return refuse("entry %d: %w", e.Epoch, err)
		}
		h.tip++
	}
	if len(h.entries) != int(h.tip) {
		return refuse("the chain has a gap: %d entries end at epoch %d", len(h.entries), h.tip)
	}
	return h, nil
}

// Entry is the authenticated entry of one epoch, as a fresh copy: a caller that changes it changes only its own object. The copy is re-encoded, which a
// verified entry always survives, so a failure here can only mean the entry was corrupted after it was verified, and it is reported as absent.
func (h *History) Entry(epoch uint64) (*types.RootTrustBaseV2, bool) {
	if h == nil {
		return nil, false
	}
	e, ok := h.entries[epoch]
	if !ok {
		return nil, false
	}
	copied, err := cloneEntry(e)
	if err != nil {
		return nil, false
	}
	return copied, true
}

// cloneEntry is a detached copy of one entry: the entry's own bytes, not its pointers.
func cloneEntry(e *types.RootTrustBaseV2) (*types.RootTrustBaseV2, error) {
	raw, err := e.MarshalCBOR()
	if err != nil {
		return nil, err
	}
	return types.DecodeRootTrustBaseV2(raw)
}

// EpochOf returns the epoch of an entry already authenticated by this history.
func (h *History) EpochOf(id [hashLen]byte) (uint64, bool) {
	if h == nil {
		return 0, false
	}
	for epoch, entry := range h.entries {
		if got, err := entry.EntryID(); err == nil && got == id {
			return epoch, true
		}
	}
	return 0, false
}

// Tip is the newest epoch the history reaches.
func (h *History) Tip() uint64 {
	if h == nil {
		return 0
	}
	return h.tip
}

// Pins is the pin the history was verified against.
func (h *History) Pins() Pins {
	if h == nil {
		return Pins{}
	}
	return h.pins
}

// Audited is one opened checkpoint: what the evidence proves and how the bytes travelled.
type Audited struct {
	Verified
	Profile       Profile
	Digest        [hashLen]byte // of the sidecar bytes: for transfer only, never chain authority
	Size          int
	Network       uint64
	PreviousEpoch uint64
}

// OpenEvidence opens one sidecar against the auditor's own deployment and its authenticated history. The handoff's two entries are looked up in that
// history by the epoch the descriptor names, so neither the object nor its source can supply the committee whose proofs are checked: the predecessor
// is authenticated against the pinned genesis entry, directly or through the entries that link it, before any proof is accepted. The successor body
// comes from the object and is checked against both: its identity must be the record's committed next-body identity and it must derive exactly the
// entry the outgoing committee endorsed (Verify, checkBody), so the object is not trusted for the entry's members or state commitment either. The
// sidecar's bytes, not the source, decide what is proven: a mirror can withhold or corrupt the object, and the answer is a refusal.
func OpenEvidence(d Deployment, h *History, raw []byte, limits Limits) (Audited, error) {
	if h == nil {
		return Audited{}, fmt.Errorf("%w: the authenticated entry history is required", ErrEntry)
	}
	if h.Pins() != d.Pins {
		return Audited{}, fmt.Errorf("%w: the history was verified against another pin", ErrEntry)
	}
	profile, err := ProfileOf(d.Genesis, d.GenesisEntry, d.Pins)
	if err != nil {
		return Audited{}, err
	}
	e, err := Import(raw, limits)
	if err != nil {
		return Audited{}, err
	}
	dsc, err := Decode(e.Descriptor)
	if err != nil {
		return Audited{}, err
	}
	entry, ok := h.Entry(dsc.NextEpoch)
	if !ok {
		return Audited{}, fmt.Errorf("%w: the authenticated history does not hold the successor entry (epoch %d)", ErrEntry, dsc.NextEpoch)
	}
	previous, ok := h.Entry(dsc.NextEpoch - 1)
	if !ok || dsc.NextEpoch == 0 {
		return Audited{}, fmt.Errorf("%w: the authenticated history does not hold the outgoing entry (epoch %d)", ErrEntry, dsc.NextEpoch-1)
	}
	// the commit proof is a message of the outgoing epoch, so its signing scheme is that epoch's (#1549 round 4)
	signing, err := SigningAt(d, previous.Epoch)
	if err != nil {
		return Audited{}, err
	}
	v, err := Verify(Trust{Profile: profile, Previous: previous, Entry: entry, Signing: signing, Pins: d.Pins}, e)
	if err != nil {
		return Audited{}, err
	}
	if v.Descriptor.Network != uint64(d.Genesis.NetworkID) {
		return Audited{}, fmt.Errorf("%w: another network", ErrEntry)
	}
	a := Audited{Verified: v, Profile: profile, Digest: Digest(raw), Size: len(raw), Network: v.Descriptor.Network, PreviousEpoch: previous.Epoch}
	return a, nil
}
