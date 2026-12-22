package checkpoint

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Profile says what StateHash means in every successor entry of one chain. It comes from the validator's authenticated configuration (ProfileOf), never
// from an entry: both meanings are 32 opaque bytes, and the genesis entry is the same under both.
type Profile uint8

const (
	// IntentSummary is the profile of the chains that exist today: StateHash is the state summary of the handoff body.
	IntentSummary Profile = 1
	// Checkpoint is the profile of this package: StateHash is the hash of the descriptor.
	Checkpoint Profile = 2
)

// QuorumProfile names the amended revision 4 with checkpoint commitments and standing consent.
const QuorumProfile = q3format.QuorumProfileCheckpointConsent

var (
	ErrProfile = errors.New("utb checkpoint: not the profile of the validator's configuration")
	// ErrEntry: the descriptor, or the summary, is not the one the entry carries.
	ErrEntry = errors.New("utb checkpoint: not what the trust-base entry names")
)

// Config describes the amended revision 4 tuple for offline verification. Production validation still selects the deployed tuples.
func Config(network uint64, rootGenesis [hashLen]byte) q3format.ProtocolConfig {
	c := q3format.Q3ConfigDerived(network, rootGenesis)
	c.QuorumProfile = QuorumProfile
	return c
}

// ValidateConfig checks the proposed profile matrix. Revisions 2 and 3 use their existing tuples.
func ValidateConfig(c q3format.ProtocolConfig) error {
	if c.Revision != q3format.ConfigRevisionDerived {
		return c.Validate()
	}
	if c.GovernedGenesis() {
		return c.Validate()
	}
	if c != Config(c.Network, c.Genesis) {
		return fmt.Errorf("%w: revision 4 requires the amended profile", q3format.ErrConfig)
	}
	return q3format.Q3ConfigDerived(c.Network, c.Genesis).Validate()
}

// Pins are the two values a validator has from its deployment's authenticated configuration, never from a peer, also when it starts from a recent entry.
type Pins struct {
	GenesisEntryID [hashLen]byte // of the trust-base history
	ConfigID       [hashLen]byte // the identity of the chain's protocol tuple
}

// ProfileOf is the profile that the pins name for the deployment of this genesis trust base and genesis entry, whose bytes may come from anywhere. The
// tuple's identity commits to the root genesis identity, which is the hash of the trust base, and the trust base determines the genesis entry.
func ProfileOf(genesis *types.RootTrustBaseV1, entry *types.RootTrustBaseV2, pins Pins) (Profile, error) {
	_, profile, err := tupleOf(genesis, entry, pins)
	return profile, err
}

// tupleOf is the protocol tuple the pins name, and the profile it implies: one resolution for the profile and for the signing rules, so a
// verification setting can never be an argument that disagrees with the pinned configuration.
func tupleOf(genesis *types.RootTrustBaseV1, entry *types.RootTrustBaseV2, pins Pins) (q3format.ProtocolConfig, Profile, error) {
	refuse := func(format string, a ...any) (q3format.ProtocolConfig, Profile, error) {
		return q3format.ProtocolConfig{}, 0, fmt.Errorf("%w: "+format, append([]any{ErrProfile}, a...)...)
	}
	switch {
	case genesis == nil || entry == nil:
		return refuse("the genesis trust base and the genesis entry are required")
	case pins.GenesisEntryID == [hashLen]byte{} || pins.ConfigID == [hashLen]byte{}:
		return refuse("both pins are required")
	}
	want, err := utb.BuildUnsigned(nil, utb.FromProjection(genesis))
	if err != nil {
		return refuse("genesis trust base: %w", err)
	}
	wantID, err := want.EntryID()
	if err != nil {
		return refuse("genesis entry: %w", err)
	}
	if err := entry.VerifyGenesis(); err != nil {
		return refuse("genesis entry: %w", err)
	}
	if id, err := entry.EntryID(); err != nil || id != wantID || id != pins.GenesisEntryID {
		return refuse("the genesis entry is not the pinned one that the genesis trust base gives")
	}
	if len(entry.StateHash) != 0 {
		return refuse("the genesis entry has a state hash")
	}
	root, err := genesis.Hash(crypto.SHA256)
	if err != nil {
		return refuse("genesis trust base: %w", err)
	}
	network, rootID := uint64(genesis.NetworkID), [hashLen]byte(root)
	for _, tuple := range []struct {
		tuple   q3format.ProtocolConfig
		profile Profile
	}{
		{q3format.Q3ConfigUTB(network, rootID), IntentSummary},
		{q3format.Q3ConfigUTBFinal(network, rootID), IntentSummary},
		{Config(network, rootID), Checkpoint},
		{q3format.Q3ConfigGovernedGenesis(network, rootID), Checkpoint},
	} {
		if pins.ConfigID == tuple.tuple.Identity() {
			return tuple.tuple, tuple.profile, nil
		}
	}
	return refuse("the pinned protocol tuple is none that this software knows for this genesis")
}

// Open decodes a descriptor and checks that it is the one the entry names: its hash is the entry's StateHash, and the fields both hold are equal. It
// proves nothing about the entry itself, which the caller authenticates by a pin or by the predecessor's quorum.
func Open(profile Profile, entry *types.RootTrustBaseV2, raw []byte) (Descriptor, error) {
	if profile != Checkpoint {
		return Descriptor{}, ErrProfile
	}
	if entry == nil {
		return Descriptor{}, fmt.Errorf("%w: no entry", ErrEntry)
	}
	d, err := Decode(raw)
	if err != nil {
		return Descriptor{}, err
	}
	if got := sha256.Sum256(raw); !bytes.Equal(entry.StateHash, got[:]) {
		return Descriptor{}, fmt.Errorf("%w: StateHash is %x, the descriptor hashes to %x", ErrEntry, []byte(entry.StateHash), got)
	}
	switch {
	case d.Network != uint64(entry.NetworkID):
		err = fmt.Errorf("%w: network %d, the entry's is %d", ErrEntry, d.Network, entry.NetworkID)
	case d.NextEpoch != entry.Epoch:
		err = fmt.Errorf("%w: epoch %d, the entry's is %d", ErrEntry, d.NextEpoch, entry.Epoch)
	case d.ActivationRound != entry.EpochStart:
		err = fmt.Errorf("%w: activation round %d, the entry starts at %d", ErrEntry, d.ActivationRound, entry.EpochStart)
	case !bytes.Equal(d.PreviousEntryID[:], entry.PreviousEntryID):
		err = fmt.Errorf("%w: another predecessor", ErrEntry)
	}
	if err != nil {
		return Descriptor{}, err
	}
	return d, nil
}

// CheckIntentSummary is the meaning StateHash has on a chain without the checkpoint profile: the state summary of the body of the handoff's attempt.
func CheckIntentSummary(profile Profile, entry *types.RootTrustBaseV2, predecessorBodyID [hashLen]byte, attempt uint64) error {
	if profile != IntentSummary {
		return ErrProfile
	}
	if entry == nil {
		return fmt.Errorf("%w: no entry", ErrEntry)
	}
	zero := make([]byte, hashLen)
	if want := handoffstate.D4PreFreezeSummary(uint64(entry.NetworkID), predecessorBodyID[:], attempt, 0, zero, zero); !bytes.Equal(entry.StateHash, want) {
		return fmt.Errorf("%w: StateHash is %x, the intent summary is %x", ErrEntry, []byte(entry.StateHash), want)
	}
	return nil
}
