package checkpoint

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Profile says what StateHash means in every successor entry of one chain. It comes from the chain's genesis entry (ProfileOfGenesis), never from a
// successor entry: both meanings are 32 opaque bytes.
type Profile uint8

const (
	// IntentSummary is the profile of the chains that exist today: StateHash is the state summary of the handoff body.
	IntentSummary Profile = 1
	// Checkpoint is the profile of this package: StateHash is the hash of the descriptor.
	Checkpoint Profile = 2
)

const profileDomain = "UNICITY_UTB_STATE_HASH_PROFILE"

var (
	ErrProfile = errors.New("utb checkpoint: the chain's profile gives StateHash another meaning")
	// ErrEntry: the descriptor, or the summary, is not the one the entry carries.
	ErrEntry = errors.New("utb checkpoint: not what the trust-base entry names")
)

// GenesisStateHash is the StateHash of the genesis entry, and of the genesis trust base it is built from, of a chain with the checkpoint profile. A genesis
// has no handoff to describe; this constant makes the profile part of the genesis identity and of the pinned EntryID.
func GenesisStateHash() [hashLen]byte {
	return sha256.Sum256(canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text(profileDomain), canonicalcbor.Uint(1), canonicalcbor.Text(Domain), canonicalcbor.Uint(Version)}))
}

// ProfileOfGenesis reads the profile of a chain from its genesis entry, which the caller has authenticated by its pinned EntryID. A StateHash that is
// neither absent nor the checkpoint constant names no known profile and is refused.
func ProfileOfGenesis(genesis *types.RootTrustBaseV2) (Profile, error) {
	if genesis == nil {
		return 0, fmt.Errorf("%w: no genesis entry", ErrProfile)
	}
	if err := genesis.VerifyGenesis(); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrProfile, err)
	}
	marker := GenesisStateHash()
	switch {
	case len(genesis.StateHash) == 0:
		return IntentSummary, nil
	case bytes.Equal(genesis.StateHash, marker[:]):
		return Checkpoint, nil
	}
	return 0, fmt.Errorf("%w: unknown genesis state hash %x", ErrProfile, []byte(genesis.StateHash))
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
