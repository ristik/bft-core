package vrstate

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// custodyWorld is the certified state of a validator-registry deployment: VR's network word and the SealRegistry's sealed count and one
// retirement's v2 dedup key.
func custodyWorld(t *testing.T, cursor uint64, retired bool) (Pins, *evmstatetest.World, storage.CustodyObligations) {
	t.Helper()
	return custodyWorldWithTip(t, cursor, retired, [32]byte{})
}

// custodyWorldWithTip is custodyWorld with the sealed prefix's identity, which the pinned layout commits as records.tip.
func custodyWorldWithTip(t *testing.T, cursor uint64, retired bool, tip [32]byte) (Pins, *evmstatetest.World, storage.CustodyObligations) {
	t.Helper()
	pins := testPins()
	key := storage.CustodyKey{Holder: 1, ID: 5, Generation: 3}
	seal := map[[32]byte][32]byte{SealRecordCount: vrwordU64(cursor), SealRecordTip: tip}
	if retired {
		seal[vrschema.RetirementV2Key(key.Holder, key.ID, key.Generation)] = vrwordU64(1)
	}
	w := evmstatetest.NewWorld(t,
		evmstatetest.Contract{Addr: pins.Registry, CodeHash: pins.RegistryCode, Storage: map[[32]byte][32]byte{networkSlot(t, pins.NetworkWord): pins.NetworkWord}},
		evmstatetest.Contract{Addr: pins.SealRegistry, CodeHash: pins.SealRegistryCode, Storage: seal})
	return pins, w, storage.CustodyObligations{Count: cursor, Retired: []storage.CustodyKey{key}}
}

func vrwordU64(v uint64) [32]byte { return vrword.U64(v) }

func networkSlot(t *testing.T, nw [32]byte) [32]byte {
	t.Helper()
	return vrschema.VRSlot(0)
}

// The custody duty of a validator-registry deployment is reconciled against the SealRegistry's own proofs: the sealed record count and the
// v2 dedup key of every retirement the committed state names. A retirement the registry does not hold is a missing duty, not a zero.
func TestCustodyFactsAreProvenFromTheSealRegistry(t *testing.T) {
	pins, w, want := custodyWorld(t, 9, true)
	raw, built, err := BuildCustodyWitness(context.Background(), w, pins, want)
	require.NoError(t, err)
	require.Equal(t, uint64(9), built.RecordCursor)
	require.True(t, built.Retired[0].Retired)

	got, err := Authority{Pins: pins}.VerifyCustody(raw, w.Root(), want)
	require.NoError(t, err)
	require.Equal(t, storage.CustodyLayoutRegistry, got.Layout)
	require.Equal(t, uint64(9), got.RecordCursor)
	require.Len(t, got.Retired, 1)
	require.True(t, got.Retired[0].Retired)

	t.Run("a retirement the registry does not hold is proven absent", func(t *testing.T) {
		pins, w, want := custodyWorld(t, 9, false)
		raw, _, err := BuildCustodyWitness(context.Background(), w, pins, want)
		require.NoError(t, err)
		got, err := Authority{Pins: pins}.VerifyCustody(raw, w.Root(), want)
		require.NoError(t, err)
		require.False(t, got.Retired[0].Retired, "the proof says the retirement is not on chain")
	})

	t.Run("a proof at another state root proves nothing", func(t *testing.T) {
		pins, w, want := custodyWorld(t, 9, true)
		raw, _, err := BuildCustodyWitness(context.Background(), w, pins, want)
		require.NoError(t, err)
		_, err = Authority{Pins: pins}.VerifyCustody(raw, [32]byte{0x99}, want)
		require.Error(t, err)
	})
}

// The cursor is a length and the SealRegistry also commits the identity of the prefix it consumed: the proof carries records.tip, so the
// consumed position is the record the committed state names and not merely a count that any other prefix of that length would satisfy.
func TestTheSealRegistryProvesTheSealedPrefixsIdentity(t *testing.T) {
	tip := [32]byte{0x5e}
	pins, w, want := custodyWorldWithTip(t, 9, true, tip)
	raw, built, err := BuildCustodyWitness(context.Background(), w, pins, want)
	require.NoError(t, err)
	require.Equal(t, tip, built.RecordTip, "the witness carries the sealed tip")

	got, err := Authority{Pins: pins}.VerifyCustody(raw, w.Root(), want)
	require.NoError(t, err)
	require.Equal(t, tip, got.RecordTip, "and so does the verified fact set")

	// A deployment that commits no tip proves none: the fact set says so instead of inventing one.
	pins, w, want = custodyWorldWithTip(t, 9, true, [32]byte{})
	raw, _, err = BuildCustodyWitness(context.Background(), w, pins, want)
	require.NoError(t, err)
	got, err = Authority{Pins: pins}.VerifyCustody(raw, w.Root(), want)
	require.NoError(t, err)
	require.Equal(t, [32]byte{}, got.RecordTip)
}
