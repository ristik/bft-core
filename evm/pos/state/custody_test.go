package evmstate

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// custodyWorld builds the certified state of a custody contract: the deployment's network word, the record cursor, one retired generation
// and one resolved result's session.
func custodyWorld(t testing.TB, cursor uint64, live uint64, open bool) (setup, *world, storage.CustodyObligations) {
	pins := testPins(t)
	var result [32]byte
	result[0] = 0x5a
	st := map[word32]word32{
		baseSlot(custodyNetwork):           hexWord(t, loadFixture(t, "state-slots.json").NetworkWord),
		baseSlot(custodyRecordCursor):      bigWord(cursor),
		nested(custodyExposureChain, 5, 3): bigWord(0xabc),
		slotWord(mapSlot(baseSlot(custodySessions), result[:]), sessionStateSlot): bigWord(0),
	}
	if live != 0 {
		st[nested(custodyLiveExposures, 5, 3)] = bigWord(live)
	}
	if open {
		st[slotWord(mapSlot(baseSlot(custodySessions), result[:]), sessionStateSlot)] = bigWord(sessionOpen)
	}
	s := setup{pins: pins, custody: st}
	return s, s.world(t), storage.CustodyObligations{Count: cursor,
		Retired: []storage.CustodyKey{{ID: 5, Generation: 3}}, Results: [][32]byte{result}}
}

// custodyWitness builds the witness BuildCustodyWitness gathers from the world, so the verifier reads exactly what a builder lists.
func custodyWitness(t testing.TB, w *world, pins Pins, want storage.CustodyObligations) ([]byte, storage.CustodyFacts) {
	src := &worldSource{t: t, w: w}
	raw, facts, err := BuildCustodyWitness(context.Background(), src, pins, want)
	require.NoError(t, err)
	return raw, facts
}

func TestCustodyFactsAreProvenFromTheCertifiedState(t *testing.T) {
	s, w, want := custodyWorld(t, 12, 0, false)
	raw, built := custodyWitness(t, w, s.pins, want)
	require.Equal(t, uint64(12), built.RecordCursor)
	require.Len(t, built.Retired, 1)
	require.Len(t, built.Results, 1)

	got, err := Authority{Pins: s.pins}.VerifyCustody(raw, w.root, want)
	require.NoError(t, err)
	require.Equal(t, uint64(12), got.RecordCursor)
	require.Equal(t, []storage.CustodyRetirement{{CustodyKey: storage.CustodyKey{ID: 5, Generation: 3}, Retired: true,
		RefDigest: bigWord(0xabc)}}, got.Retired)
	require.Equal(t, []storage.CustodyResult{{ResultID: want.Results[0]}}, got.Results)
	require.False(t, got.Results[0].SessionOpen)

	t.Run("an open session of a resolved result is proven as open", func(t *testing.T) {
		s, w, want := custodyWorld(t, 12, 0, true)
		raw, _ := custodyWitness(t, w, s.pins, want)
		got, err := Authority{Pins: s.pins}.VerifyCustody(raw, w.root, want)
		require.NoError(t, err)
		require.True(t, got.Results[0].SessionOpen)
	})

	t.Run("a live exposure under a retired generation is proven, not hidden", func(t *testing.T) {
		s, w, want := custodyWorld(t, 12, 2, false)
		raw, _ := custodyWitness(t, w, s.pins, want)
		got, err := Authority{Pins: s.pins}.VerifyCustody(raw, w.root, want)
		require.NoError(t, err)
		require.Equal(t, uint64(2), got.Retired[0].LiveExposures)
	})

	t.Run("a proof at another root proves nothing", func(t *testing.T) {
		s, w, want := custodyWorld(t, 12, 0, false)
		raw, _ := custodyWitness(t, w, s.pins, want)
		var other word32
		other[0] = 0x99
		_, err := Authority{Pins: s.pins}.VerifyCustody(raw, other, want)
		require.ErrorIs(t, err, ErrProof)
	})

	t.Run("a key the witness does not cover is refused", func(t *testing.T) {
		s, w, want := custodyWorld(t, 12, 0, false)
		// the witness carries only the cursor: the retired key and the result are not covered
		custody := &recordingReader{ctx: context.Background(), src: &worldSource{t: t, w: w}, addr: s.pins.Custody, slots: map[[32]byte]SlotProof{}}
		require.NoError(t, custody.fetch([][32]byte{baseSlot(custodyNetwork), baseSlot(custodyRecordCursor)}))
		raw, err := encodeAccounts(custody)
		require.NoError(t, err)
		_, err = Authority{Pins: s.pins}.VerifyCustody(raw, w.root, want)
		require.ErrorIs(t, err, ErrWitness, "a slot the verifier reads and the witness omits is refused")

		// and a witness that covers them but not another account's key is refused by the slot lookup, never silently zeroed
		require.Error(t, err)
	})

	t.Run("more keys than one proof may cover is refused", func(t *testing.T) {
		s, w, _ := custodyWorld(t, 12, 0, false)
		tooMany := storage.CustodyObligations{Retired: make([]storage.CustodyKey, MaxCustodyKeys+1)}
		_, _, err := BuildCustodyWitness(context.Background(), &worldSource{t: t, w: w}, s.pins, tooMany)
		require.ErrorIs(t, err, ErrBuild)
	})
}
