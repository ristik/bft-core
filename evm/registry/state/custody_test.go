package vrstate

import (
	"context"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	evmstate "github.com/unicitynetwork/bft-core/evm/pos/state"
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

func TestCustodyProvesOnlyTheCommittedOpenVRReservation(t *testing.T) {
	pins := testPins()
	id, predecessor, body := vrword.Word{1}, vrword.Word{2}, [32]byte{3}
	module, holder := [20]byte{4}, [20]byte{5}
	code := vrword.Word{6}
	wanted := storage.CustodyObligations{Pending: [][32]byte{body}, VRReservation: storage.VRReservation{
		BodyID: body, ResultID: id, Acknowledged: predecessor,
	}}
	out := vrschema.OutputRecord{State: vrschema.OutPublished, Attempt: 7, Predecessor: predecessor, SourceModule: module,
		ExpiresAtProgress: vrschema.Lifetime, ModuleTag: posP85ModuleTag, OutputCommit: vrword.Word{8}, MembersDigest: vrword.Word{9}}
	status, err := (vrschema.Status{HolderCount: 1}).Word()
	require.NoError(t, err)
	pos := map[[32]byte][32]byte{
		vrschema.VRSlot(vrschema.SlotNetwork):         pins.NetworkWord,
		vrschema.VRSlot(vrschema.SlotOpenOutput):      id,
		vrschema.VRSlot(vrschema.SlotLastAcked):       predecessor,
		vrschema.VRSlot(vrschema.SlotActiveModule):    vrword.AddrWord(module),
		vrschema.VRSlot(vrschema.SlotStandingCustody): vrword.AddrWord(holder),
		vrschema.VRSlot(vrschema.SlotStatus):          status,
	}
	hw, err := (vrschema.Holder{Holder: holder, CodeHash: code, Module: module}).Words()
	require.NoError(t, err)
	for i, w := range hw {
		pos[vrschema.HolderSlot(0, uint64(i))] = w
	}
	makeWorld := func(t *testing.T, output vrschema.OutputRecord, vr, custody map[[32]byte][32]byte, custodyCode [32]byte) *evmstatetest.World {
		t.Helper()
		vr = maps.Clone(vr)
		words, err := output.Words()
		require.NoError(t, err)
		for i, w := range words {
			vr[vrschema.OutputSlot(id, uint64(i))] = w
		}
		contracts := []evmstatetest.Contract{{Addr: pins.Registry, CodeHash: pins.RegistryCode, Storage: vr},
			{Addr: pins.SealRegistry, CodeHash: pins.SealRegistryCode}}
		if custody != nil {
			contracts = append(contracts, evmstatetest.Contract{Addr: holder, CodeHash: custodyCode, Storage: custody})
		}
		return evmstatetest.NewWorld(t, contracts...)
	}
	assignment := possign.PrimaryAssignmentID(id)
	incumbent := vrword.Word{10}
	session := vrschema.MapSlot(id, vrword.U64(35))
	assignmentSlot := vrschema.MapSlot(assignment, vrword.U64(32))
	open := map[[32]byte][32]byte{
		vrword.U64(4): pins.NetworkWord, vrword.U64(14): incumbent,
		session: vrword.U64(1), vrschema.SlotAdd(session, 1): assignment, vrschema.SlotAdd(session, 3): vrword.U64(out.Attempt),
		vrschema.SlotAdd(session, 4): incumbent, assignmentSlot: vrword.U64(1),
	}
	expected := []storage.CustodyPending{{BodyID: body, Reserved: true, SessionOpen: true}}
	t.Run("PoS", func(t *testing.T) {
		w := makeWorld(t, out, pos, open, code)
		got, err := ProveCustody(t.Context(), w, pins, w.Root(), wanted)
		require.NoError(t, err)
		require.Equal(t, expected, got.Pending)
		raw, _, err := BuildCustodyWitness(t.Context(), w, pins, wanted)
		require.NoError(t, err)
		authority := Authority{Pins: pins}
		_, err = authority.VerifyCustody(raw, [32]byte{0xff}, wanted)
		require.Error(t, err)
		wrong := wanted
		wrong.VRReservation.BodyID[0]++
		_, err = authority.VerifyCustody(raw, w.Root(), wrong)
		require.ErrorIs(t, err, ErrState)
		wrong = wanted
		wrong.VRReservation.ResultID[0]++
		_, err = authority.VerifyCustody(raw, w.Root(), wrong)
		require.ErrorIs(t, err, ErrState)
	})
	t.Run("PoA reserves in VR", func(t *testing.T) {
		poa, output := maps.Clone(pos), out
		delete(poa, vrschema.VRSlot(vrschema.SlotStandingCustody))
		delete(poa, vrschema.VRSlot(vrschema.SlotStatus))
		output.ModuleTag = vrschema.PoaModuleTag
		w := makeWorld(t, output, poa, nil, [32]byte{})
		got, err := ProveCustody(t.Context(), w, pins, w.Root(), wanted)
		require.NoError(t, err)
		require.Equal(t, expected, got.Pending)
	})
	t.Run("native PoS binds the exact VR roster", func(t *testing.T) {
		output, custody := out, maps.Clone(open)
		output.Native, output.ModuleTag, output.SourceModule = true, vrschema.RegistryNative, [20]byte{}
		namespace := vrword.Keccak([]byte("unicity.p85.native-reservation.v1"))
		slot := vrschema.MapSlot(id, namespace)
		custody[slot] = vrword.Keccak(id[:], assignment[:], incumbent[:], output.MembersDigest[:])
		w := makeWorld(t, output, pos, custody, code)
		got, err := ProveCustody(t.Context(), w, pins, w.Root(), wanted)
		require.NoError(t, err)
		require.Equal(t, expected, got.Pending)

		custody[slot] = vrword.Word{11}
		w = makeWorld(t, output, pos, custody, code)
		_, err = ProveCustody(t.Context(), w, pins, w.Root(), wanted)
		require.Error(t, err)
	})
	for name, broken := range map[string]struct {
		slot, word [32]byte
	}{
		"session closed":     {session, vrword.U64(3)},
		"assignment missing": {assignmentSlot, [32]byte{}},
		"wrong network":      {vrword.U64(4), vrword.Word{0xff}},
		"attempt mismatch":   {vrschema.SlotAdd(session, 3), vrword.U64(out.Attempt + 1)},
		"incumbent changed":  {vrword.U64(14), vrword.Word{0xff}},
	} {
		t.Run(name, func(t *testing.T) {
			custody := maps.Clone(open)
			custody[broken.slot] = broken.word
			w := makeWorld(t, out, pos, custody, code)
			_, err := ProveCustody(t.Context(), w, pins, w.Root(), wanted)
			require.Error(t, err)
		})
	}
	t.Run("holder proof missing", func(t *testing.T) {
		w := makeWorld(t, out, pos, open, code)
		raw, err := evmstate.BuildAccounts(t.Context(), w, [][20]byte{pins.Registry, pins.SealRegistry}, func(accounts []evmstate.SlotReader) error {
			var facts storage.CustodyFacts
			_, _, err := readCustodyFacts(accounts[0], accounts[1], pins, wanted, &facts)
			return err
		})
		require.NoError(t, err)
		_, err = (Authority{Pins: pins}).VerifyCustody(raw, w.Root(), wanted)
		require.ErrorContains(t, err, "missing pinned custody holder")
	})
	t.Run("wrong holder code", func(t *testing.T) {
		w := makeWorld(t, out, pos, open, [32]byte{0xff})
		_, err := ProveCustody(t.Context(), w, pins, w.Root(), wanted)
		require.Error(t, err)
	})
	t.Run("VR already acknowledged the result", func(t *testing.T) {
		vr := maps.Clone(pos)
		vr[vrschema.VRSlot(vrschema.SlotLastAcked)] = id
		w := makeWorld(t, out, vr, open, code)
		_, err := ProveCustody(t.Context(), w, pins, w.Root(), wanted)
		require.ErrorIs(t, err, ErrState)
	})
}
