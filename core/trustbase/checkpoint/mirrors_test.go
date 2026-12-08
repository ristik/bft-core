package checkpoint_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

// want is the operator's own request: the pins from its deployment and the entry it wants.
func want(pins checkpoint.Pins, epoch uint64, id byte) checkpoint.Expected {
	return checkpoint.Expected{Pins: pins, Epoch: epoch, EntryID: rep32(id)}
}

func observation(name, publisher string, epoch uint64, id byte, pins checkpoint.Pins, unavailable error) checkpoint.Observation {
	return checkpoint.Observation{Name: name, Publisher: publisher, Pins: pins, Epoch: epoch, EntryID: rep32(id), Unavailable: unavailable}
}

// A list of mirrors run by one publisher is one source; two publishers that disagree, or a source of another deployment, stop the selection.
func TestSelectRefusesConflictsAndAPublisherIsOneSource(t *testing.T) {
	pins := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x02)}

	// two publishers agree: independent
	sel, err := checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, pins, nil),
	}, want(pins, 9, 0xaa), 0)
	require.NoError(t, err)
	require.True(t, sel.Independent)
	require.Equal(t, 2, sel.Publishers)
	require.Equal(t, uint64(9), sel.Epoch)
	require.Equal(t, rep32(0xaa), sel.EntryID)

	// three mirrors of one publisher: one source, and the report says so
	sel, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("m1", "op-1", 9, 0xaa, pins, nil),
		observation("m2", "op-1", 9, 0xaa, pins, nil),
		observation("m3", "op-1", 9, 0xaa, pins, nil),
	}, want(pins, 9, 0xaa), 0)
	require.NoError(t, err)
	require.False(t, sel.Independent)
	require.Equal(t, 1, sel.Publishers)

	// a same-epoch conflict: refused, never resolved by majority
	_, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xbb, pins, nil),
	}, want(pins, 9, 0xaa), 0)
	require.ErrorIs(t, err, checkpoint.ErrConflict)

	// another epoch for the same request is a conflict as well
	_, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 10, 0xaa, pins, nil),
	}, want(pins, 9, 0xaa), 0)
	require.ErrorIs(t, err, checkpoint.ErrConflict)

	// a mismatch with the trusted pin stops selection, even when the entries agree
	other := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x03)}
	_, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, other, nil),
	}, want(pins, 9, 0xaa), 0)
	require.ErrorIs(t, err, checkpoint.ErrPinned)

	// unavailable sources are allowed within policy and named
	down := errors.New("503")
	sel, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, pins, down),
	}, want(pins, 9, 0xaa), 1)
	require.NoError(t, err)
	require.Len(t, sel.Sources, 1)
	require.False(t, sel.Independent)
	require.Len(t, sel.Unavailable, 1)
	_, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, pins, down),
		observation("mirror-c", "op-3", 9, 0xaa, pins, down),
	}, want(pins, 9, 0xaa), 1)
	require.ErrorIs(t, err, checkpoint.ErrConflict)
	_, err = checkpoint.SelectMirrors([]checkpoint.Observation{observation("m", "op", 9, 0xaa, pins, down)}, want(pins, 9, 0xaa), 5)
	require.ErrorIs(t, err, checkpoint.ErrConflict)
}

// Two mirrors that agree with each other but not with the operator are not a confirmation: the pin is the operator's, and the entry is the one the
// operator asked for.
func TestSelectRefusesAgreementOnAForeignPinOrAnotherEntry(t *testing.T) {
	ours := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x02)}
	theirs := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x03)}
	both := []checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, theirs, nil),
		observation("mirror-b", "op-2", 9, 0xaa, theirs, nil),
	}
	// the two agree with each other, and still cannot be selected: the operator's pin is not theirs
	_, err := checkpoint.SelectMirrors(both, want(ours, 9, 0xaa), 0)
	require.ErrorIs(t, err, checkpoint.ErrPinned)
	require.Contains(t, err.Error(), "the operator's are")

	// agreement on another entry of the same epoch is not the entry the operator asked for
	_, err = checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xbb, ours, nil),
		observation("mirror-b", "op-2", 9, 0xbb, ours, nil),
	}, want(ours, 9, 0xaa), 0)
	require.ErrorIs(t, err, checkpoint.ErrConflict)

	// a request without the operator's pins cannot be selected at all
	_, err = checkpoint.SelectMirrors(both, checkpoint.Expected{Epoch: 9, EntryID: rep32(0xaa)}, 0)
	require.ErrorIs(t, err, checkpoint.ErrPinned)
}

// An object that parses but does not authenticate costs its budget and the next source is tried, so the first well-formed answer does not decide.
func TestFetchIsBoundedAndSkipsAMirrorWithJunk(t *testing.T) {
	f := newFixture(t)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	pins := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x02)}
	accept := func(b []byte) error {
		if _, err := checkpoint.Import(b, checkpoint.Limits{}); err != nil {
			return err
		}
		return nil
	}
	unauthentic := func(context.Context, int64) ([]byte, error) { return raw, nil }
	good := func(context.Context, int64) ([]byte, error) { return raw, nil }
	failed := func(context.Context, int64) ([]byte, error) { return nil, errors.New("connection reset") }
	sel, err := checkpoint.SelectMirrors([]checkpoint.Observation{
		observation("a-unauthentic", "op-1", 9, 0xaa, pins, nil),
		observation("b-failed", "op-3", 9, 0xaa, pins, nil),
		observation("c-good", "op-2", 9, 0xaa, pins, nil),
	}, want(pins, 9, 0xaa), 0)
	require.NoError(t, err)
	reject := func([]byte) error { return checkpoint.ErrEvidence }
	for i, o := range sel.Sources {
		switch o.Name {
		case "a-unauthentic":
			sel.Sources[i].Fetch = unauthentic
		case "b-failed":
			sel.Sources[i].Fetch = failed
		case "c-good":
			sel.Sources[i].Fetch = good
		}
	}
	budget, err := checkpoint.NewBudget(8, 1<<20)
	require.NoError(t, err)
	// the first object parses but is refused by the caller's check; the transfer that failed is charged as an attempt
	_, _, from, err := checkpoint.FetchSelected(t.Context(), sel, checkpoint.Limits{}, budget, reject)
	require.ErrorIs(t, err, checkpoint.ErrConflict)
	objects, _ := budget.Used()
	require.Equal(t, 3, objects, "every attempt, failed or unauthentic, is charged")

	budget, err = checkpoint.NewBudget(8, 1<<20)
	require.NoError(t, err)
	_, digest, from, err := checkpoint.FetchSelected(t.Context(), sel, checkpoint.Limits{}, budget, accept)
	require.NoError(t, err)
	require.Equal(t, "a-unauthentic", from)
	require.Equal(t, checkpoint.Digest(raw), digest)
}

// A session budget is spent as the session goes: an attempt is reserved before its transport starts, and bytes are charged as they are read. A spent
// object budget therefore stops the next fetch instead of being noticed after it, and a transfer that failed halfway costs what it read.
func TestTheSessionBudgetStopsBeforeTheNextFetch(t *testing.T) {
	pins := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x02)}
	accept := func([]byte) error { return nil }
	fetches := 0
	partial := func(context.Context, int64) ([]byte, error) {
		fetches++
		return []byte("partial"), errors.New("connection reset mid-stream")
	}
	sel, err := checkpoint.SelectMirrors([]checkpoint.Observation{observation("a", "op-1", 9, 0xaa, pins, nil)}, want(pins, 9, 0xaa), 1)
	require.NoError(t, err)
	sel.Sources[0].Fetch = partial

	budget, err := checkpoint.NewBudget(1, 1<<20)
	require.NoError(t, err)
	_, _, _, err = checkpoint.FetchSelected(t.Context(), sel, checkpoint.Limits{}, budget, accept)
	require.ErrorIs(t, err, checkpoint.ErrConflict, "the only source failed")
	require.Equal(t, 1, fetches)
	objects, bytes := budget.Used()
	require.Equal(t, 1, objects, "the attempt was reserved before the transfer")
	require.Equal(t, int64(len("partial")), bytes, "the bytes a failed transfer read are charged")

	// the session has no object left: the next call stops before any transport starts
	_, _, _, err = checkpoint.FetchSelected(t.Context(), sel, checkpoint.Limits{}, budget, accept)
	require.ErrorIs(t, err, checkpoint.ErrBudget)
	require.Equal(t, 1, fetches, "no transport was started after the budget was spent")
}
