package checkpoint_test

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

func observation(name, publisher string, epoch uint64, id byte, pins checkpoint.Pins, unavailable error) checkpoint.Observation {
	return checkpoint.Observation{Name: name, Publisher: publisher, Pins: pins, Epoch: epoch, EntryID: rep32(id), Unavailable: unavailable}
}

// A list of mirrors run by one publisher is one source; two publishers that disagree, or a source of another deployment, stop the selection.
func TestSelectRefusesConflictsAndAPublisherIsOneSource(t *testing.T) {
	pins := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x02)}

	// two publishers agree: independent
	sel, err := checkpoint.Select([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, pins, nil),
	}, 0)
	require.NoError(t, err)
	require.True(t, sel.Independent)
	require.Equal(t, 2, sel.Publishers)
	require.Equal(t, uint64(9), sel.Epoch)
	require.Equal(t, rep32(0xaa), sel.EntryID)

	// three mirrors of one publisher: one source, and the report says so
	sel, err = checkpoint.Select([]checkpoint.Observation{
		observation("m1", "op-1", 9, 0xaa, pins, nil),
		observation("m2", "op-1", 9, 0xaa, pins, nil),
		observation("m3", "op-1", 9, 0xaa, pins, nil),
	}, 0)
	require.NoError(t, err)
	require.False(t, sel.Independent)
	require.Equal(t, 1, sel.Publishers)

	// a same-epoch conflict: refused, never resolved by majority
	_, err = checkpoint.Select([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xbb, pins, nil),
	}, 0)
	require.ErrorIs(t, err, checkpoint.ErrConflict)

	// another epoch for the same request is a conflict as well
	_, err = checkpoint.Select([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 10, 0xaa, pins, nil),
	}, 0)
	require.ErrorIs(t, err, checkpoint.ErrConflict)

	// a mismatch with the trusted pin stops selection, even when the entries agree
	other := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x03)}
	_, err = checkpoint.Select([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, other, nil),
	}, 0)
	require.ErrorIs(t, err, checkpoint.ErrPinned)

	// unavailable sources are allowed within policy and named
	down := errors.New("503")
	sel, err = checkpoint.Select([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, pins, down),
	}, 1)
	require.NoError(t, err)
	require.Len(t, sel.Sources, 1)
	require.False(t, sel.Independent)
	require.Len(t, sel.Unavailable, 1)
	_, err = checkpoint.Select([]checkpoint.Observation{
		observation("mirror-a", "op-1", 9, 0xaa, pins, nil),
		observation("mirror-b", "op-2", 9, 0xaa, pins, down),
		observation("mirror-c", "op-3", 9, 0xaa, pins, down),
	}, 1)
	require.ErrorIs(t, err, checkpoint.ErrConflict)
	_, err = checkpoint.Select([]checkpoint.Observation{observation("m", "op", 9, 0xaa, pins, down)}, 5)
	require.ErrorIs(t, err, checkpoint.ErrConflict)
}

// The fetch session is bounded in objects and bytes, and a mirror that answers with junk costs its budget and is passed over.
func TestFetchIsBoundedAndSkipsAMirrorWithJunk(t *testing.T) {
	f := newFixture(t)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	pins := checkpoint.Pins{GenesisEntryID: rep32(0x01), ConfigID: rep32(0x02)}
	junk := func(context.Context) ([]byte, error) { return []byte("not a sidecar"), nil }
	good := func(context.Context) ([]byte, error) { return raw, nil }
	sel, err := checkpoint.Select([]checkpoint.Observation{
		observation("a-junk", "op-1", 9, 0xaa, pins, nil), observation("b-good", "op-2", 9, 0xaa, pins, nil),
	}, 0)
	require.NoError(t, err)
	for i, o := range sel.Sources {
		switch o.Name {
		case "a-junk":
			sel.Sources[i].Fetch = junk
		case "b-good":
			sel.Sources[i].Fetch = good
		}
	}

	budget, err := checkpoint.NewBudget(4, int64(len(raw)+1024))
	require.NoError(t, err)
	e, digest, from, err := checkpoint.FetchSelected(t.Context(), sel, checkpoint.Limits{}, budget)
	require.NoError(t, err)
	require.Equal(t, "b-good", from)
	require.Equal(t, checkpoint.Digest(raw), digest)
	require.Equal(t, f.evidence.Descriptor, e.Descriptor)
	objects, bytes := budget.Used()
	require.Equal(t, 2, objects, "the junk was fetched and counted")
	require.Equal(t, int64(len(raw))+int64(len("not a sidecar")), bytes)

	// a budget of one object stops after the junk
	tight, err := checkpoint.NewBudget(1, 1<<20)
	require.NoError(t, err)
	_, _, _, err = checkpoint.FetchSelected(t.Context(), sel, checkpoint.Limits{}, tight)
	require.ErrorIs(t, err, checkpoint.ErrBudget)

	// no source with bytes at all
	none, err := checkpoint.Select([]checkpoint.Observation{observation("a", "op-1", 9, 0xaa, pins, nil)}, 0)
	require.NoError(t, err)
	_, _, _, err = checkpoint.FetchSelected(t.Context(), none, checkpoint.Limits{}, budget)
	require.ErrorIs(t, err, checkpoint.ErrConflict)

	_, err = checkpoint.NewBudget(0, 1)
	require.ErrorIs(t, err, checkpoint.ErrBudget)
}
