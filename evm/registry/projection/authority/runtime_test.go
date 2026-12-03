package b1runtime_test

import (
	"context"
	"github.com/unicitynetwork/bft-core/evm/registry/projection/authority"
	"github.com/unicitynetwork/bft-core/evm/registry/projection/entries"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3process"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

func TestB1RefusesIncompleteInterveningActivation(t *testing.T) {
	var absent *q3active.Runtime
	_, err := b1runtime.History(absent, 0)
	require.ErrorIs(t, err, q3active.ErrHistory)
	_, err = b1runtime.History(new(q3active.Runtime), 0)
	require.ErrorIs(t, err, q3active.ErrHistory)
	f := q3fixture.New(t, q3fixture.Options{})
	p := q3process.New(t, f)
	ctx := context.Background()
	rt := p.Start()
	p.Root.OnInstall = func(q3format.Entry) {
		_, err := b1runtime.History(rt, 100)
		require.ErrorIs(t, err, q3active.ErrNotActive)
	}
	require.NoError(t, rt.Activate(ctx, p.Bundle()))
	h, err := b1runtime.History(rt, 100)
	require.NoError(t, err)
	require.EqualValues(t, 2, h.Tip().Epoch())
	// Later-tip knowledge cannot close the older origin's open epoch.
	h, err = b1runtime.History(rt, 6)
	require.NoError(t, err)
	entries, err := b1projection.Entries(h, 6)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	restarted := p.Start()
	_, err = b1runtime.History(restarted, 100)
	require.ErrorIs(t, err, q3active.ErrNotActive)
	require.NoError(t, restarted.Recover(ctx))
	_, err = b1runtime.History(restarted, 100)
	require.NoError(t, err)
}
