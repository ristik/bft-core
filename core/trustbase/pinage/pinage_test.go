package pinage_test

import (
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/trustbase/pinage"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

var now = time.Unix(1_900_000_000, 0)

func ts(age time.Duration) uint64 { return uint64(now.Add(-age).Unix()) }

func TestAssess(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name      string
		p         pinage.Policy
		pin, head uint64
		level     pinage.Level
		known     bool
		err       bool
	}{
		{"young pin", pinage.Policy{}, ts(day), 0, pinage.OK, true, false},
		{"old pin warns by default and continues", pinage.Policy{}, ts(30 * day), 0, pinage.Warn, true, false},
		{"old pin below the operator limit", pinage.Policy{MaxAge: 60 * day}, ts(30 * day), 0, pinage.Warn, true, false},
		{"limit reached refuses", pinage.Policy{MaxAge: 30 * day}, ts(30 * day), 0, pinage.Refuse, true, false},
		{"limit not yet reached", pinage.Policy{MaxAge: 30 * day}, ts(30*day - time.Second), 0, pinage.Warn, true, false},
		{"custom warn age", pinage.Policy{WarnAge: day}, ts(2 * day), 0, pinage.Warn, true, false},
		{"unknown age: warn", pinage.Policy{}, 0, 0, pinage.Warn, false, false},
		{"unknown age with a limit: refuse", pinage.Policy{MaxAge: day}, 0, 0, pinage.Refuse, false, false},
		{"pin seal from the future", pinage.Policy{}, uint64(now.Add(time.Hour).Unix()), 0, 0, false, true},
		{"head seal from the future", pinage.Policy{}, ts(day), uint64(now.Add(time.Hour).Unix()), 0, false, true},
		{"within the skew", pinage.Policy{}, uint64(now.Add(time.Minute).Unix()), 0, pinage.OK, true, false},
		{"a head seal ahead of a lagging clock counts", pinage.Policy{MaxAge: 10 * day, WarnAge: 20 * day}, ts(9 * day), uint64(now.Add(time.Minute).Unix()), pinage.OK, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, err := pinage.Assess(c.p, c.pin, c.head, now)
			if c.err {
				require.ErrorIs(t, err, pinage.ErrRefused)
				return
			}
			require.NoError(t, err)
			require.Equal(t, c.level, a.Level, a.Message)
			require.Equal(t, c.known, a.Known)
			require.NotEmpty(t, a.Message)
		})
	}
}

func seal(t *testing.T, c *utbchain.Chain, epoch, round, stamp uint64, signers int) *types.UnicitySeal {
	s := &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: round, Epoch: epoch, Timestamp: stamp, Hash: make([]byte, 32)}
	for _, m := range c.Members[:signers] {
		require.NoError(t, s.Sign(m.ID, m.Signer))
	}
	return s
}

func pinned(t *testing.T, c *utbchain.Chain, e uint64) *utbstore.Store {
	b := c.Entries[e-2]
	d, err := types.DecodeRootTrustBaseV2(b)
	require.NoError(t, err)
	id, _ := d.EntryID()
	s, err := utbstore.OpenPinned(memorydb.New(), c.Genesis, c.Pin(t), utbstore.Pin{Epoch: e, EntryID: id, Entry: b})
	require.NoError(t, err)
	return s
}

func TestPinSealIsAuthenticated(t *testing.T) {
	c := utbchain.New(t, 6)
	s := pinned(t, c, 4) // epoch 4 starts at round 400
	stamp := ts(10 * 24 * time.Hour)
	got, err := pinage.PinSeal(s, seal(t, c, 4, 450, stamp, 3))
	require.NoError(t, err)
	require.Equal(t, stamp, got)
	_, err = pinage.PinSeal(s, seal(t, c, 4, 450, stamp, 2))
	require.Error(t, err, "too few signatures")
	_, err = pinage.PinSeal(s, seal(t, c, 4, 399, stamp, 3))
	require.Error(t, err, "round before the epoch starts")
	_, err = pinage.PinSeal(s, seal(t, c, 3, 350, stamp, 3))
	require.Error(t, err, "another epoch")
	_, err = s.Append(c.Entries[3]) // epoch 5 starts at 500
	require.NoError(t, err)
	_, err = pinage.PinSeal(s, seal(t, c, 4, 500, stamp, 3))
	require.Error(t, err, "round of the next epoch")
	// a tampered timestamp does not verify
	bad := seal(t, c, 4, 450, stamp, 3)
	bad.Timestamp++
	_, err = pinage.PinSeal(s, bad)
	require.Error(t, err)
}

func TestGate(t *testing.T) {
	c := utbchain.New(t, 6)
	run := func(p pinage.Policy, pinTime uint64, observe ...*types.UnicitySeal) (warns []string, refusals []error) {
		s := pinned(t, c, 4)
		g := &pinage.Gate{Store: s, Policy: p, PinTime: pinTime, Now: func() time.Time { return now },
			Warn: func(m string) { warns = append(warns, m) }, Refuse: func(e error) { refusals = append(refusals, e) }}
		g.Check()
		for _, o := range observe {
			g.Observe(o)
		}
		return
	}
	headOK := seal(t, c, 4, 460, ts(time.Minute), 3)
	old := ts(40 * 24 * time.Hour)

	w, r := run(pinage.Policy{}, old, headOK)
	require.Len(t, r, 0, "an old pin does not stop the default start")
	require.NotEmpty(t, w)

	w, r = run(pinage.Policy{MaxAge: 30 * 24 * time.Hour}, old, headOK)
	require.Len(t, r, 1, "the operator's limit refuses (once)")
	require.True(t, errors.Is(r[0], pinage.ErrRefused))
	require.Empty(t, w)

	_, r = run(pinage.Policy{MaxAge: 30 * 24 * time.Hour}, 0)
	require.Len(t, r, 1, "a limit that cannot be checked refuses at the start")

	// a seal for an epoch the store does not hold yet is skipped, a later one decides
	_, r = run(pinage.Policy{}, ts(time.Hour), seal(t, c, 6, 650, ts(time.Minute), 3), headOK)
	require.Empty(t, r)

	// a seal from below the pin is skipped (it cannot be verified from this store), never accepted
	_, r = run(pinage.Policy{MaxAge: time.Hour}, ts(time.Minute), seal(t, c, 3, 350, ts(time.Minute), 3))
	require.Empty(t, r)

	// a seal that the node accepted but the pinned history refuses is a conflict and stops the start
	_, r = run(pinage.Policy{}, ts(time.Hour), seal(t, c, 4, 460, ts(time.Minute), 1))
	require.Len(t, r, 1)
	require.ErrorContains(t, r[0], "conflicting")

	// the decision is taken once
	w, r = run(pinage.Policy{}, old, headOK, headOK, headOK)
	require.Len(t, r, 0)
	require.Len(t, w, 1)
}
