package b1projection

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestB1MissingConfigurationNeverDefaultsToLegacy(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	h, err := q3format.NewHistory(f.Old)
	require.NoError(t, err)
	for _, tc := range []struct {
		name   string
		change func(*b1state.Entry, *types.RootTrustBaseV1)
		want   error
	}{
		{"genesis-version", func(e *b1state.Entry, _ *types.RootTrustBaseV1) { e.BodyKind = 2 }, q3format.ErrConfig},
		{"genesis-scheme", func(e *b1state.Entry, _ *types.RootTrustBaseV1) { e.SigningScheme = 2 }, q3format.ErrConfig},
		{"key-width", func(_ *b1state.Entry, tb *types.RootTrustBaseV1) {
			tb.RootNodes[0].SigKey = append(tb.RootNodes[0].SigKey, 1)
		}, b1state.ErrMembers},
		{"member-semantic", func(_ *b1state.Entry, tb *types.RootTrustBaseV1) { tb.RootNodes[0].Stake = 0 }, b1state.ErrMembers},
		{"quorum-policy", func(_ *b1state.Entry, tb *types.RootTrustBaseV1) { tb.QuorumThreshold++ }, q3format.ErrConfig},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := h.Tip()
			e, tb := metadata(v), v.Projection()
			tc.change(&e, tb)
			_, err := makeEntry(h, e, tb, q3format.ProtocolConfig{}, false)
			require.ErrorIs(t, err, tc.want)
		})
	}
}

func TestB1RefusesMissingOrChangedSuccessorConfiguration(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	h, err := q3format.NewHistory(f.Old)
	require.NoError(t, err)
	h, err = h.VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	v := h.Tip()
	cfg, ok := v.Config()
	require.True(t, ok)
	for _, missing := range []bool{false, true} {
		c := cfg
		if !missing {
			c.Revision++
		}
		_, err := makeEntry(h, metadata(v), v.Projection(), c, !missing)
		require.ErrorIs(t, err, q3format.ErrConfig)
	}
}

func TestGovernedGenesisProjectsPinnedSigningConfig(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	cfg, err := q3format.ConfigOf(f.Old, q3format.Q3ConfigGovernedGenesis)
	require.NoError(t, err)
	h, err := q3format.NewHistoryWithProtocol(f.Old, cfg)
	require.NoError(t, err)
	v := h.Tip()
	got, err := entry(h, v)
	require.NoError(t, err)
	require.Equal(t, cfg.Identity(), got.SigningConfigHash)
	require.Equal(t, cfg.SigningScheme, got.SigningScheme)
	e := metadata(v)
	e.SigningScheme = 1
	_, err = makeEntry(h, e, v.Projection(), q3format.ProtocolConfig{}, false)
	require.ErrorIs(t, err, q3format.ErrConfig)
}
