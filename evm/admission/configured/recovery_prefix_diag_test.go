package configuredadmission

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/shardnode"
)

// A refused prefix replay says where it started and why it cannot go on, in its error (the operator status shows the recovery detail) and in
// one rate limited log line; its class does not change (bft-core#1502).
func TestRefusedPrefixReplayReportsItsNumbers(t *testing.T) {
	p := newPrefixNet(t, 5, 3)
	r, e := p.recovery(1)
	e.head = p.refs[1] // the client's head and finalized block: 1; the journal's base: 3; its latest block: 5
	var logs bytes.Buffer
	r.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	r.FetchArchive = func(context.Context, shardnode.BlockRef, []byte) ([]shardnode.JournalFetchEntry, error) {
		return nil, fmt.Errorf("%w: block 3 is in no archive copy", ErrRecoveryUnavailable)
	}
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.False(t, r.Terminal(err))
	require.ErrorContains(t, err, "sampled at the start of the replay: client head 1, finalized 1, 0 below the head, window hint 16; journal base 3, recovery target 5")
	require.Equal(t, 1, strings.Count(logs.String(), "the replay of archived history was refused"))
	require.Contains(t, logs.String(), "startOutsideWindowHint=false")
	// the node loop retries every second: no second line within the rate limit
	_, err = r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.Equal(t, 1, strings.Count(logs.String(), "the replay of archived history was refused"))
	require.Equal(t, 2, strings.Count(logs.String(), "recovery: execution is below the retained base, replaying archived history"))
	require.Contains(t, logs.String(), "finalizedBelowHead=0")
}

// A terminal cause keeps its text whatever the numbers are: the stop counter tells causes apart by text and must not count one cause twice
// because the client's head moved between two attempts.
func TestTerminalPrefixErrorTextDoesNotCarryTheSampledNumbers(t *testing.T) {
	p := newPrefixNet(t, 5, 3)
	r, e := p.recovery(1)
	fork := shardnode.BlockRef{Number: 1, Hash: p.refs[2].Hash, StateRoot: p.refs[1].StateRoot}
	e.head, e.finalized = fork, fork
	r.FetchArchive = func(context.Context, shardnode.BlockRef, []byte) ([]shardnode.JournalFetchEntry, error) {
		return nil, fmt.Errorf("%w: %w: archive chain passes height 1 without reaching it", ErrRecoveryInvalid, shardnode.ErrCertifiedChainForksAnchor)
	}
	_, err := r.Recover(context.Background(), nil)
	require.True(t, r.Terminal(err))
	require.NotContains(t, err.Error(), "sampled at the start")
}

// A finalized block above the sampled head cannot be given as a distance.
func TestRefusedPrefixReplayWithFinalizedAboveHeadHasNoDistance(t *testing.T) {
	r := &ExecutionRecovery{}
	err := r.prefixRefused(context.Background(), recoveryChain{}, shardnode.BlockRef{Number: 3}, shardnode.BlockRef{Number: 5}, fmt.Errorf("%w: x", ErrRecoveryUnavailable))
	require.ErrorContains(t, err, "n/a below the head")
}
