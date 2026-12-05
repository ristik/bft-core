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
	require.ErrorContains(t, err, "prefix replay from finalized 1, client head 1 (0 below it, the client retains 16), journal base 3, journal latest 5")
	require.Equal(t, 1, strings.Count(logs.String(), "the replay of archived history was refused"))
	require.Contains(t, logs.String(), "startOutsideClientWindow=false")
	// the node loop retries every second: no second line within the rate limit
	_, err = r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.Equal(t, 1, strings.Count(logs.String(), "the replay of archived history was refused"))
	require.Equal(t, 2, strings.Count(logs.String(), "recovery: execution is below the retained base, replaying archived history"))
	require.Contains(t, logs.String(), "finalizedBelowHead=0")
}
