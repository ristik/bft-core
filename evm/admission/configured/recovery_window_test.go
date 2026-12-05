package configuredadmission

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// The state of bft-core#1502, in the proportions of the real case (client head 3505, finalized 3465, journal base 3529: the head is 40 above
// the finalized block, the base 64 above it, the client retains 16 blocks): execution client head 45, finalized 5, journal base 69, latest 72.
// The client was killed in the middle of a catch-up page: it kept what it had imported (head 45) but its finalized block is the end of the
// previous page, while the journal's frontier already stands at the end of the page being executed.
func replayWindowCase(t *testing.T, finalized int) (*prefixNet, *ExecutionRecovery, *replayExecutor) {
	t.Helper()
	p := newPrefixNetCap(t, 72, 69, 128)
	r, e := p.recovery(45)
	e.finalized = p.refs[finalized]
	e.retain = 16
	r.Limits.Blocks = 128
	return p, r, e
}

// With the real client's retention the replay cannot leave this state: it starts at the finalized block, 40 blocks below the head, the first
// import has no parent accounting and answers SYNCING for ever; nothing moves, so every later call is the same.
func TestPrefixReplayFromFarBelowTheClientHeadDoesNotGetOut(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	for i := 0; i < 3; i++ {
		_, err := r.Recover(context.Background(), nil)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.False(t, r.Terminal(err))
		require.ErrorContains(t, err, "remains syncing")
	}
	require.Equal(t, p.refs[45], e.head, "the client is untouched")
	require.Equal(t, p.refs[5], e.finalized)
	require.Equal(t, uint64(6), e.verify[0], "the replay starts at the block above the finalized one")
	for _, n := range e.verify {
		require.Equal(t, uint64(6), n, "and never gets past it")
	}
}

// Control: the same journal, the same client head, but a finalized block inside the client's window (35 = 10 below the head): the replay works.
func TestPrefixReplayStartingInsideTheClientWindowGoesThrough(t *testing.T) {
	p, r, e := replayWindowCase(t, 35)
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Equal(t, p.refs[72], e.finalized)
}

// The start that would work: the client's own head is a block of the certified chain (the archive's verified history contains it), and its
// accounting is retained. A replay that begins there gets out of the state. This is the finalized block of the control above moved up to the head.
func TestPrefixReplayFromTheClientHeadGetsOut(t *testing.T) {
	p, r, e := replayWindowCase(t, 45)
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Equal(t, p.refs[72], e.finalized)
	require.Equal(t, uint64(46), e.verify[0])
}
