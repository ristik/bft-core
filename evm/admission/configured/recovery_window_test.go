package configuredadmission

import (
	"context"
	"github.com/unicitynetwork/bft-core/core/shardnode"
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

// The regression of bft-core#1502: the replay no longer starts at the finalized block. It checks the blocks the client holds (6..45: certificates,
// binding, the client's canonical block at each height against the certified one) without executing them, keeps the client's head, advances its
// finality, and imports the first block it does not have (46) on the head, whose accounting the client retains.
func TestPrefixReplayFromFarBelowTheClientHeadGetsOut(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Equal(t, p.refs[72], e.finalized)
	require.Equal(t, uint64(46), e.verify[0], "the first import is the block above the client's head")
	require.Len(t, e.verify, 27, "the 40 blocks the client holds are not executed again, 46..72 are")
}

// The client's head is kept while finality moves up through the blocks it holds, page by page (here: 10 blocks a call), never through Commit,
// which would make the older block the head and take the accounting of the head away again.
func TestPrefixReplayKeepsTheClientHeadWhileFinalityAdvances(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	r.Limits.Blocks = 10
	for _, wantFinal := range []int{15, 25, 35, 45} {
		_, err := r.Recover(context.Background(), nil)
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
		require.Equal(t, p.refs[45], e.head, "the head stays")
		require.Equal(t, p.refs[wantFinal], e.finalized)
		require.Empty(t, e.verify)
	}
	var head shardnode.BlockRef
	var err error
	for i := 0; i < 8 && (i == 0 || err != nil); i++ {
		head, err = r.Recover(context.Background(), nil)
	}
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Equal(t, uint64(46), e.verify[0])
}

// A block the client holds under another hash than the certified one is not skipped: the client's head is on a branch that was not certified.
func TestPrefixReplaySkipsNothingThePastTheFirstDisagreement(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	forkAt := 20
	e.refs = append([]shardnode.BlockRef(nil), e.refs...) // the client's own chain differs from the certified one at 20 and above
	for i := forkAt; i <= 45; i++ {
		e.refs[i].Hash = append([]byte{0xff}, e.refs[i].Hash[1:]...)
	}
	e.head = e.refs[45]
	_, err := r.Recover(context.Background(), nil)
	require.Error(t, err)
	require.Contains(t, e.verify, uint64(forkAt), "the disagreeing block is imported, as before, not skipped")
	_ = p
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
