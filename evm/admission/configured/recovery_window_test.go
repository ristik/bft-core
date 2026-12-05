package configuredadmission

import (
	"context"
	"errors"
	"fmt"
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

// forkClientAt puts the client's head on a branch the certification did not take: it differs from height forkAt up to its head 45.
func forkClientAt(e *replayExecutor, p *prefixNet, forkAt int) {
	e.refs = append([]shardnode.BlockRef(nil), e.refs...)
	canonical := append([]shardnode.BlockRef(nil), e.refs...)
	e.forks = map[string]struct {
		ref    shardnode.BlockRef
		parent shardnode.Hash
	}{}
	prev := canonical[forkAt-1]
	var tip shardnode.BlockRef
	for i := forkAt; i <= 45; i++ {
		ref := shardnode.BlockRef{Number: uint64(i), Hash: append([]byte{0xff}, canonical[i].Hash[1:]...), StateRoot: canonical[i].StateRoot}
		e.forks[string(ref.Hash)] = struct {
			ref    shardnode.BlockRef
			parent shardnode.Hash
		}{ref, prev.Hash}
		prev, tip = ref, ref
	}
	e.head = tip
	e.known[string(tip.Hash)] = true
}

// A deep fork (the common block is far below the head, outside the client's accounting): the head goes back to the common block 19, read back,
// the admitted head is 19, and the certified blocks are imported on it.
func TestPrefixReplayMovesADeepForkedHeadBackToTheCommonBlock(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	forkClientAt(e, p, 20)
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Contains(t, e.forkchoice, uint64(19), "rewound to the common block")
}

// astra, #1526 round 2: a shallow fork (the common block is within the client's accounting) is not rewound: the certified child is imported on the
// common block directly and selected with finality fixed, as before.
func TestPrefixReplayImportsOnTheCommonBlockOfAShallowFork(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	forkClientAt(e, p, 41)
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Equal(t, uint64(41), e.verify[0])
	require.NotContains(t, e.forkchoice, uint64(40), "no rewind to the common block")
}

// astra, #1526 round 4: the restore advice needs a complete read-back that shows the old pair. A write whose read-back shows another finality
// (the pair moved) or whose finality read failed is resampled, not diagnosed.
func TestPrefixReplayGivesRestoreAdviceOnlyForAVerifiedIgnoredWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		after  func(e *replayExecutor, p *prefixNet)
		advice bool
	}{
		"control: the old pair is read back": {func(*replayExecutor, *prefixNet) {}, true},
		"finality moved":                     {func(e *replayExecutor, p *prefixNet) { e.finalized = p.refs[30] }, false},
		"finality read failed":               {func(e *replayExecutor, p *prefixNet) { e.finalizedErr = errors.New("finalized read timed out") }, false},
	} {
		t.Run(name, func(t *testing.T) {
			p, r, e := replayWindowCase(t, 5)
			e.keepHeadOnAncestor = true
			forkClientAt(e, p, 20)
			e.afterForkchoice = func() { tc.after(e, p) }
			_, err := r.Recover(context.Background(), nil)
			require.Error(t, err)
			if tc.advice {
				require.ErrorIs(t, err, ErrRecoveryUnavailable)
				require.ErrorContains(t, err, "has to be restored")
			} else {
				require.False(t, r.Terminal(err), "resampled, not a verdict: %v", err)
				require.NotContains(t, err.Error(), "has to be restored")
			}
		})
	}
}

// astra, #1526 round 5: the rewind is applied and its reply is lost; the retry finds the requested pair already applied (no Engine VALID), and
// a restart then shows the old pair at the final read-back. That is two different pairs and no evidence that the client accepted a write and
// kept its head: no restore advice, the plan is resampled.
func TestPrefixReplayGivesNoRestoreAdviceAfterALostReplyAndARestart(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	forkClientAt(e, p, 20)
	r.Limits.Retries = 2
	e.lostForkchoice, e.revertOnSecondRead = 1, true
	_, err := r.Recover(context.Background(), nil)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "has to be restored")
	require.False(t, r.Terminal(err))
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err, "the next pass rewinds and goes through")
	require.Equal(t, p.refs[72], head)
}

// astra, #1526 round 4: a clean SYNCING followed by a transport failure on the last attempt defers the rewind (no write); the next clean pass
// rewinds and goes through.
func TestPrefixReplayDefersTheRewindOnAMixedOutcomeAndDoesItOnTheNextCleanPass(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	forkClientAt(e, p, 20)
	r.Limits.Retries = 1
	e.verifyScript = []error{nil, errors.New("engine transport error")}
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.Zero(t, e.forkchoices, "deferred: nothing written")
	require.NotContains(t, e.forkchoice, uint64(19))
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
	require.Contains(t, e.forkchoice, uint64(19), "the next clean pass rewinds")
}

// astra, #1526 round 3: a transient binding failure or an Engine transport error on a healthy shallow fork moves nothing: no forkchoice write and
// no advice to restore the client.
func TestPrefixReplayDoesNotRewindOnInconclusiveFailures(t *testing.T) {
	for name, set := range map[string]func(*replayExecutor){
		"binding": func(e *replayExecutor) { e.bindingUnavailable = true },
		"engine":  func(e *replayExecutor) { e.verifyErr = errors.New("engine transport error") },
	} {
		t.Run(name, func(t *testing.T) {
			p, r, e := replayWindowCase(t, 5)
			forkClientAt(e, p, 20) // a deep fork, which the client could not import on: the evidence is missing, so nothing is moved
			set(e)
			before := e.forkchoices
			_, err := r.Recover(context.Background(), nil)
			require.ErrorIs(t, err, ErrRecoveryUnavailable)
			require.NotContains(t, err.Error(), "has to be restored")
			require.Equal(t, before, e.forkchoices, "no forkchoice write")
			require.NotContains(t, e.forkchoice, uint64(19), "no rewind")
		})
	}
}

// astra, #1526 round 2: a client that answers VALID for the ancestor and keeps its head cannot be rewound: with the accounting gone the replay
// says that the client has to be restored, and writes nothing else. A shallow fork still works on such a client.
func TestPrefixReplayReportsAClientThatCannotRewind(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	e.keepHeadOnAncestor = true
	forkClientAt(e, p, 20)
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.ErrorContains(t, err, "has to be restored")

	p, r, e = replayWindowCase(t, 5)
	e.keepHeadOnAncestor = true
	forkClientAt(e, p, 41)
	head, err := r.Recover(context.Background(), nil)
	require.NoError(t, err)
	require.Equal(t, p.refs[72], head)
}

// astra, #1526 round 2: one failed read of a parent header after a completed batch does not discard the walk.
func TestPrefixReplayWalkSurvivesATransientHeaderFailure(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	r.walkLimitForTest = 10
	e.headerFailAt = 22 // two reads a step: the failure falls into the second batch, after 10 steps are done
	var err error
	sawIdentity := false
	for i := 0; i < 40; i++ {
		if _, err = r.Recover(context.Background(), nil); err == nil {
			break
		}
		if errors.Is(err, ErrRecoveryIdentity) {
			sawIdentity = true
		}
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
	}
	require.NoError(t, err)
	require.False(t, sawIdentity, "no false finalized-ancestry mismatch")
	require.Equal(t, p.refs[72], e.finalized)
}

// astra, #1526 round 2: a held block whose retained companion does not check is not passed.
func TestPrefixReplayDoesNotPassAHeldBlockWithAnUnverifiedCompanion(t *testing.T) {
	_, r, e := replayWindowCase(t, 5)
	e.heldErr = map[uint64]error{20: fmt.Errorf("%w: stored binding differs", shardnode.ErrBlockBindingUnavailable)}
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.Empty(t, e.verify)
	require.Zero(t, e.forkchoices)
}

// P1 (astra, #1526): between the sample and the write something else moved the client's finality up. Ureth takes a lower finalized block on a
// forkchoice with the same head, so the stale plan would roll finality back. The write is not made and the plan is dropped; the next call
// samples again and goes on from the newer state.
func TestPrefixReplayAbandonsAPlanWhenTheClientMoved(t *testing.T) {
	for _, name := range []string{"finality", "head"} {
		t.Run(name, func(t *testing.T) {
			p, r, e := replayWindowCase(t, 5)
			e.lenient = true
			r.Limits.Blocks = 10
			moved := false
			e.onWitness = func() {
				if moved {
					return
				}
				moved = true
				if name == "finality" {
					e.finalized = p.refs[30] // advanced by someone else
				} else {
					e.head = p.refs[46]
					e.known[string(p.refs[46].Hash)] = true
				}
			}
			_, err := r.Recover(context.Background(), nil)
			require.ErrorIs(t, err, ErrRecoveryUnavailable)
			require.ErrorContains(t, err, "abandoned")
			if name == "finality" {
				require.Equal(t, p.refs[30], e.finalized, "finality was not rolled back")
			}
			require.Equal(t, 0, e.forkchoices, "the stale write is not sent")
			e.onWitness = nil
			var rerr error
			for i := 0; i < 12; i++ {
				if _, rerr = r.Recover(context.Background(), nil); rerr == nil {
					break
				}
			}
			require.NoError(t, rerr)
			require.Equal(t, p.refs[72], e.finalized)
		})
	}
}

// A forkchoice that was applied and whose reply was lost is recognized by the live pair and not sent twice.
func TestPrefixReplayRecognizesAnAppliedWriteAfterALostReply(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	e.lenient = true
	e.lostForkchoice = 1
	r.Limits.Blocks = 10
	r.Limits.Retries = 2
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.Equal(t, 1, e.forkchoices, "one write, the retry sees it applied")
	require.Equal(t, p.refs[15], e.finalized)
	require.Equal(t, p.refs[45], e.head)
}

// P2 (astra, #1526): a skipped block whose stored witness does not verify keeps recovery unavailable and nothing is written past it.
func TestPrefixReplayDoesNotPassASkippedBlockWithoutItsWitness(t *testing.T) {
	_, r, e := replayWindowCase(t, 5)
	e.witnessAt = map[uint64]error{20: errors.New("no witness stored")}
	_, err := r.Recover(context.Background(), nil)
	require.ErrorIs(t, err, ErrRecoveryUnavailable)
	require.ErrorContains(t, err, "witness the client holds for skipped block 20")
	require.Empty(t, e.verify)
	require.Zero(t, e.forkchoices)
}

// P2: a skipped block is judged by the local binding as an imported one is.
func TestPrefixReplayDoesNotSkipABlockThatFailsItsBinding(t *testing.T) {
	_, r, e := replayWindowCase(t, 5)
	e.bindingErr = errors.New("payload fields diverge from the local derivation")
	_, err := r.Recover(context.Background(), nil)
	require.Error(t, err)
	require.Empty(t, e.verify)
}

// P2 (astra, #1526): a head further above the finalized block than one call walks is no longer a silent fall-back to the old replay start: the
// walk goes on across calls (progress kept) and then the replay is the same.
func TestPrefixReplayWalksALongDistanceAcrossCalls(t *testing.T) {
	p, r, e := replayWindowCase(t, 5)
	r.walkLimitForTest = 10
	var err error
	calls := 0
	for ; calls < 40; calls++ {
		if _, err = r.Recover(context.Background(), nil); err == nil {
			break
		}
		require.ErrorIs(t, err, ErrRecoveryUnavailable)
	}
	require.NoError(t, err)
	require.GreaterOrEqual(t, calls, 3, "the 40 blocks were walked in several calls")
	require.Equal(t, p.refs[72], e.finalized)
	require.Equal(t, uint64(46), e.verify[0])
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
