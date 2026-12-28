package shardnode

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/internal/testutils/registryvectors"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

func paceOf(t *testing.T, rootRound, earlyEnd, interval, t2 uint64) certification.Pace {
	t.Helper()
	p, err := certification.PaceOfMillis(rootRound, earlyEnd, interval, t2)
	require.NoError(t, err)
	return p
}

// recordChain is a chain whose state after a block holds the record of the last entry of pace at or below it.
type recordChain struct {
	mu    sync.Mutex
	pace  map[uint64]certification.Pace
	reads []uint64
	fail  error
}

func (c *recordChain) set(pace map[uint64]certification.Pace, fail error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pace, c.fail = pace, fail
}

func (c *recordChain) read(_ context.Context, parent BlockRef) (certification.Pace, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads = append(c.reads, parent.Number)
	if c.fail != nil {
		return certification.Pace{}, false, c.fail
	}
	for n := parent.Number; ; n-- {
		if p, ok := c.pace[n]; ok {
			return p, true, nil
		}
		if n == 0 {
			return certification.Pace{}, false, nil
		}
	}
}

type recordNode struct {
	round *Round
	exec  *seqExecutor
	votes timedCertificationSubmitter
}

// newRecordNode is a validator with a configured signing wait of 7 s, which a record replaces. source is nil for a chain without a registry.
func newRecordNode(t *testing.T, id string, exec *seqExecutor, d Disseminator, source PaceSource) *recordNode {
	t.Helper()
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	n := &recordNode{exec: exec, votes: make(timedCertificationSubmitter, 8)}
	n.round = NewRound(id, authPartitionID, types.ShardID{}, exec, d, signer, n.votes, nil)
	n.round.certificationInterval = &certificationInterval{wait: 7 * time.Second}
	n.round.SetAwaitTimeout(4 * time.Second)
	n.round.SetBlockInterval(6 * time.Second)
	if source != nil {
		n.round.SetPaceSource(source, nil)
	}
	return n
}

// deliver hands over a certificate for ir that orders round, and returns how long the node took.
func (n *recordNode) deliver(ctx context.Context, ir *types.InputRecord, rootRound, round uint64, leader string) (time.Duration, error) {
	start := time.Now()
	err := n.round.HandleCertificate(ctx, &types.UnicityCertificate{Version: 1, InputRecord: ir,
		UnicitySeal: &types.UnicitySeal{Version: 1, RootChainRoundNumber: rootRound, Timestamp: 1000 + rootRound}},
		&certification.TechnicalRecord{Round: round, Leader: leader, StatHash: []byte{1}, FeeHash: []byte{1}})
	return time.Since(start), err
}

// lead lets the only validator make the block for round and returns its input record and the time from the certificate to the signature.
func (n *recordNode) lead(t *testing.T, ir *types.InputRecord, rootRound, round uint64) (*types.InputRecord, time.Duration) {
	t.Helper()
	start := time.Now()
	n.exec.addEntries([]byte{byte(round)})
	_, err := n.deliver(t.Context(), ir, rootRound, round, "leader")
	require.NoError(t, err)
	require.Len(t, n.votes, 1)
	vote := <-n.votes
	return vote.req.InputRecord, vote.at.Sub(start)
}

func signingWaitOf(t *testing.T, p certification.Pace) time.Duration {
	t.Helper()
	wait, err := certification.SigningWait(p.BlockInterval)
	require.NoError(t, err)
	return wait
}

var genesisIR = &types.InputRecord{Version: 1}

// The state of block 2 holds a new record. The first block it applies to is block 3. A repeat certificate reads nothing again.
func TestRecordAppliesToTheChildOfTheBlockThatHoldsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		before, after := paceOf(t, 800, 500, 10_000, 18_000), paceOf(t, 800, 500, 4_000, 16_000)
		chain := &recordChain{pace: map[uint64]certification.Pace{0: before, 2: after}}
		n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)

		ir, waited := n.lead(t, genesisIR, 1, 1)
		require.Equal(t, signingWaitOf(t, before), waited)
		ir, waited = n.lead(t, ir, 2, 2)
		require.Equal(t, signingWaitOf(t, before), waited, "block 2 still has the old interval")
		ir, waited = n.lead(t, ir, 3, 3)
		require.Equal(t, signingWaitOf(t, after), waited)
		require.Equal(t, after.BlockInterval, n.round.pacer.interval)
		require.Equal(t, certification.FollowerWait(after.T2), n.round.awaitTimeout)

		certified := time.Now()
		_, waited = n.lead(t, ir, 4, 4)
		require.Equal(t, signingWaitOf(t, after), waited)
		_, err := n.deliver(t.Context(), ir, 30, 5, "leader") // a repeat of the same input record orders another round
		require.NoError(t, err)
		vote := <-n.votes
		require.Equal(t, after.BlockInterval, vote.at.Sub(certified).Truncate(after.BlockInterval), "the wait counts from the first certificate of the parent")
		require.Equal(t, []uint64{0, 1, 2, 3}, chain.reads, "one read for each parent")
	})
}

// A node that starts between the switch of the roots and its own, or after both, takes the record of its parent and not the configuration.
func TestRestartTakesTheRecordOfTheParent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		before, after := paceOf(t, 800, 500, 10_000, 18_000), paceOf(t, 800, 500, 4_000, 16_000)
		chain := &recordChain{pace: map[uint64]certification.Pace{0: before, 2: after}}
		exec := newSeqExecutor()
		ir, _ := newRecordNode(t, "leader", exec, NewLoopbackDisseminator(), chain.read).lead(t, genesisIR, 1, 1)
		for i, want := range []certification.Pace{before, after} {
			at := uint64(i + 2) // #nosec G115 -- small
			restarted := newRecordNode(t, "leader", exec, NewLoopbackDisseminator(), chain.read)
			_, err := exec.Commit(t.Context(), Hash(ir.BlockHash))
			require.NoError(t, err)
			restarted.round.continuity.observeTraced(&types.UnicityCertificate{InputRecord: ir, UnicitySeal: &types.UnicitySeal{}}, at)
			var waited time.Duration
			ir, waited = restarted.lead(t, ir, at, at)
			require.Equal(t, signingWaitOf(t, want), waited)
			require.Equal(t, want, restarted.round.pace)
		}
	})
}

// Without a record the node asks once and keeps every configured value.
func TestNoRecordChangesNothing(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain := &recordChain{}
		var took [2][]time.Duration
		for i, source := range []PaceSource{nil, chain.read} {
			n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), source)
			ir := genesisIR
			for round := uint64(1); round <= 3; round++ {
				var waited time.Duration
				ir, waited = n.lead(t, ir, round, round)
				took[i] = append(took[i], waited)
			}
			require.Equal(t, 4*time.Second, n.round.awaitTimeout)
			require.Equal(t, 6*time.Second, n.round.pacer.interval)
			require.Zero(t, n.round.pace)
		}
		require.Equal(t, took[0], took[1])
		require.Equal(t, []uint64{0}, chain.reads)
	})
}

// A node that cannot read the record, or reads an impossible one, builds nothing. It reads again by itself: one delivery is enough.
func TestRecordIsReadAgainWithoutAnotherDelivery(t *testing.T) {
	good, impossible := paceOf(t, 800, 500, 10_000, 18_000), paceOf(t, 800, 500, 10_000, 15_999)
	start := func(t *testing.T, chain *recordChain) (*recordNode, *supersession, chan error) {
		n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)
		newest := &supersession{}
		n.round.watchNewer = newest.registerNewer
		n.round.SetHealth(NewHealth())
		n.exec.addEntries([]byte{1})
		done := make(chan error, 1)
		go func() {
			_, err := n.deliver(t.Context(), genesisIR, 5, 1, "leader")
			done <- err
		}()
		return n, newest, done
	}
	seen := func(t *testing.T, s *supersession, ir *types.InputRecord, rootRound uint64) {
		raw, err := ir.Bytes()
		require.NoError(t, err)
		s.observe(&certificationAuthorization{inputRecord: string(raw), rootRound: rootRound})
	}
	other := &types.InputRecord{Version: 1, RoundNumber: 1, Hash: []byte{1}}

	t.Run("the read works again", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			chain := &recordChain{fail: errors.New("no answer")}
			n, newest, done := start(t, chain)
			seen(t, newest, genesisIR, 5)
			seen(t, newest, other, 4) // older
			time.Sleep(60 * time.Second)
			require.Empty(t, done, "still at it")
			require.Zero(t, n.exec.nextID, "nothing was built")
			require.False(t, n.round.health.Snapshot().Voting)
			require.Contains(t, n.round.health.Snapshot().NonVotingReason, "no answer")
			chain.set(map[uint64]certification.Pace{0: impossible}, nil)
			time.Sleep(10 * time.Second)
			require.Zero(t, n.exec.nextID, "an impossible record is no better")
			require.Equal(t, 6*time.Second, n.round.pacer.interval)
			back := time.Now()
			chain.set(map[uint64]certification.Pace{0: good}, nil)
			require.NoError(t, <-done)
			require.Len(t, n.votes, 1)
			require.LessOrEqual(t, (<-n.votes).at.Sub(back), paceRetryPause, "the interval had passed meanwhile")
			require.Equal(t, good, n.round.pace)
			require.True(t, n.round.health.Snapshot().Voting)
		})
	})
	for name, ir := range map[string]*types.InputRecord{"a repeat certificate": genesisIR, "the certificate of the next block": other} {
		t.Run(name+" ends it", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				n, newest, done := start(t, &recordChain{fail: errors.New("no answer")})
				time.Sleep(time.Minute)
				newer := time.Now()
				seen(t, newest, ir, 6)
				require.NoError(t, <-done)
				require.Zero(t, time.Since(newer))
				require.Empty(t, n.votes)
				require.Zero(t, n.exec.nextID)
			})
		})
	}
	t.Run("the end of its context or role ends it", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			n, _, done := start(t, &recordChain{fail: errors.New("no answer")})
			time.Sleep(time.Minute)
			n.round.SetRole(funcRole{func() bool { return true }})
			require.NoError(t, <-done)
			chain := &recordChain{fail: errors.New("no answer")}
			m := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			took, err := m.deliver(ctx, genesisIR, 5, 1, "leader")
			require.ErrorIs(t, err, context.DeadlineExceeded)
			require.ErrorIs(t, err, chain.fail)
			require.Equal(t, time.Minute, took)
		})
	})
	t.Run("a read that hangs", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			var hang atomic.Bool
			hang.Store(true)
			n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), func(ctx context.Context, _ BlockRef) (certification.Pace, bool, error) {
				if hang.Load() {
					<-ctx.Done()
					return certification.Pace{}, false, ctx.Err()
				}
				return good, true, nil
			})
			time.AfterFunc(20*time.Second, func() { hang.Store(false) })
			_, waited := n.lead(t, genesisIR, 1, 1)
			require.Less(t, waited, 26*time.Second)
		})
	})
}

// For every step of the shared vectors, one side has the old values and the other the new ones. The node makes the block at the worst moment:
// it has just built the one before. The request then leaves in time for the T2 of the roots, and so does the end of the wait for a silent
// leader. The refused steps include one value beyond each bound; for the relations between both sides at least one of the two is then late.
func TestBothSidesOfAStepKeepT2(t *testing.T) {
	type values struct{ RootRound, EarlyEnd, BlockInterval, T2 string }
	parse := func(v values) (certification.Pace, error) {
		var out []uint64
		for _, s := range []string{v.RootRound, v.EarlyEnd, v.BlockInterval, v.T2} {
			n, err := strconv.ParseUint(s, 10, 64)
			require.NoError(t, err)
			out = append(out, n)
		}
		return certification.PaceOfMillis(out[0], out[1], out[2], out[3])
	}
	accepted, refused := 0, 0
	for _, v := range registryvectors.Read(t, "../../testvectors/validator-registry/pace.json", "pace.step") {
		var in struct{ From, To values }
		var want struct{ Broken certification.PaceRule }
		require.NoError(t, json.Unmarshal(v.Input, &in))
		require.NoError(t, json.Unmarshal(v.Expect, &want))
		if want.Broken != certification.PaceHolds && want.Broken != certification.PaceStep {
			continue // one of the two is never in force
		}
		from, err := parse(in.From)
		require.NoError(t, err)
		to, err := parse(in.To)
		require.NoError(t, err)
		late, far := false, false
		for _, side := range []struct{ root, shard certification.Pace }{{from, to}, {to, from}} {
			signed, gaveUp := mixedRound(t, side.shard)
			reserved := 4*side.root.EarlyEnd + time.Second
			late = late || signed+reserved > side.root.T2 || gaveUp+2*side.root.EarlyEnd > side.root.T2
			far = far || side.shard.BlockInterval > 3*side.root.BlockInterval
		}
		if want.Broken == certification.PaceHolds {
			require.False(t, late, v.Name)
			accepted++
		} else {
			require.True(t, late || far, v.Name)
			refused++
		}
	}
	require.Greater(t, accepted, 30)
	require.Greater(t, refused, 20)
}

// mixedRound returns the time from a certificate to the signature of the leader, and to the end of a follower's wait for a silent leader.
func mixedRound(t *testing.T, shard certification.Pace) (signed, gaveUp time.Duration) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		chain := &recordChain{pace: map[uint64]certification.Pace{0: shard}}
		leader := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)
		leader.round.pacer.mark(time.Now())
		_, signed = leader.lead(t, genesisIR, 1, 1)
		follower := newRecordNode(t, "follower", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)
		follower.round.pacer.mark(time.Now())
		var err error
		gaveUp, err = follower.deliver(t.Context(), genesisIR, 1, 1, "leader")
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})
	return signed, gaveUp
}

type silentAuthority struct{}

func (silentAuthority) Sign(ctx context.Context, _ *types.UnicityCertificate, _ *certification.TechnicalRecord, _ *certification.BlockCertificationRequest) (*certification.BlockCertificationRequest, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestRecordBoundsTheWaitForTheSigningAuthority(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pace := paceOf(t, 800, 500, 1_000, 5_000)
		chain := &recordChain{pace: map[uint64]certification.Pace{0: pace}}
		n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)
		n.round.SetCertificationSigner(silentAuthority{})
		took, err := n.deliver(t.Context(), genesisIR, 1, 1, "leader")
		require.NoError(t, err)
		require.Equal(t, signingWaitOf(t, pace)+pace.T2, took)
		require.Empty(t, n.votes)
	})
}

// The relay and the check of the subscription follow the record too.
func TestClientFollowsTheRecord(t *testing.T) {
	client := &BFTClient{relay: &ucRelayClient{after: time.Second}}
	var log bytes.Buffer
	n := &Node{client: client, round: &Round{}, log: slog.New(slog.NewTextHandler(&log, nil))}
	n.SetBlockInterval(2 * time.Second)
	require.Equal(t, 3*time.Second, client.relayAfter())
	n.SetPaceSource((&recordChain{}).read)
	require.NotNil(t, client.observeCertification)
	require.Empty(t, log.String())
	n.round.onPace(paceOf(t, 800, 500, 9_000, 18_000))
	n.round.onPace(paceOf(t, 800, 500, 10_000, 18_000))
	require.Equal(t, 2, strings.Count(log.String(), "timing values of the chain"))
	require.Equal(t, 1, strings.Count(log.String(), "--target-block-interval has no effect"), "once, at the first record")
	require.Equal(t, 11*time.Second, client.relayAfter())
	require.Equal(t, 11*time.Second/4, client.relayCheckEvery())
	require.Equal(t, int64(18*time.Second), client.recordedT2.Load())
}
