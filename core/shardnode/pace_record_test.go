package shardnode

import (
	"bytes"
	"context"
	"crypto"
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
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	"github.com/unicitynetwork/bft-core/internal/testutils/registryvectors"
	testtrustbase "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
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

func TestSignedRequestReportsWaitFromParent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		pace := paceOf(t, 800, 500, 1000, 7000)
		n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(),
			func(context.Context, BlockRef) (certification.Pace, bool, error) {
				time.Sleep(300 * time.Millisecond)
				return pace, true, nil
			})
		logs := &capturingHandler{}
		n.round.log = slog.New(logs)
		n.lead(t, genesisIR, 1, 1)
		for _, record := range logs.records {
			if record.Message != "certification request signed" {
				continue
			}
			fields := map[string]slog.Value{}
			record.Attrs(func(attr slog.Attr) bool {
				fields[attr.Key] = attr.Value
				return true
			})
			require.Equal(t, int64(1000), fields["parentWaitMs"].Int64())
			require.Equal(t, int64(700), fields["signingWaitMs"].Int64())
			return
		}
		t.Fatal("missing signed request")
	})
}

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

// recordClient is a recordNode behind the real client loop, which gets its certificates from a network with a queue of the given size.
type recordClient struct {
	*recordNode
	client *BFTClient
	net    *admissionTestNet
	logs   *capturingHandler
	ended  chan error
	// certificate is a new response each time: for the genesis block, seen by the roots in rootRound, it orders round.
	certificate func(rootRound, round uint64) *certification.CertificationResponse
}

func runRecordClient(t *testing.T, ctx context.Context, queue int, source PaceSource) *recordClient {
	t.Helper()
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID}
	confHash, err := conf.Hash(crypto.SHA256)
	require.NoError(t, err)
	n := &recordClient{recordNode: newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), source),
		net: &admissionTestNet{received: make(chan any, queue)}, logs: &capturingHandler{}, ended: make(chan error, 1)}
	n.exec.addEntries([]byte{1})
	n.round.SetHealth(NewHealth())
	n.round.log = slog.New(n.logs)
	zero := make([]byte, 32)
	n.certificate = func(rootRound, round uint64) *certification.CertificationResponse {
		tr := &certification.TechnicalRecord{Round: round, Leader: "leader", StatHash: zero, FeeHash: zero}
		trHash, err := tr.Hash()
		require.NoError(t, err)
		uc := testcertificates.CreateUnicityCertificate(t, signer, &types.InputRecord{Version: 1, SummaryValue: []byte{}, Timestamp: 1000}, conf, rootRound, zero, trHash)
		return &certification.CertificationResponse{Partition: authPartitionID, Technical: *tr, UC: *uc}
	}
	roots, ok := testtrustbase.NewTrustBase(t, signer).(*types.RootTrustBaseV1)
	require.True(t, ok)
	n.client = &BFTClient{partitionID: authPartitionID, shardConfHash: confHash, nodeID: "leader", net: n.net, driver: n.round, log: slog.New(n.logs),
		trustBaseStore: stubTrustBaseStore{tb: roots},
		opts:           BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: time.Second, InactivityTimeout: 5 * time.Second}}
	go func() { n.ended <- n.client.Run(ctx) }()
	return n
}

// send fails if the client leaves its queue full.
func (n *recordClient) send(t *testing.T, rootRound, round uint64) {
	t.Helper()
	select {
	case n.net.received <- n.certificate(rootRound, round):
	case <-time.After(time.Minute):
		t.Fatal("the client doesn't take the certificate")
	}
}

func (n *recordClient) vote(t *testing.T) timedCertificationVote {
	t.Helper()
	select {
	case vote := <-n.votes:
		return vote
	case <-time.After(time.Minute):
		t.Fatal("no vote")
		return timedCertificationVote{}
	}
}

func (n *recordClient) held() uint64 {
	uc, _ := n.client.Held()
	return uc.GetRootRoundNumber()
}

// A node that cannot read the record, or reads an impossible one, builds nothing. It reads again by itself: one delivery is enough. Meanwhile
// its loop goes on with everything else, for example the subscription.
func TestRecordIsReadAgainWithoutAnotherDelivery(t *testing.T) {
	good, impossible := paceOf(t, 800, 500, 10_000, 18_000), paceOf(t, 800, 500, 10_000, 15_999)
	run := func(name string, chain *recordChain, test func(t *testing.T, n *recordClient, stop func())) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				n := runRecordClient(t, ctx, 4, chain.read)
				n.send(t, 5, 1)
				time.Sleep(time.Minute)
				require.Empty(t, n.votes)
				require.Zero(t, n.exec.nextID, "nothing was built")
				require.False(t, n.round.health.Snapshot().Voting)
				test(t, n, cancel)
				cancel()
				require.ErrorIs(t, <-n.ended, context.Canceled)
			})
		})
	}
	outage := func() *recordChain { return &recordChain{fail: errors.New("no answer")} }

	chain := outage()
	run("the read works again", chain, func(t *testing.T, n *recordClient, _ func()) {
		require.Contains(t, n.round.health.Snapshot().NonVotingReason, "no answer")
		require.Greater(t, n.net.handshakes(), 10, "one for each 5 s without a new certificate")
		require.Len(t, n.logs.atLevel(slog.LevelWarn), 1+n.net.handshakes()-2, "one line for the record, beside those of the subscription")
		require.Empty(t, n.logs.atLevel(slog.LevelError))
		chain.set(map[uint64]certification.Pace{0: impossible}, nil)
		time.Sleep(10 * time.Second)
		require.Zero(t, n.exec.nextID, "an impossible record is no better")
		require.Equal(t, 6*time.Second, n.round.pacer.interval)
		back := time.Now()
		chain.set(map[uint64]certification.Pace{0: good}, nil)
		require.LessOrEqual(t, n.vote(t).at.Sub(back), heldRetryPause, "the interval had passed meanwhile")
		synctest.Wait()
		require.Equal(t, good, n.round.pace)
		require.True(t, n.round.health.Snapshot().Voting)
		reads := len(chain.reads)
		time.Sleep(time.Minute)
		require.Len(t, chain.reads, reads, "it is over")
		require.Empty(t, n.votes)
	})

	// The reader of the loop holds as many messages as the queue. The newer certificate stands behind them.
	chain = outage()
	run("a newer certificate behind a full queue", chain, func(t *testing.T, n *recordClient, _ func()) {
		for range 2 * cap(n.net.received) {
			n.send(t, 5, 1)
		}
		sent := time.Now()
		n.send(t, 6, 2)
		synctest.Wait()
		require.EqualValues(t, 6, n.held(), "it got through during the outage")
		require.Zero(t, time.Since(sent))
		time.Sleep(time.Minute)
		require.Empty(t, n.votes)
		chain.set(map[uint64]certification.Pace{0: good}, nil)
		require.EqualValues(t, 2, n.vote(t).req.InputRecord.RoundNumber, "only the round of the newer one is signed")
		time.Sleep(time.Minute)
		require.Empty(t, n.votes)
	})

	chain = outage()
	run("the end of the role ends it", chain, func(t *testing.T, n *recordClient, _ func()) {
		n.round.SetRole(funcRole{func() bool { return true }})
		time.Sleep(time.Second)
		reads := len(chain.reads)
		time.Sleep(time.Minute)
		require.LessOrEqual(t, len(chain.reads), reads)
	})
}

// flakyExecutor fails its next calls of Head.
type flakyExecutor struct {
	*seqExecutor
	mu    sync.Mutex
	heads []error
	calls int
	at    *BlockRef // answered instead of the real head
}

func (e *flakyExecutor) set(at *BlockRef, heads ...error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.at, e.heads = at, heads
}

func (e *flakyExecutor) headCalls() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls
}

func (e *flakyExecutor) Head(ctx context.Context) (BlockRef, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls++
	if len(e.heads) > 0 {
		err := e.heads[0]
		e.heads = e.heads[1:]
		return BlockRef{}, err
	}
	if e.at != nil {
		return *e.at, nil
	}
	return e.seqExecutor.Head(ctx)
}

// flakyTrustBase fails its next loads.
type flakyTrustBase struct {
	TrustBaseStore
	failures atomic.Int32
}

func (s *flakyTrustBase) GetByEpoch(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	if s.failures.Add(-1) >= 0 {
		return nil, errors.New("no trust base")
	}
	return s.TrustBaseStore.GetByEpoch(ctx, epoch)
}

// The certificate is repeated through every transient failure, also one that comes before the read of the record. A lasting refusal ends it.
func TestHeldCertificateIsRepeatedUntilItIsDecided(t *testing.T) {
	good := paceOf(t, 800, 500, 10_000, 18_000)
	run := func(name string, test func(t *testing.T, n *recordClient, chain *recordChain, exec *flakyExecutor, roots *flakyTrustBase)) {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				chain := &recordChain{fail: errors.New("no answer")}
				n := runRecordClient(t, ctx, 4, chain.read)
				synctest.Wait()
				exec, roots := &flakyExecutor{seqExecutor: n.exec}, &flakyTrustBase{TrustBaseStore: n.client.trustBaseStore}
				n.round.executor, n.client.trustBaseStore = exec, roots
				n.client.opts.InactivityTimeout = 24 * time.Hour // no other message
				n.send(t, 5, 1)
				time.Sleep(time.Minute)
				test(t, n, chain, exec, roots)
				cancel()
				require.ErrorIs(t, <-n.ended, context.Canceled)
			})
		})
	}
	run("the head fails once after the read", func(t *testing.T, n *recordClient, chain *recordChain, exec *flakyExecutor, _ *flakyTrustBase) {
		exec.set(nil, errors.New("no head"))
		chain.set(map[uint64]certification.Pace{0: good}, nil)
		n.vote(t)
		require.Equal(t, good, n.round.pace)
		calls := exec.headCalls()
		time.Sleep(time.Minute)
		require.Equal(t, calls, exec.headCalls(), "applied")
		require.Empty(t, n.votes)
	})
	run("the trust base fails for one repeat after the read", func(t *testing.T, n *recordClient, chain *recordChain, _ *flakyExecutor, roots *flakyTrustBase) {
		roots.failures.Store(2) // in the queue and in the delivery
		chain.set(map[uint64]certification.Pace{0: good}, nil)
		n.vote(t)
		require.Negative(t, roots.failures.Load())
	})
	run("a lasting refusal", func(t *testing.T, n *recordClient, _ *recordChain, exec *flakyExecutor, _ *flakyTrustBase) {
		exec.set(&BlockRef{Number: 7, Hash: Hash{7}})
		time.Sleep(time.Second)
		calls := exec.headCalls()
		time.Sleep(time.Minute)
		require.Equal(t, calls, exec.headCalls(), "the execution client is at another genesis: no repeat")
		require.Empty(t, n.votes)
	})
}

// A read without an answer ends after a while. The loop runs between two of them.
func TestReadOfTheRecordIsBounded(t *testing.T) {
	good := paceOf(t, 800, 500, 10_000, 18_000)
	synctest.Test(t, func(t *testing.T) {
		var answers atomic.Bool
		source := func(ctx context.Context, _ BlockRef) (certification.Pace, bool, error) {
			if !answers.Load() {
				<-ctx.Done()
				return certification.Pace{}, false, ctx.Err()
			}
			return good, true, nil
		}
		alone := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), source)
		alone.round.SetAwaitTimeout(time.Hour)
		took, err := alone.deliver(t.Context(), genesisIR, 5, 1, "leader")
		require.ErrorIs(t, err, errRecordUnread)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, paceReadLimit, took)

		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		n := runRecordClient(t, ctx, 4, source)
		n.send(t, 5, 1)
		time.Sleep(time.Second)
		for range 2 * cap(n.net.received) {
			n.send(t, 5, 1)
		}
		n.send(t, 6, 2)
		time.Sleep(2 * paceReadLimit)
		require.EqualValues(t, 6, n.held())
		answers.Store(true)
		require.EqualValues(t, 2, n.vote(t).req.InputRecord.RoundNumber)
		cancel()
		require.ErrorIs(t, <-n.ended, context.Canceled)
	})
}

// slowAuthority answers each request after its delay, within the deadline of the caller, or without one within its configured limit, as the
// client of the real authority does.
type slowAuthority struct {
	localKeySigner
	configured, delay time.Duration
	asked             []time.Duration // time left for each request
}

func (*slowAuthority) signsOnlyWhatAnIndependentRecordAdmits() {}

func (a *slowAuthority) answer(ctx context.Context) error {
	limit := a.configured
	if deadline, ok := ctx.Deadline(); ok {
		limit = time.Until(deadline)
	}
	a.asked = append(a.asked, limit)
	time.Sleep(min(limit, a.delay))
	if a.delay > limit {
		return context.DeadlineExceeded
	}
	return nil
}

func (a *slowAuthority) RestoreReadiness(ctx context.Context, _ uint64) error { return a.answer(ctx) }

func (a *slowAuthority) Sign(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, req *certification.BlockCertificationRequest) (*certification.BlockCertificationRequest, error) {
	delay := a.delay
	a.delay = 0
	defer func() { a.delay = delay }()
	if err := a.answer(ctx); err != nil {
		return nil, err
	}
	return a.localKeySigner.Sign(ctx, uc, tr, req)
}

// A restored process asks its authority whether it may sign. That question has the deadline of the signature: T2 of the record, and not T2 of
// the configuration, which stays the old one after a change. Both together have one T2.
func TestReadinessCheckAfterARestartUsesTheRecordedT2(t *testing.T) {
	short, long := paceOf(t, 800, 500, 10_000, 18_000), paceOf(t, 800, 500, 10_000, 20_000)
	for name, c := range map[string]struct {
		configured, recorded certification.Pace
		signs                bool
	}{"T2 raised": {short, long, true}, "T2 lowered": {long, short, false}} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				chain := &recordChain{pace: map[uint64]certification.Pace{0: c.recorded}}
				n := newRecordNode(t, "leader", newSeqExecutor(), NewLoopbackDisseminator(), chain.read)
				authority := &slowAuthority{localKeySigner: localKeySigner{signer: n.round.signer}, configured: c.configured.T2, delay: 19 * time.Second}
				n.round.SetCertificationSigner(authority)
				n.round.SetHealth(NewHealth())
				n.round.MarkRestored(0)
				n.exec.addEntries([]byte{1})
				_, err := n.deliver(t.Context(), genesisIR, 5, 1, "leader")
				require.NoError(t, err)
				if !c.signs {
					require.Equal(t, []time.Duration{18 * time.Second}, authority.asked)
					require.Empty(t, n.votes)
					require.False(t, n.round.health.Snapshot().Voting)
					return
				}
				require.Equal(t, []time.Duration{20 * time.Second, time.Second}, authority.asked)
				require.Len(t, n.votes, 1)
			})
		})
	}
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
