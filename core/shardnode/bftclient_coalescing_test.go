package shardnode

import (
	"context"
	"crypto"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	testpeer "github.com/unicitynetwork/bft-core/internal/testutils/peer"
	"github.com/unicitynetwork/bft-go-base/types"
)

// authorizationQueueDriver models the round boundary for the deterministic four-validator
// regression below. v1 never publishes its round-953 proposal; a survivor that handles that
// authorization therefore spends one T2 waiting for it. Under the live round-953 assignment,
// repeats would consume that same wait again, so a second round-953 call is reported in replayed.
// The root's newest authorization moves round 954 to v3, which publishes and lets the other two
// survivors complete the quorum.
type authorizationQueueDriver struct {
	nodeID       string
	proposal     chan struct{}
	proposalOnce *sync.Once
	latest       chan<- string
	stalled      chan<- string
	firstTimeout <-chan struct{}
	stallOnce    *sync.Once
	replayed     chan<- string
}

func (d *authorizationQueueDriver) HandleCertificate(ctx context.Context, _ *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	if tr.Round == 953 && tr.Leader == "v1" {
		first := false
		d.stallOnce.Do(func() {
			first = true
			d.stalled <- d.nodeID
		})
		if first {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-d.firstTimeout:
				// The test releases exactly one round-953 timeout after the repeat UCs are queued.
				return errors.New("round 953 proposal from v1 timed out")
			}
		}
		// Any retry of that same stale assignment would cost another complete T2. The coalescer
		// must skip directly to the queued newer authorization.
		select {
		case d.replayed <- d.nodeID:
		default: // one report is enough to fail the test
		}
		return errors.New("round 953 proposal from v1 timed out")
	}
	if tr.Round != 954 || tr.Leader != "v3" {
		return nil
	}
	if d.nodeID == "v3" {
		d.proposalOnce.Do(func() { close(d.proposal) })
	} else {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-d.proposal:
		}
	}
	if d.nodeID == "v2" || d.nodeID == "v3" || d.nodeID == "v4" {
		d.latest <- d.nodeID
	}
	return nil
}

// TestFourValidatorNewestAuthorizationBeforeNextT2 is the deterministic repro for the devnet
// liveness failure. It gives all four validators a buffered feed containing duplicate round-953
// responses ahead of two repeat authorizations. v1's round-953 proposal is stalled. The three
// survivors must act on the root's newest authorization (round 954, leader v3) and reach quorum
// without handling the round-953 authorization again, which would cost another T2. A receive loop
// that replays failed duplicate responses one at a time fails this test. The check is on what
// reaches the driver, not on elapsed time; the deadlines only stop a hung test.
func TestFourValidatorNewestAuthorizationBeforeNextT2(t *testing.T) {
	const hung = 10 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	f := newConfBindingFixture(t)
	zero := make([]byte, 32)
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID, T2Timeout: 2500000000}
	confHash, err := pdr.Hash(crypto.SHA256)
	require.NoError(t, err)
	require.Equal(t, f.confMine, confHash)

	input := &types.InputRecord{
		Version: 1, RoundNumber: 952, PreviousHash: zero, Hash: []byte("state-952"),
		BlockHash: []byte("block-952"), SummaryValue: []byte{}, Timestamp: 1,
	}
	response := func(rootRound, nextRound uint64, leader string) *certification.CertificationResponse {
		t.Helper()
		tr := &certification.TechnicalRecord{Round: nextRound, Epoch: 0, Leader: leader, StatHash: zero, FeeHash: zero}
		trHash, hashErr := tr.Hash()
		require.NoError(t, hashErr)
		ir := *input
		ir.PreviousHash = append([]byte(nil), input.PreviousHash...)
		ir.Hash = append([]byte(nil), input.Hash...)
		ir.BlockHash = append([]byte(nil), input.BlockHash...)
		ir.SummaryValue = []byte{}
		uc := testcertificates.CreateUnicityCertificate(t, f.signer, &ir, pdr, rootRound, zero, trHash)
		require.NoError(t, uc.Verify(f.tb, crypto.SHA256, authPartitionID, types.ShardID{}, confHash))
		return &certification.CertificationResponse{Partition: authPartitionID, Shard: types.ShardID{}, Technical: *tr, UC: *uc}
	}

	seed := response(952, 953, "v1")
	stale := response(953, 953, "v1")
	repeat954 := response(954, 953, "v1")
	repeat955 := response(955, 953, "v1")
	newest := response(956, 954, "v3")
	// The repeated UCs certify the same input record and differ only in root authorization. The
	// transport duplicates are intentionally ahead of the newest assignment in each feed.
	for _, resp := range []*certification.CertificationResponse{stale, repeat954, repeat955, newest} {
		require.NoError(t, resp.IsValid())
	}

	proposal := make(chan struct{})
	proposalOnce := &sync.Once{}
	latest := make(chan string, 3)
	stalled := make(chan string, 4)
	replayed := make(chan string, 4)
	firstTimeout := make(chan struct{})
	stallOnce := map[string]*sync.Once{}
	nets := make([]*admissionTestNet, 0, 4)
	var done []<-chan error
	for _, nodeID := range []string{"v1", "v2", "v3", "v4"} {
		net := &admissionTestNet{received: make(chan any, 8)}
		net.received <- stale
		nets = append(nets, net)
		stallOnce[nodeID] = &sync.Once{}
		driver := &authorizationQueueDriver{
			nodeID: nodeID, proposal: proposal, proposalOnce: proposalOnce, latest: latest,
			stalled: stalled, firstTimeout: firstTimeout, stallOnce: stallOnce[nodeID], replayed: replayed,
		}
		client, createErr := NewBFTClient(
			testpeer.CreatePeer(t, testpeer.CreatePeerConfiguration(t)), net, f.signer,
			authPartitionID, types.ShardID{}, confHash, stubTrustBaseStore{tb: f.tb}, driver, nil,
			BFTClientOptions{HandshakeNodes: 1, CertNodes: 1, HeartbeatInterval: time.Hour, InactivityTimeout: 24 * time.Hour},
		)
		require.NoError(t, createErr)
		require.NoError(t, client.SeedLUC(&seed.UC))
		runDone := make(chan error, 1)
		go func() { runDone <- client.Run(ctx) }()
		done = append(done, runDone)
	}
	t.Cleanup(func() {
		cancel()
		for _, ch := range done {
			select {
			case <-ch:
			case <-time.After(hung):
				t.Errorf("validator Run did not stop after cancellation")
			}
		}
	})

	started := map[string]bool{}
	startDeadline := time.NewTimer(hung)
	defer startDeadline.Stop()
	for len(started) < 4 {
		select {
		case nodeID := <-stalled:
			started[nodeID] = true
		case <-startDeadline.C:
			t.Fatalf("not all four validators entered the stalled round-953 proposal: %v", started)
		}
	}
	for _, net := range nets {
		for _, resp := range []*certification.CertificationResponse{stale, stale, repeat954, repeat955, newest} {
			net.received <- resp
		}
	}
	close(firstTimeout)

	got := map[string]bool{}
	deadline := time.NewTimer(hung)
	defer deadline.Stop()
	for len(got) < 3 {
		select {
		case nodeID := <-latest:
			got[nodeID] = true
		case nodeID := <-replayed:
			t.Fatalf("%s handled the superseded round-953 authorization again, spending another T2", nodeID)
		case <-deadline.C:
			t.Fatalf("survivors did not reach quorum; newest authorization reached %v", got)
		}
	}
	// a survivor's replay happens before its newest authorization, so it is in the channel by now
	select {
	case nodeID := <-replayed:
		t.Fatalf("%s handled the superseded round-953 authorization again, spending another T2", nodeID)
	default:
	}
}

func TestStaleCertificationResponseIsDroppedAfterNewest(t *testing.T) {
	ctx := context.Background()
	f := newConfBindingFixture(t)
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID, T2Timeout: 2500000000}
	zero := make([]byte, 32)
	trHash, err := f.technical.Hash()
	require.NoError(t, err)
	response := func(rootRound uint64) *certification.CertificationResponse {
		t.Helper()
		uc := testcertificates.CreateUnicityCertificate(t, f.signer, f.ucMine.InputRecord, pdr, rootRound, zero, trHash)
		require.NoError(t, uc.Verify(f.tb, crypto.SHA256, authPartitionID, types.ShardID{}, f.confMine))
		return &certification.CertificationResponse{
			Partition: authPartitionID, Shard: types.ShardID{}, Technical: *f.technical, UC: *uc,
		}
	}
	older, newest := response(51), response(52)
	client, driver := f.client(f.confMine)
	forgedNewest := *newest
	forgedUC := forgedNewest.UC
	forgedSeal := *forgedUC.UnicitySeal
	forgedSeal.Signatures = types.SignatureMap{"not-a-root-validator": []byte("invalid")}
	forgedUC.UnicitySeal = &forgedSeal
	forgedNewest.UC = forgedUC
	queuedForged := make(chan any, 1)
	queuedForged <- &forgedNewest
	verifiedBatch, closed := client.coalesceBufferedCertificationResponses(ctx, older, queuedForged)
	require.False(t, closed)
	require.Len(t, verifiedBatch, 2, "an unauthenticated larger round must not supersede a valid UC")
	require.Same(t, older, verifiedBatch[0])
	require.Same(t, &forgedNewest, verifiedBatch[1])

	// This is the queue behavior used by Run: authenticate both responses, retain the newest root
	// authorization for the same signed InputRecord, and remove the stale one before the driver.
	queued := make(chan any, 1)
	queued <- newest
	batch, closed := client.coalesceBufferedCertificationResponses(ctx, older, queued)
	require.False(t, closed)
	require.Len(t, batch, 1)
	require.Same(t, newest, batch[0], "the stale response must be dropped before processing")

	require.NoError(t, client.handleCertificationResponse(ctx, newest))
	require.Equal(t, []uint64{f.ucMine.GetRoundNumber()}, driver.rounds(), "the newest authorization is processed")
	before := client.luc
	err = client.handleCertificationResponse(ctx, older)
	require.NoError(t, err, "an out-of-order older response is routine stale input")
	require.NotErrorIs(t, err, ErrEquivocatingUC)
	require.Same(t, before, client.luc, "the older response cannot replace the newer UC")
	require.Equal(t, []uint64{f.ucMine.GetRoundNumber()}, driver.rounds(), "the older response never reaches the driver")

	conflictedIR := *f.ucMine.InputRecord
	conflictedIR.Hash = []byte("conflicting-state")
	conflictedIR.BlockHash = []byte("conflicting-block")
	conflictedUC := testcertificates.CreateUnicityCertificate(t, f.signer, &conflictedIR, pdr, 53, zero, trHash)
	conflicted := &certification.CertificationResponse{
		Partition: authPartitionID, Shard: types.ShardID{}, Technical: *f.technical, UC: *conflictedUC,
	}
	err = client.handleCertificationResponse(ctx, conflicted)
	require.ErrorIs(t, err, ErrEquivocatingUC, "same-round conflicts retain their safety classification")
	require.Same(t, before, client.luc, "a conflicting UC cannot replace the newer accepted certificate")
	require.Equal(t, []uint64{f.ucMine.GetRoundNumber()}, driver.rounds())
}

type coalescingFutureEpochTrustStore struct{ stubTrustBaseStore }

func (coalescingFutureEpochTrustStore) IsV2Epoch(epoch uint64) bool      { return epoch >= 2 }
func (coalescingFutureEpochTrustStore) CurrentRootEpoch() (uint64, bool) { return 2, true }

func TestUnreadyProfile2CertificateCannotSupersedeQueuedCurrentEpoch(t *testing.T) {
	f := newConfBindingFixture(t)
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID, T2Timeout: 2500000000}
	zero := make([]byte, 32)
	trHash, err := f.technical.Hash()
	require.NoError(t, err)
	response := func(rootRound uint64) *certification.CertificationResponse {
		t.Helper()
		uc := testcertificates.CreateUnicityCertificate(t, f.signer, f.ucMine.InputRecord, pdr, rootRound, zero, trHash)
		return &certification.CertificationResponse{
			Partition: authPartitionID, Shard: types.ShardID{}, Technical: *f.technical, UC: *uc,
		}
	}
	current := response(51)
	future := response(52)
	seal := *future.UC.UnicitySeal
	seal.Epoch = 2
	seal.Signatures = nil
	var signerID string
	for id := range f.ucMine.UnicitySeal.Signatures {
		signerID = id
		break
	}
	require.NotEmpty(t, signerID)
	require.NoError(t, seal.Sign(signerID, f.signer))
	future.UC.UnicitySeal = &seal
	require.NoError(t, future.UC.Verify(f.tb, crypto.SHA256, authPartitionID, types.ShardID{}, f.confMine))

	client, driver := f.client(f.confMine)
	client.trustBaseStore = coalescingFutureEpochTrustStore{stubTrustBaseStore{tb: f.tb}}
	queued := make(chan any, 1)
	queued <- future
	batch, closed := client.coalesceBufferedCertificationResponses(context.Background(), current, queued)
	require.False(t, closed)
	require.Len(t, batch, 2, "a signed but unready epoch cannot supersede the currently usable UC")
	require.Same(t, current, batch[0])
	require.Same(t, future, batch[1])
	require.ErrorIs(t, client.handleCertificationResponse(context.Background(), future), ErrProfile2Unready)
	require.NoError(t, client.handleCertificationResponse(context.Background(), current))
	require.Equal(t, []uint64{current.UC.GetRoundNumber()}, driver.rounds(),
		"the current-epoch certificate remains processable after the future epoch is gated")
}

func startContinuousCertificationFeed(ch chan<- any, response any) (func(), <-chan struct{}) {
	stop := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	go func() {
		defer close(done)
		for {
			select {
			case ch <- response:
			case <-stop:
				return
			}
		}
	}()
	return func() { once.Do(func() { close(stop) }) }, done
}

func TestCoalescingContinuousCertificationFeedBoundsBatch(t *testing.T) {
	f := newConfBindingFixture(t)
	client, _ := f.client(f.confMine)
	response := f.respond(f.ucMine)
	received := make(chan any, 8)
	for range cap(received) {
		received <- response
	}
	stopFeed, feedDone := startContinuousCertificationFeed(received, response)
	defer func() {
		stopFeed()
		<-feedDone
	}()

	type result struct {
		batch  []any
		closed bool
	}
	resultCh := make(chan result, 1)
	go func() {
		batch, closed := client.coalesceBufferedCertificationResponses(context.Background(), response, received)
		resultCh <- result{batch: batch, closed: closed}
	}()

	select {
	case got := <-resultCh:
		require.False(t, got.closed)
		require.LessOrEqual(t, len(got.batch), cap(received)+1,
			"one first response plus the queue snapshot is the maximum batch")
		require.LessOrEqual(t, len(got.batch), 2,
			"identical same-round copies retain only one retry opportunity")
	case <-time.After(3 * time.Second):
		stopFeed()
		select {
		case <-resultCh:
		case <-time.After(3 * time.Second):
			t.Fatal("coalescing did not return after the continuous feed stopped")
		}
		t.Fatal("coalescing did not return while the channel was continuously fed")
	}
}

type cancelOnCertificateDriver struct {
	cancel context.CancelFunc
	called chan struct{}
	once   sync.Once
}

func (d *cancelOnCertificateDriver) HandleCertificate(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) error {
	d.once.Do(func() {
		close(d.called)
		d.cancel()
	})
	return nil
}

func TestRunReturnsToLoopAndHandlesCancellationWithContinuousFeed(t *testing.T) {
	f := newConfBindingFixture(t)
	response := f.respond(f.ucMine)
	received := make(chan any, 8)
	for range cap(received) {
		received <- response
	}
	stopFeed, feedDone := startContinuousCertificationFeed(received, response)

	ctx, cancel := context.WithCancel(context.Background())
	driver := &cancelOnCertificateDriver{cancel: cancel, called: make(chan struct{})}
	net := &admissionTestNet{received: received}
	client, _ := f.client(f.confMine)
	client.net = net
	client.signer = f.signer
	client.driver = driver
	client.opts = BFTClientOptions{
		HandshakeNodes: 1, CertNodes: 1,
		HeartbeatInterval: time.Hour, InactivityTimeout: time.Hour,
	}
	done := make(chan error, 1)
	go func() { done <- client.Run(ctx) }()

	joined := false
	t.Cleanup(func() {
		stopFeed()
		cancel()
		if !joined {
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Error("Run did not stop during test cleanup")
			}
		}
		select {
		case <-feedDone:
		case <-time.After(time.Second):
			t.Error("continuous feed did not stop")
		}
	})

	select {
	case <-driver.called:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return to certificate handling while the feed stayed full")
	}
	stopFeed()
	select {
	case err := <-done:
		joined = true
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not handle cancellation after the bounded batch")
	}
}
