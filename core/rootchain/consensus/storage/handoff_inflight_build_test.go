package storage

import (
	"bytes"
	"context"
	"crypto"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/shardnode/executortest"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

type buildStart struct {
	parent shardnode.BlockRef
	id     shardnode.BuildID
}

type heldExecutor struct {
	*executortest.Fake
	starts  []buildStart
	entered chan shardnode.BuildID
	release chan struct{}
}

func (e *heldExecutor) Build(ctx context.Context, p shardnode.RoundParams) (shardnode.BuildID, error) {
	id, err := e.Fake.Build(ctx, p)
	if err == nil {
		e.starts = append(e.starts, buildStart{p.Parent, id})
	}
	return id, err
}

func (e *heldExecutor) Seal(ctx context.Context, id shardnode.BuildID) (shardnode.Block, error) {
	if len(e.starts) == 1 {
		e.entered <- id
		select {
		case <-e.release:
		case <-ctx.Done():
			return shardnode.Block{}, ctx.Err()
		}
	}
	return e.Fake.Seal(ctx, id)
}

// order records the order in which the test's phases completed, so the overlap is asserted from events and not from timing.
type order struct {
	mu     sync.Mutex
	events []string
}

func (o *order) add(ev string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, ev)
}

func (o *order) list() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.events...)
}

type submissions struct {
	mu  sync.Mutex
	got []*certification.BlockCertificationRequest
}

func (s *submissions) Submit(_ context.Context, req *certification.BlockCertificationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, req)
	return nil
}

func (s *submissions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.got)
}

func (s *submissions) last() *certification.BlockCertificationRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.got[len(s.got)-1]
}

// A payload remains in flight while the root freezes the old assignment and
// activates its successor. The released payload cannot move the certified
// head, and the next build uses the same certified parent.
func TestMembershipChangeDuringPayloadConstructionCannotCertifyTheProposalAndTheSuccessorResumesFromTheAgreedParent(t *testing.T) {
	ctx := context.Background()
	f := newAssignmentFixture(t)
	f.useRealOrchestration(t)
	a := f.addAggregator(t)
	f.changes = nil
	evm := f.oldKeys[0] // ev-a leads, and is kept by the successor set (nextKeys[0])

	genesis := shardnode.BlockRef{Hash: bytes.Repeat([]byte{0xa1}, 32), StateRoot: bytes.Repeat([]byte{0xb1}, 32)}
	engine := &heldExecutor{Fake: executortest.NewAt(genesis), entered: make(chan shardnode.BuildID, 1), release: make(chan struct{})}
	first, second := []byte("first candidate payload"), []byte("second candidate payload")
	engine.AddEntries(first)
	subs := &submissions{}
	round := shardnode.NewRound(evm.id, f.shard.PartitionID, types.ShardID{}, engine, shardnode.NewLoopbackDisseminator(), evm.signer, subs, nil)

	f.parent = bytes.Clone(genesis.Hash)
	f.seedFees(t)

	certFor := func(rootRound uint64) (*types.UnicityCertificate, *certification.TechnicalRecord) {
		tr := &certification.TechnicalRecord{Round: 1, Leader: evm.id, StatHash: make([]byte, 32), FeeHash: make([]byte, 32)}
		digest, err := tr.Hash()
		require.NoError(t, err)
		var signer = f.signers[f.tb.RootNodes[0].NodeID]
		ir := &types.InputRecord{Version: 1, Hash: []byte(genesis.StateRoot), Timestamp: types.GenesisTime}
		return testcertificates.CreateUnicityCertificate(t, signer, ir, f.current, rootRound, make([]byte, 32), digest), tr
	}

	// The leader's first build starts and stays open: HandleCertificate is waiting for Seal.
	events := &order{}
	uc, tr := certFor(4)
	done := make(chan error, 1)
	go func() { done <- round.HandleCertificate(ctx, uc, tr) }()
	var payloadID shardnode.BuildID
	select {
	case payloadID = <-engine.entered:
	case err := <-done:
		t.Fatalf("the round ended before a payload was requested: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("Seal did not reach the barrier")
	}
	starts := engine.starts
	require.Len(t, starts, 1)
	require.NotEmpty(t, starts[0].id, "Build returned an identifier")
	require.Equal(t, starts[0].id, payloadID, "Seal is pending on that build")
	require.Equal(t, genesis, starts[0].parent, "the build is on the agreed certified parent P")
	events.add("build-open")
	require.Equal(t, 0, subs.count(), "while the build is open nothing was signed")
	t.Cleanup(func() { // a failed assertion must not leak the held Seal or the round goroutine
		select {
		case <-engine.release:
		default:
			close(engine.release)
		}
	})

	f.afterFreeze = func(t *testing.T) {
		events.add("freeze-complete")
		require.Equal(t, 0, subs.count(), "the freeze did not sign or release anything")
		// Separately, in the frozen window: the root refuses an old-set request for the EVM shard, and keeps certifying others.
		freezeBlock := mustBlock(t, f.store, 3)
		verify := mockIRVerifier{verify: func(_ uint64, req *rctypes.IRChangeReq) (*types.InputRecord, error) {
			return req.Requests[0].InputRecord, nil
		}}
		extend := func(reqs ...*rctypes.IRChangeReq) (*ExecutedBlock, error) {
			return freezeBlock.Extend(&rctypes.BlockData{Version: 3, Epoch: 1, Round: 4, Payload: &rctypes.Payload{Version: 3, Requests: reqs}},
				verify, f.orch, crypto.SHA256, logger.New(t))
		}
		_, err := extend(signedRequest(t, f.shard, evm))
		require.ErrorIs(t, err, ErrHandoffFrozen, "an old-epoch request for the frozen shard is refused by the root")
		ext, err := extend(signedRequest(t, a.key, a.oldKey))
		require.NoError(t, err)
		require.Contains(t, ext.ShardState.Changed, a.key, "other partitions are unaffected")
		require.NotContains(t, ext.ShardState.Changed, f.shard)
	}
	h := f.commitAssignment(t)

	anchor, err := f.store.InstallEpochAnchor(h.head, h.verified, h.genesis)
	require.NoError(t, err)
	events.add("assignment-installed")
	s, err := New(crypto.SHA256, f.store.storage, f.orch, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	activation := addBlockWithRequests(t, s, 7, anchor)
	si := activation.ShardState.States[f.shard]
	require.EqualValues(t, 1, si.TR.Epoch, "the successor set is active")
	events.add("assignment-activated")
	require.Equal(t, 0, subs.count(), "the build is still open after activation")
	select {
	case err := <-done:
		t.Fatalf("the build ended before it was released: %v", err)
	default:
	}
	require.Equal(t, []string{"build-open", "freeze-complete", "assignment-installed", "assignment-activated"}, events.list(),
		"freeze, installation and activation all completed while the build was open")

	// Only now is the build released, by closing the barrier.
	events.add("build-released")
	close(engine.release)
	require.NoError(t, <-done)
	require.Equal(t, 1, subs.count(), "the leader signed what it had built: the shard side does not know the freeze")
	abandoned := subs.last()
	require.NotEmpty(t, abandoned.InputRecord.BlockHash)
	require.Equal(t, []byte(executortest.ExpectedBlock(genesis, first).Hash), []byte(abandoned.InputRecord.BlockHash))

	// What stops the abandoned request once released. Inside the frozen window the root refuses ANY request for the shard
	// (ErrHandoffFrozen, asserted above); this request only exists after the activation, when the freeze has ended. From then on
	// it is one signature (the leader's, a member of the new set too) against the active set's quorum: the new set's other
	// members build and sign their own successor block, never this one, so it cannot be certified, and requestSignersAreActive
	// drops the old set's followers. The accept-all request verifier of the neighbouring tests would hide this, so the test
	// asserts the quorum arithmetic on the real activated ShardInfo and that the shard's certified parent did not move.
	require.Equal(t, evm.id, abandoned.NodeID, "the request carries the leader's signature alone")
	require.Less(t, uint64(1), si.GetQuorum(), "one signature is not the active set's quorum")
	require.Equal(t, []byte(genesis.Hash), []byte(si.IR.BlockHash), "the shard's certified parent is still P")

	// The next authorization starts a new build on the certified parent.
	engine.AddEntries(second)
	ucNew, trNew := certFor(9)
	require.NoError(t, round.HandleCertificate(ctx, ucNew, trNew))
	starts = engine.starts
	require.Len(t, starts, 2, "the successor built again")
	require.Equal(t, genesis, starts[1].parent, "the successor's build extends the agreed certified parent P")
	require.NotEqual(t, starts[0].id, starts[1].id)
	head, err := engine.Head(ctx)
	require.NoError(t, err)
	require.Equal(t, genesis, head, "the abandoned payload was never made head")
	require.Equal(t, 2, subs.count())
	require.NotEqual(t, abandoned.InputRecord.BlockHash, subs.last().InputRecord.BlockHash)
}
