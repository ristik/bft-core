package vrroot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The manager's VR leader paths (review #1188 test gaps): orderHandoffViewWith, vrRecordsForRound with its intent-at-parent, time-gate,
// rejection and witness branches, the witness and output prefetch, and the stage pull of a (re)started root.

type vrWorld struct {
	*vrhandofffix.Fixture
	in  vrhandoff.Intent
	d   [32]byte
	ids []string
}

func newVRWorld(t *testing.T) *vrWorld {
	f := vrhandofffix.New(t)
	in, d := f.Intent()
	_, ids := f.Incumbents()
	return &vrWorld{Fixture: f, in: in, d: d, ids: ids}
}

func (w *vrWorld) committed(view uint64) vrschedule.Committed {
	keys, _ := w.Incumbents()
	return vrschedule.Committed{Derived: vrschedule.Derived{VRIntent: storage.VRIntent{Digest: w.d, AnchorRound: w.in.AnchorRound}, Intent: w.in,
		RootEpoch: w.RC.RootEpoch, Body: w.BC, ExpiresAtProgress: w.Out.State.Output.ExpiresAtProgress}, Derivable: true, CommittedView: view, Incumbents: keys, K: w.K}
}

// messages are every message of a complete view.
func (w *vrWorld) messages(view uint64) []vrschedule.Message {
	pops := w.PoPs(w.in)
	a := w.Assembly(w.in, w.d, view, pops)
	body, err := vrhandoff.DeriveBody(w.in, w.RC.RootEpoch, sha256.Sum256(a.Candidate), w.BC)
	require.NoError(w.T, err)
	_, tb, err := vrhandoff.TrustBase(w.in, w.RC.RootEpoch)
	require.NoError(w.T, err)
	var out []vrschedule.Message
	for i := range pops {
		out = append(out, vrschedule.Message{PoP: &pops[i]})
	}
	out = append(out, vrschedule.Message{Assembly: &a})
	for _, m := range w.J {
		r, err := vrhandoff.SignReadiness(w.in, a, body, m.RootNodeID, tb, nil, w.ByStaking(m.StakingID).RK.Signer)
		require.NoError(w.T, err)
		out = append(out, vrschedule.Message{Readiness: &r})
	}
	return out
}

// planned is a service whose intent holds a complete verified certificate of view 0.
func (w *vrWorld) planned() *vrschedule.Service {
	s := vrschedule.NewService(vrschedule.ServiceConfig{Self: "x"})
	s.Update(w.committed(0))
	for _, m := range w.messages(0) {
		_, _, _ = s.Offer("peer", m)
	}
	_, ok := s.Plan()
	require.True(w.T, ok)
	return s
}

func prepareCoordinator(v *Coordinator) {
	if v.cfg.Log == nil {
		v.cfg.Log = slog.New(slog.DiscardHandler)
	}
	if v.cfg.Intents == nil {
		v.cfg.Intents = &vrschedule.Intents{}
	}
	v.root = &consensus.ConsensusManager{}
	v.hashAlgorithm = crypto.SHA256
	v.candidateCheck = func(uint64, uint64, vrschedule.PreparePlan) error { return nil }
	if v.queryAt == nil { // a test that is not about the leader's checks: they all hold
		v.queryAt = func(*storage.ExecutedBlock) (storage.VRIntentQuery, bool, error) {
			return storage.VRIntentQuery{}, true, nil
		}
		v.derive = func(storage.VRIntentQuery) (vrschedule.Derived, bool, error) {
			plan, ok := v.svc.Plan()
			return vrschedule.Derived{VRIntent: storage.VRIntent{Digest: plan.Intent}}, ok, nil
		}
		v.reject = func(context.Context, uint64, uint64, *rctypes.QuorumCert) bool { return false }
	}
}

func idleParent(epoch uint64) *storage.ExecutedBlock {
	return &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: 9}, ShardState: storage.ShardStates{Control: &handoffstate.ControlState{Epoch: epoch, Phase: "idle"}}}
}

func TestVRRecordsForRoundOrdersTheHandoffOnlyWhenItsChecksHold(t *testing.T) {
	w := newVRWorld(t)
	svc := w.planned()
	plan, _ := svc.Plan()
	derived := vrschedule.Derived{VRIntent: storage.VRIntent{Digest: plan.Intent}}
	var schedule []rules.Activation
	rejecting := false
	v := &Coordinator{svc: svc,
		leader: func(vrschedule.PreparePlan, *storage.ExecutedBlock, *rctypes.QuorumCert, uint64, types.PartitionShardID, func(p, root [32]byte) ([]byte, error), crypto.Hash) (vrschedule.LeaderStep, error) {
			return vrschedule.LeaderStep{Records: [][]byte{{1}, {2}}}, nil
		},
		queryAt: func(*storage.ExecutedBlock) (storage.VRIntentQuery, bool, error) {
			return storage.VRIntentQuery{Root: func() (storage.VRRootFacts, error) {
				return storage.VRRootFacts{Fold: rootregistry.FoldInput{Schedule: schedule}}, nil
			}}, true, nil
		},
		derive: func(storage.VRIntentQuery) (vrschedule.Derived, bool, error) { return derived, true, nil },
		reject: func(context.Context, uint64, uint64, *rctypes.QuorumCert) bool { return rejecting },
	}
	prepareCoordinator(v)
	parent := idleParent(plan.Epoch)
	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 9}}

	recs, err := v.PlanVRRecordsForRound(10, parent, qc)
	require.NoError(t, err)
	require.Len(t, recs, 2, "every check holds: the handoff is ordered")
	recs, _ = v.PlanVRRecordsForRound(11, parent, qc)
	require.Empty(t, recs, "round 10 timed out: an ordinary block comes first")

	// a result the branch already resolved is not ordered again (#1221)
	derived.Intent.Source.ResultID = bytes.Repeat([]byte{0x52}, 32)
	resolved := true
	v.resolved = func(uint64, [32]byte) bool { return resolved }
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs, "the result is resolved")
	resolved = false
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Len(t, recs, 2)
	derived.Intent.Source.ResultID = nil

	derived.Digest = [32]byte{0xdd}
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs, "the planned intent is not the one derivable at this parent")
	derived.Digest = plan.Intent
	v.derive = func(storage.VRIntentQuery) (vrschedule.Derived, bool, error) {
		return vrschedule.Derived{}, false, vrschedule.ErrUnavailable
	}
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs, "an uncached output at the parent: not this round")
	v.derive = func(storage.VRIntentQuery) (vrschedule.Derived, bool, error) { return derived, true, nil }

	schedule = []rules.Activation{{RuleID: vrword.Word{1}, RootEpoch: plan.Epoch, NotBeforeUcTime: ^uint64(0) >> 1, State: rules.ActActive, ChangeID: 1}}
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs, "the activation time gate does not hold yet")
	schedule = nil

	rejecting = true
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs, "a due rejection comes first")
	rejecting = false

	v.leader = func(vrschedule.PreparePlan, *storage.ExecutedBlock, *rctypes.QuorumCert, uint64, types.PartitionShardID, func(p, root [32]byte) ([]byte, error), crypto.Hash) (vrschedule.LeaderStep, error) {
		return vrschedule.LeaderStep{Reason: "a handoff is in flight"}, nil
	}
	recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs)
}

// The registry's proof is read from the cache only: a miss orders nothing this round and fetches it once in the background; a later round
// orders the handoff from the cache.
func TestVRRecordsForRoundReadsTheWitnessFromTheCache(t *testing.T) {
	w := newVRWorld(t)
	svc := w.planned()
	plan, _ := svc.Plan()
	var mu sync.Mutex
	fetches := 0
	v := &Coordinator{svc: svc, cfg: VRHandoffConfig{Witness: func(context.Context, [32]byte, [32]byte, vrword.Word) ([]byte, error) {
		mu.Lock()
		defer mu.Unlock()
		fetches++
		return []byte("witness"), nil
	}}}
	v.leader = func(_ vrschedule.PreparePlan, _ *storage.ExecutedBlock, _ *rctypes.QuorumCert, _ uint64, _ types.PartitionShardID, witness func(p, root [32]byte) ([]byte, error), _ crypto.Hash) (vrschedule.LeaderStep, error) {
		wt, err := witness([32]byte{1}, [32]byte{2})
		if err != nil {
			return vrschedule.LeaderStep{}, err
		}
		return vrschedule.LeaderStep{Records: [][]byte{{1}, wt}}, nil
	}
	prepareCoordinator(v)
	parent := idleParent(plan.Epoch)
	qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: 9}}
	recs, _ := v.PlanVRRecordsForRound(10, parent, qc)
	require.Empty(t, recs, "a cache miss orders nothing")
	require.Eventually(t, func() bool {
		recs, _ = v.PlanVRRecordsForRound(10, parent, qc)
		return len(recs) == 2
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, []byte("witness"), recs[1])
	mu.Lock()
	require.Equal(t, 1, fetches, "fetched once")
	mu.Unlock()
}

// Every EVM state certified while a proof is being fetched used to be dropped, so the leaders after it had no proof. Now the newest of them
// is fetched next, and the last two proofs are kept.
func TestTheProofOfTheNewestEVMStateIsFetchedNext(t *testing.T) {
	w := newVRWorld(t)
	evm := types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}
	plan, _ := w.planned().Plan()
	started, release := make(chan [32]byte, 8), make(chan error)
	v := &Coordinator{cfg: VRHandoffConfig{EVM: evm, Witness: func(_ context.Context, at, _ [32]byte, _ vrword.Word) ([]byte, error) {
		started <- at
		if err := <-release; err != nil {
			return nil, err
		}
		return at[:1], nil
	}}}
	prepareCoordinator(v)
	want := func(n byte) { v.wantWitness([32]byte{n}, [32]byte{n, n}, plan) }
	held := func(n byte) bool {
		return v.proofs.get(witnessKey{at: [32]byte{n}, root: [32]byte{n, n}, intent: plan.Intent}) != nil
	}
	idle := func() bool { v.proofs.mu.Lock(); defer v.proofs.mu.Unlock(); return !v.proofs.running }

	want(1)
	require.Equal(t, [32]byte{1}, <-started)
	want(1) // being fetched
	want(2)
	want(3) // newer than 2, which no fetch has taken
	release <- nil
	require.Equal(t, [32]byte{3}, <-started, "the newest state asked for during the fetch")
	require.True(t, held(1))
	release <- nil
	require.Eventually(t, idle, 5*time.Second, time.Millisecond)
	require.True(t, held(1) && held(3), "the last two proofs")
	require.False(t, held(2))

	want(3)
	require.Empty(t, started, "a held proof is not fetched again")
	want(4)
	require.Equal(t, [32]byte{4}, <-started)
	release <- nil
	require.Eventually(t, idle, 5*time.Second, time.Millisecond)
	require.True(t, held(3) && held(4) && !held(1))

	want(5)
	require.Equal(t, [32]byte{5}, <-started)
	release <- errors.New("no answer")
	require.Eventually(t, idle, 5*time.Second, time.Millisecond)
	require.True(t, held(3) && held(4) && !held(5), "a failed fetch replaces nothing")
	want(5)
	require.Equal(t, [32]byte{5}, <-started, "and is asked for again")
	release <- nil
	require.Eventually(t, func() bool { return held(5) }, 5*time.Second, time.Millisecond)
}

// How late a leader may get the registry's proof while the EVM shard certifies a new block as often as it can. A leader asks for the proof
// when it executes the block that certifies the EVM state, and two rounds later the handoff can take the turn of the EVM's next request. A proof
// that takes longer never fits, because every ordinary block in that turn certifies the next state. The handoff then waits for a quiet EVM.
func TestALateProofLosesTheRaceAgainstABusyEVM(t *testing.T) {
	const firstRound, busyRounds, roundTime = 11, 40, time.Second
	for _, tc := range []struct {
		name    string
		latency time.Duration
		misses  int
		ordered uint64
	}{
		{"within two rounds", roundTime * 3 / 2, 0, firstRound + 2},
		{"later than two rounds", roundTime * 5 / 2, busyRounds/2 - 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := vrhandofffix.New(t)
			f.RC.Installed.Epoch, f.RC.Installed.EpochStart = 0, 1 // as the executor's parent has it
			f.BC.Config = q3format.Q3ConfigDerived(vrhandofffix.Network, f.RC.Genesis)
			w := &vrWorld{Fixture: f}
			w.in, w.d = f.Intent()
			_, w.ids = f.Incumbents()
			_, parent := w.Executor([32]byte{0x01}, nil)
			evm := types.PartitionShardID{PartitionID: w.RC.Installed.PartitionID, ShardID: w.RC.Installed.ShardID.Key()}
			svc := w.planned()
			synctest.Test(t, func(t *testing.T) {
				v := &Coordinator{svc: svc, prefetch: make(chan vrschedule.CertifiedEVM, 100), cfg: VRHandoffConfig{EVM: evm,
					Witness: func(_ context.Context, at, _ [32]byte, _ vrword.Word) ([]byte, error) {
						time.Sleep(tc.latency)
						return at[:], nil
					}}}
				prepareCoordinator(v)
				v.cfg.Intents.Outputs = vrschedule.NewOutputs()
				misses := 0 // in a row, in turns that the handoff could have taken
				v.leader = func(p vrschedule.PreparePlan, parent *storage.ExecutedBlock, qc *rctypes.QuorumCert, round uint64, evm types.PartitionShardID,
					witness func(p, root [32]byte) ([]byte, error), hash crypto.Hash) (vrschedule.LeaderStep, error) {
					return vrschedule.LeaderRecords(p, parent, qc, round, evm, func(p, root [32]byte) ([]byte, error) {
						raw, err := witness(p, root)
						if err != nil {
							misses++
						}
						return raw, err
					}, hash)
				}
				// run is the rounds from a first one on, until a leader orders the handoff
				run := func(first, rounds uint64, busy bool) uint64 {
					for round := first; round < first+rounds; round++ {
						qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round - 1}, LedgerCommitInfo: &types.UnicitySeal{RootChainRoundNumber: round - 2, Epoch: 1}}
						if round > firstRound { // the first round is the EVM's
							records, err := v.PlanVRRecordsForRound(round, parent, qc)
							require.NoError(t, err)
							if len(records) != 0 {
								return round
							}
						}
						si := *parent.ShardState.States[evm]
						si.Reference = si.Reference.Next(qc)
						if busy && !si.Reference.Inherited { // the EVM's next request
							at, ir := [32]byte{31: byte(round)}, *si.IR
							ir.BlockHash, ir.Hash = at[:], at[:]
							si.IR = &ir
							si.Reference.Own = true
						}
						parent = &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: round, Epoch: 1},
							ShardState: storage.ShardStates{Control: parent.ShardState.Control, States: map[types.PartitionShardID]*storage.ShardInfo{evm: &si}}}
						v.onExecuted(parent)
						time.Sleep(roundTime)
					}
					return 0
				}
				ordered := run(firstRound, busyRounds, true)
				require.Equal(t, tc.ordered, ordered)
				require.Equal(t, tc.misses, misses)
				if ordered == 0 {
					require.NotZero(t, run(firstRound+busyRounds, 5, false), "a quiet EVM ends the race")
				}
				synctest.Wait()
				time.Sleep(time.Minute) // the last fetch ends
			})
		})
	}
}

// Two blocks executed in a row: the leader of the next round finds the proof at the state of its parent, whichever of them that is.
func TestTheLeaderFindsTheProofAfterTwoStatesInARow(t *testing.T) {
	w := newVRWorld(t)
	w.BC.Config = q3format.Q3ConfigDerived(vrhandofffix.Network, w.RC.Genesis)
	evm := types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}
	started, first := make(chan struct{}), make(chan struct{})
	v := &Coordinator{svc: w.planned(), cfg: VRHandoffConfig{EVM: evm, Witness: func(_ context.Context, at, _ [32]byte, _ vrword.Word) ([]byte, error) {
		if at == [32]byte{1} {
			close(started)
			<-first
		}
		return at[:1], nil
	}}, prefetch: make(chan vrschedule.CertifiedEVM, 4)}
	prepareCoordinator(v)
	v.cfg.Intents.Outputs = vrschedule.NewOutputs()
	for n := byte(1); n <= 2; n++ {
		at, root := [32]byte{n}, [32]byte{n, n}
		v.onExecuted(&storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: uint64(n)}, ShardState: storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{
			evm: {IR: &types.InputRecord{BlockHash: at[:], Hash: root[:]}}}}})
		if n == 1 {
			<-started // the second state arrives while the first proof is being fetched
		}
	}
	close(first)
	plan, ok := v.svc.Certified()
	require.True(t, ok)
	for n := byte(1); n <= 2; n++ {
		require.Eventually(t, func() bool {
			return v.proofs.get(witnessKey{at: [32]byte{n}, root: [32]byte{n, n}, intent: plan.Intent}) != nil
		}, 5*time.Second, time.Millisecond)
	}
	raw, err := v.witnessAt([32]byte{2}, [32]byte{2, 2}, plan)
	require.NoError(t, err)
	require.Equal(t, []byte{2}, raw)
}

// An executed block's certified EVM state is prefetched into the output cache, once.
func TestVROutputsArePrefetchedAtExecution(t *testing.T) {
	evm := types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}
	r := vrword.Word{0x52}
	out := &vrhandoff.Output{State: vradmit.OutputState{ResultID: r}}
	reads := make(chan [32]byte, 4)
	outputs := vrschedule.NewOutputs()
	v := &Coordinator{cfg: VRHandoffConfig{EVM: evm, Intents: &vrschedule.Intents{Outputs: outputs}, Reader: readerFunc(func(root [32]byte) (*vrhandoff.Output, error) {
		reads <- root
		return out, nil
	})}, prefetch: make(chan vrschedule.CertifiedEVM, 4)}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go v.prefetchRun(ctx)
	root := [32]byte{7}
	b := &storage.ExecutedBlock{BlockData: &rctypes.BlockData{Round: 5}, ShardState: storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{
		evm: {IR: &types.InputRecord{BlockHash: make([]byte, 32), Hash: root[:]}}}}}
	v.onExecuted(b)
	require.Eventually(t, func() bool { _, ok := outputs.At(root); return ok }, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, root, <-reads)
	v.onExecuted(b)
	select {
	case <-reads:
		t.Fatal("a cached state is not read again")
	case <-time.After(100 * time.Millisecond):
	}
}

type pipeStream struct{ net.Conn }

func (pipeStream) CloseWrite() error { return nil }
func (p pipeStream) Reset() error    { return p.Conn.Close() }

func newPipe() (pipeStream, pipeStream) {
	a, b := net.Pipe()
	return pipeStream{a}, pipeStream{b}
}

type readerFunc func(root [32]byte) (*vrhandoff.Output, error)

func (f readerFunc) OpenOutput(_ context.Context, _, root [32]byte) (*vrhandoff.Output, error) {
	return f(root)
}

// stageOpener serves GetStage from a set of services by peer, failing for the peers it has none of.
type stageOpener struct {
	mu    sync.Mutex
	peers map[peer.ID]*vrschedule.Service
	asked []peer.ID
}

func (o *stageOpener) CreateStream(_ context.Context, to peer.ID, _ string) (vrschedule.Stream, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.asked = append(o.asked, to)
	s, ok := o.peers[to]
	if !ok {
		return nil, errors.New("unreachable")
	}
	a, b := newPipe()
	srv := vrschedule.NewServer(s, vrschedule.NewQueue(s, 0), func(peer.ID) bool { return true })
	go srv.Serve("self", b)
	return a, nil
}

// A (re)started root rebuilds its view state from its peers: a pull no peer answers does not count, the next one does, and a root whose
// intent holds no complete certificate pulls one peer at a time every PullInterval.
func TestVRStagePullRebuildsARestartedRoot(t *testing.T) {
	w := newVRWorld(t)
	holder := w.planned()
	p1, p2 := peer.ID("peer-1"), peer.ID("peer-2")
	opener := &stageOpener{peers: map[peer.ID]*vrschedule.Service{}}
	restarted := vrschedule.NewService(vrschedule.ServiceConfig{Self: "y"})
	restarted.Update(w.committed(0))
	now := time.Now()
	var mu sync.Mutex
	v := &Coordinator{svc: restarted, cfg: VRHandoffConfig{Opener: opener, Log: slog.New(slog.DiscardHandler)}, peers: func() []peer.ID { return []peer.ID{p1, p2} },
		now: func() time.Time { mu.Lock(); defer mu.Unlock(); return now }}
	idleWait := func() {
		require.Eventually(t, func() bool { v.pmu.Lock(); defer v.pmu.Unlock(); return !v.pulling }, 5*time.Second, 5*time.Millisecond)
	}
	v.pull(context.Background())
	idleWait()
	require.False(t, v.restored, "no peer answered: not rebuilt")
	opener.mu.Lock()
	opener.peers[p2] = holder
	opener.mu.Unlock()
	v.pull(context.Background())
	idleWait()
	require.True(t, v.restored)
	_, _, complete, _ := restarted.Current()
	require.True(t, complete, "the peer's stage set rebuilt the certificate")

	// an incomplete root pulls one peer per PullInterval
	lagging := vrschedule.NewService(vrschedule.ServiceConfig{Self: "z"})
	lagging.Update(w.committed(0))
	opener.mu.Lock()
	opener.asked = nil
	opener.mu.Unlock()
	v2 := &Coordinator{svc: lagging, cfg: VRHandoffConfig{Opener: opener, Log: slog.New(slog.DiscardHandler)}, peers: v.peers, now: v.now, restored: true}
	v2.pull(context.Background())
	require.Eventually(t, func() bool { v2.pmu.Lock(); defer v2.pmu.Unlock(); return !v2.pulling }, 5*time.Second, 5*time.Millisecond)
	v2.pull(context.Background())
	opener.mu.Lock()
	require.Len(t, opener.asked, 1, "one peer per interval")
	opener.mu.Unlock()
	mu.Lock()
	now = now.Add(PullInterval)
	mu.Unlock()
	v2.pull(context.Background())
	require.Eventually(t, func() bool {
		_, _, complete, _ := lagging.Current()
		return complete
	}, 5*time.Second, 5*time.Millisecond, "the second peer's set completes the view")
}

// wireStageSet is the stage set's wire form (vrschedule's GetStage answer).
type wireStageSet struct {
	_          struct{} `cbor:",toarray"`
	PoPs       []vrhandoff.PoPOffer
	Assemblies []vrhandoff.Assembly
	Readiness  []vrhandoff.Readiness
}

// cannedStream answers any request with one fixed frame.
type cannedStream struct {
	r io.Reader
}

func (s *cannedStream) Read(p []byte) (int, error)  { return s.r.Read(p) }
func (s *cannedStream) Write(p []byte) (int, error) { return len(p), nil }
func (*cannedStream) SetDeadline(time.Time) error   { return nil }
func (*cannedStream) CloseWrite() error             { return nil }
func (*cannedStream) Close() error                  { return nil }
func (*cannedStream) Reset() error                  { return nil }

type cannedOpener map[peer.ID][]byte

func (o cannedOpener) CreateStream(_ context.Context, to peer.ID, _ string) (vrschedule.Stream, error) {
	frame, ok := o[to]
	if !ok {
		return nil, errors.New("unreachable")
	}
	return &cannedStream{r: bytes.NewReader(frame)}, nil
}

func stageFrame(t *testing.T, set wireStageSet) []byte {
	b, err := types.Cbor.Marshal(set)
	require.NoError(t, err)
	var p [4]byte
	binary.BigEndian.PutUint32(p[:], uint32(len(b)))
	return append(p[:], b...)
}

// A Byzantine peer's pulled stage set (review #1188 r2): a set that opens with a refused message is abandoned there, nothing after it is
// judged; a set of 10,000 copies of valid proofs costs nothing beyond duplicates; an honest peer's set then completes the view.
func TestVRAByzantinePulledSet(t *testing.T) {
	w := newVRWorld(t)
	pops := w.PoPs(w.in)
	bad := pops[0]
	bad.PoP.Signature = append([]byte(nil), bad.PoP.Signature...)
	bad.PoP.Signature[3] ^= 1
	var dup []vrhandoff.PoPOffer
	for i := 0; i < 10_000; i++ {
		dup = append(dup, pops[i%len(pops)])
	}
	holder := w.planned()
	honest, _ := holder.Stage(w.d, 0)
	byzA, byzB, good := peer.ID("byz-a"), peer.ID("byz-b"), peer.ID("honest")
	opener := cannedOpener{
		byzA: stageFrame(t, wireStageSet{PoPs: append([]vrhandoff.PoPOffer{bad}, pops[1:]...)}),
		byzB: stageFrame(t, wireStageSet{PoPs: dup}),
		good: stageFrame(t, wireStageSet{PoPs: honest.PoPs, Assemblies: honest.Assemblies, Readiness: honest.Readiness}),
	}
	s := vrschedule.NewService(vrschedule.ServiceConfig{Self: "y"})
	s.Update(w.committed(0))
	v := &Coordinator{svc: s, cfg: VRHandoffConfig{Opener: opener, Log: slog.New(slog.DiscardHandler)}}

	require.True(t, v.pullFrom(context.Background(), []peer.ID{byzA}, w.d, 0))
	set, _ := s.Stage(w.d, 0)
	require.Empty(t, set.PoPs, "abandoned at the refused first message: nothing after it was judged")

	start := time.Now()
	require.True(t, v.pullFrom(context.Background(), []peer.ID{byzB}, w.d, 0))
	set, _ = s.Stage(w.d, 0)
	require.Len(t, set.PoPs, len(pops), "each proof once; the copies are duplicates")
	t.Logf("10,000 pulled copies judged in %s", time.Since(start))

	require.True(t, v.pullFrom(context.Background(), []peer.ID{good}, w.d, 0))
	_, _, complete, _ := s.Current()
	require.True(t, complete, "the honest peer's set completes the view")
}

type trustBaseMap map[uint64]*types.RootTrustBaseV1

func (m trustBaseMap) GetByEpoch(e uint64) (*types.RootTrustBaseV1, error) {
	if tb, ok := m[e]; ok {
		return tb, nil
	}
	return nil, errors.New("no trust base of that epoch")
}

// astra's review of #1188, r5: the membership a committed state names is the committee of that state's epoch with its root facts; a
// committee of another epoch or missing facts publish nothing (the service keeps its last good membership).
func TestVRMembershipIsOfTheStatesEpochWithItsFacts(t *testing.T) {
	tb := func(epoch uint64, ids ...string) *types.RootTrustBaseV1 {
		out := &types.RootTrustBaseV1{Epoch: epoch}
		for _, id := range ids {
			out.RootNodes = append(out.RootNodes, &types.NodeInfo{NodeID: id, SigKey: []byte{1}})
		}
		return out
	}
	k := []assignment.Identity{{RootNodeID: "k1"}}
	facts := func() (storage.VRRootFacts, error) {
		return storage.VRRootFacts{Lifecycle: assignment.LifecycleContext{Incumbent: k}}, nil
	}
	q := storage.VRIntentQuery{Epoch: 3, Root: facts}

	inc, f, err := vrMembership(q, tb(4, "live"), trustBaseMap{3: tb(3, "e3a", "e3b")})
	require.NoError(t, err)
	require.Len(t, inc, 2, "the stored committee of the state's epoch, not the live one")
	require.Contains(t, inc, "e3a")
	require.Equal(t, k, f.Lifecycle.Incumbent)

	inc, _, err = vrMembership(q, tb(3, "live3"), trustBaseMap{})
	require.NoError(t, err)
	require.Contains(t, inc, "live3", "the live trust base only when it is of the state's epoch")

	_, _, err = vrMembership(q, tb(4, "live4"), trustBaseMap{})
	require.ErrorIs(t, err, consensus.ErrVRHandoff, "another epoch's committee is never used")
	_, _, err = vrMembership(q, tb(4, "live4"), nil)
	require.ErrorIs(t, err, consensus.ErrVRHandoff)

	q.Root = nil
	_, _, err = vrMembership(q, tb(3, "live3"), nil)
	require.ErrorIs(t, err, consensus.ErrVRHandoff, "no facts: no membership")
	q.Root = func() (storage.VRRootFacts, error) { return storage.VRRootFacts{}, errors.New("authority unavailable") }
	_, _, err = vrMembership(q, tb(3, "live3"), nil)
	require.ErrorIs(t, err, consensus.ErrVRHandoff, "a facts error is not an empty K")
}

// A refresh whose committed membership is not available keeps the service's last good membership.
func TestVRRefreshKeepsTheLastGoodMembership(t *testing.T) {
	w := newVRWorld(t)
	svc := vrschedule.NewService(vrschedule.ServiceConfig{Self: "x"})
	_, known := svc.Membership()
	require.False(t, known, "no committed membership before the first refresh")
	good := w.committed(0)
	fail := false
	v := &Coordinator{svc: svc, cfg: VRHandoffConfig{Log: slog.New(slog.DiscardHandler)}, update: func() (vrschedule.Committed, error) {
		if fail {
			return vrschedule.Committed{}, consensus.ErrVRHandoff
		}
		return good, nil
	}}
	v.refresh(context.Background())
	before, known := svc.Membership()
	require.True(t, known)
	require.NotEmpty(t, before)
	fail = true
	v.refresh(context.Background())
	after, _ := svc.Membership()
	require.Equal(t, before, after, "kept")
}
