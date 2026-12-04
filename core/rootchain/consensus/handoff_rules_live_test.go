package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// rulesRoot is one live root of epoch 1 with the V3 rules: its stores survive a restart, its manager doesn't.
type rulesRoot struct {
	node                          *testutils.TestNode
	db                            storage.BoltDB
	orch                          *partitions.Orchestration
	trustDB, historyDB, journalDB *memorydb.MemoryDB
	cm                            *ConsensusManager
	rt                            *q3active.Runtime
	stop                          func()
}

// rulesCluster is four live roots that run a whole root-only epoch change (Prepare, endorsements, Freeze, commit record, in-process switch
// into epoch 2). Any one leader can be made faulty for one record kind.
type rulesCluster struct {
	t     *testing.T
	net   *skewedNet
	old   *types.RootTrustBaseV1
	roots []*rulesRoot
	fault atomic.Pointer[leaderFault]
}

// leaderFault changes the record of one kind in the proposal of the first leader that orders it. Every later proposal is left alone: one
// leader, one fault.
type leaderFault struct {
	kind   string
	change func(*handoffstate.OrderedHandoffRecord)
	by     atomic.Pointer[peer.ID]
	round  atomic.Uint64
}

// leaderNet is a root's network with the cluster's fault: the changed proposal is signed with the leader's own key, as a faulty root does.
type leaderNet struct {
	*skewedConn
	c      *rulesCluster
	signer abcrypto.Signer
}

func (n *leaderNet) Send(ctx context.Context, msg any, to ...peer.ID) error {
	f := n.c.fault.Load()
	p, ok := msg.(*abdrc.ProposalMsg)
	if f == nil || !ok || len(p.Block.Payload.HandoffRecords) == 0 {
		return n.skewedConn.Send(ctx, msg, to...)
	}
	record, err := storage.DecodeOrderedHandoffRecord(p.Block.Payload.HandoffRecords[0])
	if err != nil || record.Kind != f.kind || !f.by.CompareAndSwap(nil, &n.id) {
		return n.skewedConn.Send(ctx, msg, to...)
	}
	raw, err := types.Cbor.Marshal(p)
	if err != nil {
		return err
	}
	var changed abdrc.ProposalMsg
	if err := types.Cbor.Unmarshal(raw, &changed); err != nil {
		return err
	}
	f.change(&record)
	f.round.Store(changed.Block.Round)
	changed.Block.Payload.HandoffRecords[0] = record.Bytes()
	if err := changed.Sign(n.signer); err != nil {
		return err
	}
	return n.skewedConn.Send(ctx, &changed, to...)
}

func newRulesCluster(t *testing.T) *rulesCluster {
	t.Helper()
	nodes, infos := testutils.CreateTestNodes(t, 4)
	signers := make(map[string]abcrypto.Signer, len(nodes))
	for _, n := range nodes {
		signers[n.PeerConf.ID.String()] = n.Signer
	}
	old, err := types.NewTrustBase(5, infos)
	require.NoError(t, err)
	for id, s := range signers {
		require.NoError(t, old.Sign(id, s))
	}
	_, shardNodes := testutils.CreateTestNodes(t, 1)
	c := &rulesCluster{t: t, net: newSkewedNet(t), old: old}
	for _, n := range nodes {
		dir := t.TempDir()
		r := &rulesRoot{node: n, trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New()}
		r.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.db.Close() })
		r.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger(), partitions.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.orch.Close() })
		c.roots = append(c.roots, r)
		c.open(r)
		require.NoError(t, r.orch.InitGenesisShardConfigs(&types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
			TypeIDLen: 8, UnitIDLen: 256, EpochStart: 1, T2Timeout: 5 * time.Second, Validators: shardNodes}))
	}
	checkpoint, _ := liveCheckpoint(t, c.roots[0].cm, signers, 40, nil)
	for _, r := range c.roots {
		s, err := storage.NewFromCheckpoint(crypto.SHA256, checkpoint, r.db, r.orch, r.cm.log, storage.GenesisPins{}, storage.ProfileHandoff)
		require.NoError(t, err)
		require.NoError(t, configureHandoffAuthorities(s, old, nil, r.rt, nil))
		s.SetLeaderInputs(r.cm.blockStore().LeaderInputs())
		r.cm.storeRef.Store(s)
	}
	t.Cleanup(c.stop)
	return c
}

// open builds a root's manager over its stores: the first start and every restart.
func (c *rulesCluster) open(r *rulesRoot) {
	c.t.Helper()
	require.NoError(c.t, c.tryOpen(r))
}

// tryOpen is open with the manager's own refusal to start as its error.
func (c *rulesCluster) tryOpen(r *rulesRoot) error {
	t := c.t
	t.Helper()
	obs := testobservability.Default(t)
	trust, err := tbstore.NewTrustBaseStore(r.trustDB, obs.Logger())
	require.NoError(t, err)
	if _, err := trust.GetByEpoch(1); err != nil {
		require.NoError(t, trust.Store(c.old))
	}
	history, err := trusthistorystore.Open(context.Background(), r.historyDB, c.old, sha256.Sum256([]byte("handoff-rules-live")), trustactivation.Verifier{})
	require.NoError(t, err)
	r.rt, err = q3active.New(q3active.Config{DB: r.journalDB, Genesis: c.old})
	require.NoError(t, err)
	require.NoError(t, trust.BindSigningAuthority(r.rt))
	params := *NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	params.BlockRate, params.LocalTimeout = 60*time.Millisecond, time.Second
	// this root's own evidence of the committed activation, as the root node wires it
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
		link, head, candidate, err := r.cm.Q3ActivationEvidence(epoch)
		if err != nil {
			return q3active.Bundle{}, err
		}
		return r.rt.BundleFor(link, head, candidate)
	}
	link := &leaderNet{skewedConn: c.net.connect(r.node.PeerConf.ID), c: c, signer: r.node.Signer}
	r.cm, err = NewConsensusManager(r.node.PeerConf.ID, trust, r.orch, link, r.node.Signer, r.db, obs, storage.GenesisPins{}, WithConsensusParams(params),
		WithRecoveryProfile2(history), WithQ3(r.rt), WithEpochSwitch(&Q3EpochSwitch{Runtime: r.rt, Bundle: own}))
	if err != nil {
		return err
	}
	require.NoError(t, r.rt.Attach(q3active.Participants{Root: r.cm, Safety: r.cm.safety, Shard: r.rt.Trust(nil), Authority: r.rt.Trust(nil)}))
	return r.rt.Recover(context.Background())
}

func (c *rulesCluster) run() {
	for _, r := range c.roots {
		ctx, cancel := context.WithCancel(context.Background())
		var wg sync.WaitGroup
		wg.Add(2)
		cm := r.cm
		go func() { defer wg.Done(); _ = cm.Run(ctx) }()
		go func() { // nobody consumes the certificates otherwise
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case <-cm.certResultCh:
				}
			}
		}()
		r.stop = func() { cancel(); wg.Wait() }
	}
}

func (c *rulesCluster) stop() {
	for _, r := range c.roots {
		if r.stop != nil {
			r.stop()
			r.stop = nil
		}
	}
}

// restart stops every root and starts it again from its stores.
func (c *rulesCluster) restart() {
	c.stop()
	for _, r := range c.roots {
		c.open(r)
	}
	c.run()
}

// head is a root's committed block and control state.
func (r *rulesRoot) head() (epoch, round uint64, control handoffstate.ControlState) {
	state, err := r.cm.blockStore().GetState()
	if err != nil || state.CommittedHead == nil || state.CommittedHead.Block == nil || state.CommittedHead.Control == nil {
		return 0, 0, handoffstate.ControlState{}
	}
	return state.CommittedHead.Block.Epoch, state.CommittedHead.Block.Round, *state.CommittedHead.Control
}

func (c *rulesCluster) all(within time.Duration, what string, cond func(*rulesRoot) bool) {
	c.t.Helper()
	require.Eventually(c.t, func() bool {
		for _, r := range c.roots {
			if !cond(r) {
				return false
			}
		}
		return true
	}, within, 20*time.Millisecond, what)
}

func (c *rulesCluster) awaitPhase(phase string) {
	c.t.Helper()
	c.all(30*time.Second, "every root commits the phase "+phase, func(r *rulesRoot) bool {
		_, _, control := r.head()
		return control.Phase == phase
	})
}

// commits reports whether every root commits more than n further blocks of the epoch within the time.
func (c *rulesCluster) commits(epoch, n uint64, within time.Duration) bool {
	from := make([]uint64, len(c.roots))
	for i, r := range c.roots {
		_, from[i], _ = r.head()
	}
	for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		done := true
		for i, r := range c.roots {
			e, round, _ := r.head()
			done = done && e == epoch && round > from[i] && round-from[i] > n
		}
		if done {
			return true
		}
	}
	return false
}

// plan derives the successor (the same four keys, weights 6,1,1,1) on the first root, lets the caller change its body, and has every
// successor member sign its readiness for exactly that body.
func (c *rulesCluster) plan(change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	t := c.t
	t.Helper()
	next := *c.old
	next.Epoch, next.RootNodes = 2, nil
	for i, n := range c.old.RootNodes {
		stake := uint64(1)
		if i == 0 {
			stake = 6
		}
		next.RootNodes = append(next.RootNodes, &types.NodeInfo{NodeID: n.NodeID, SigKey: n.SigKey, Stake: stake})
	}
	state, err := c.roots[0].cm.blockStore().GetState()
	require.NoError(t, err)
	cand, err := c.roots[0].cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	if change != nil {
		change(&cand.Body)
	}
	var receipts []q3format.Receipt
	for _, m := range cand.Body.Members {
		for _, r := range c.roots {
			if r.node.PeerConf.ID.String() == m.NodeID {
				receipt, err := q3format.SignReceipt(q3format.ContextFor(cand.Body, cand.Attempt, cand.Candidate), m.NodeID, r.node.Signer)
				require.NoError(t, err)
				receipts = append(receipts, receipt)
			}
		}
	}
	raw, err := q3format.EncodeReceipts(receipts)
	require.NoError(t, err)
	return abdrc.HandoffApprovalMsg{Body: cand.Body.Encode(), Candidate: bytes.Clone(cand.Candidate[:]), ActivationRound: cand.ActivationRound,
		Attempt: cand.Attempt, Receipts: raw}
}

// handoff is the operators' part of the epoch change: every root accepts the plan, and endorses it once its Prepare is committed. It
// returns the first error of an honest root.
func (c *rulesCluster) handoff(plan abdrc.HandoffApprovalMsg) error {
	for _, r := range c.roots {
		if err := r.cm.AcceptHandoffIntent(plan); err != nil {
			return err
		}
	}
	c.awaitPhase("prepared")
	for _, r := range c.roots {
		if err := r.cm.EndorseHandoff(context.Background(), plan); err != nil {
			return err
		}
	}
	return nil
}

func (c *rulesCluster) abortTarget(plan abdrc.HandoffApprovalMsg) abdrc.HandoffAbortTarget {
	_, _, control := c.roots[0].head()
	record, err := storage.DecodeOrderedHandoffRecord(control.RecordBytes)
	require.NoError(c.t, err)
	return abdrc.HandoffAbortTarget{Network: 5, OldEpoch: 1, PredecessorBodyID: record.PredecessorBodyID, Attempt: plan.Attempt, NextBodyID: record.NextBodyID}
}

// planV2 is the operators' plan of a version 2 successor body: the same four keys, unit weights.
func (c *rulesCluster) planV2() abdrc.HandoffApprovalMsg {
	next := *c.old
	next.Epoch = 2
	state, err := c.roots[0].cm.blockStore().GetState()
	require.NoError(c.t, err)
	plan, err := c.roots[0].cm.buildHandoffPlanFromState(&next, state, nil)
	require.NoError(c.t, err)
	return plan
}

// The control case: the epoch change with no fault.
func TestLiveEpochChange(t *testing.T) {
	c := newRulesCluster(t)
	c.run()
	require.NoError(t, c.handoff(c.plan(nil)))
	c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second))
}

func activationFault(kind string, activation uint64) *leaderFault {
	return &leaderFault{kind: kind, change: func(r *handoffstate.OrderedHandoffRecord) { r.ActivationRound = activation }}
}

// Today one faulty leader can stop the chain for good. The activation round of the Commit has only a lower bound, and so has the Prepare's,
// which the Freeze repeats and the Commit inherits. Every honest root commits the epoch change, no root can install an epoch that starts at
// the last round, an Abort is no longer possible, and a restarted root does not start.
func TestLiveOneLeaderStopsTheChainWithTheActivationRound(t *testing.T) {
	for _, kind := range []string{"prepare", "commit"} {
		t.Run(kind, func(t *testing.T) {
			c := newRulesCluster(t)
			fault := activationFault(kind, ^uint64(0))
			c.fault.Store(fault)
			c.run()
			plan := c.plan(nil)
			require.NoError(t, c.handoff(plan), "every honest root endorses")
			c.all(30*time.Second, "every root's switch fails", func(r *rulesRoot) bool { return r.cm.SwitchState().Phase == SwitchFaulted })
			t.Logf("one faulty proposal, round %d: %s", fault.round.Load(), c.roots[0].cm.SwitchState().Err)
			require.False(t, c.commits(1, 0, 3*time.Second), "the old epoch is over")
			require.False(t, c.commits(2, 0, 3*time.Second), "the new one does not start")
			for _, r := range c.roots {
				_, err := r.cm.SubmitHandoffAbort(context.Background(), c.abortTarget(plan))
				require.Error(t, err, "no Abort")
			}
			c.stop()
			for _, r := range c.roots {
				err := c.tryOpen(r)
				require.Error(t, err, "a restarted root does not start")
				t.Log("restart:", err)
			}
		})
	}
}

// A little below the last round the new epoch starts, and the chain ends when the rounds run out.
func TestLiveOneLeaderLeavesTheNextEpochTwentyRounds(t *testing.T) {
	c := newRulesCluster(t)
	c.fault.Store(activationFault("commit", ^uint64(0)-20))
	c.run()
	require.NoError(t, c.handoff(c.plan(nil)))
	c.all(30*time.Second, "the new epoch commits blocks", func(r *rulesRoot) bool {
		epoch, round, _ := r.head()
		return epoch == 2 && round > ^uint64(0)-18
	})
	for c.commits(2, 0, 4*time.Second) {
	}
	_, round, _ := c.roots[0].head()
	t.Logf("the last committed round is 2^64-%d", ^uint64(0)-round+1)
	require.Greater(t, round, ^uint64(0)-20)
}

// Today a successor body with another protocol tuple than the chain's, or a version 2 body, is endorsed by honest roots and committed. The
// verified history of no root installs it, so the old epoch goes on with empty blocks, before and after a restart, and an Abort is too late.
// It takes more than one faulty leader: the old quorum endorses the body, and every successor member signs its readiness for a version 3 one.
func TestLiveACommittedBodyNoRootInstalls(t *testing.T) {
	for name, plan := range map[string]func(*rulesCluster) abdrc.HandoffApprovalMsg{
		"revision": func(c *rulesCluster) abdrc.HandoffApprovalMsg {
			return c.plan(func(b *q3format.BodyV3) { b.Config = q3format.Q3ConfigUTB(b.Network, b.Config.Genesis) })
		},
		"genesis": func(c *rulesCluster) abdrc.HandoffApprovalMsg {
			return c.plan(func(b *q3format.BodyV3) { b.Config = q3format.Q3Config(b.Network, [32]byte{9}) })
		},
		"version 2 body": (*rulesCluster).planV2,
	} {
		t.Run(name, func(t *testing.T) {
			c := newRulesCluster(t)
			c.run()
			msg := plan(c)
			require.NoError(t, c.handoff(msg), "every honest root accepts and endorses the plan")
			c.awaitPhase("committed")
			stuck := func(when string) {
				require.True(t, c.commits(1, 20, 20*time.Second), when+": the old epoch makes empty blocks")
				for _, r := range c.roots {
					epoch, _, control := r.head()
					require.EqualValues(t, 1, epoch, when)
					require.Equal(t, "committed", control.Phase, when)
					require.EqualValues(t, 1, r.cm.InstalledRootEpoch(), when)
					t.Log(when, "switch declined:", r.cm.SwitchState().DeclinedReason)
					status, err := r.cm.HandoffAbortStatus(c.abortTarget(msg))
					require.NoError(t, err)
					require.Equal(t, "too_late", status.State, when)
				}
				link, head, candidate, err := c.roots[0].cm.Q3ActivationEvidence(2)
				if err == nil {
					_, err = c.roots[0].rt.BundleFor(link, head, candidate)
				}
				require.Error(t, err, when)
				t.Log(when, "install:", err)
			}
			stuck("before a restart")
			c.restart()
			stuck("after a restart")
		})
	}
}
