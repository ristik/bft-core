package vrroot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/evm/pos/closure"
	"github.com/unicitynetwork/bft-core/evm/pos/history"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// liveNet delivers every message to its receivers in order, and drops one to a root that does not run.
type liveNet struct {
	mu    sync.Mutex
	boxes map[peer.ID]chan any
}

type liveConn struct {
	net *liveNet
	in  chan any
}

func (n *liveNet) connect(id peer.ID) *liveConn {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.boxes == nil {
		n.boxes = map[peer.ID]chan any{}
	}
	n.boxes[id] = make(chan any, 1<<14)
	return &liveConn{net: n, in: n.boxes[id]}
}

func (c *liveConn) ReceivedChannel() <-chan any { return c.in }

func (c *liveConn) Send(_ context.Context, msg any, to ...peer.ID) error {
	c.net.mu.Lock()
	defer c.net.mu.Unlock()
	for _, id := range to {
		select {
		case c.net.boxes[id] <- msg:
		default:
		}
	}
	return nil
}

// registryRoots are the four live roots of K in registry mode. The registry's published output keeps the same four validators, and validator
// 4, who is seated, has staged a new binding.
type registryRoots struct {
	*vrhandofffix.Fixture
	cms    []*consensus.ConsensusManager
	orchs  []consensus.Orchestration
	plan   vrschedule.PreparePlan
	shard  types.PartitionShardID
	staged vrhandofffix.Member
}

func newRegistryRoots(t *testing.T, change func(*vrhandofffix.Member)) *registryRoots {
	t.Helper()
	f := vrhandofffix.New(t)
	f.RC.Installed.T2Timeout = time.Hour // no certificate of the EVM shard is repeated during the test
	r := &registryRoots{Fixture: f, staged: vrhandofffix.NewMember(t, 14, 34), shard: types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID,
		ShardID: f.RC.Installed.ShardID.Key()}}
	if change != nil {
		change(&r.staged)
	}
	seated := f.Members[4]
	f.Members[4] = r.staged
	rebound := f.Identity(4)
	rebound.Generation = 2
	f.Members[4] = seated
	f.J = []assignment.Identity{f.K[0], f.K[1], f.K[2], rebound}
	f.Out = f.Output(f.J, nil)
	f.Src.OutputCommit, f.Src.CertRootRound = bytes.Clone(f.Out.State.Output.OutputCommit[:]), 5

	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	world := vrhandofffix.OutputWorld(t, pins, f.Out.State, 500)
	witness, _, err := vrstate.BuildOutputWitness(t.Context(), world, pins, f.R)
	require.NoError(t, err)
	now := types.NewTimestamp()
	net := &liveNet{}
	var first *vrschedule.Intents
	for _, id := range f.K {
		seed := f.Root(world.Root(), now, nil)
		self, err := peer.Decode(id.RootNodeID)
		require.NoError(t, err)
		obs := testobservability.Default(t)
		trust, err := trustbase.NewTrustBaseStore(memorydb.New(), obs.Logger())
		require.NoError(t, err)
		require.NoError(t, trust.Store(seed.Trust))
		history, err := trusthistorystore.Open(t.Context(), memorydb.New(), seed.Trust, sha256.Sum256([]byte("registry-live")), trustactivation.Verifier{})
		require.NoError(t, err)
		rt, err := q3active.New(q3active.Config{DB: memorydb.New(), Genesis: seed.Trust, MemberCeiling: assignment.B1MaxValidators})
		require.NoError(t, err)
		require.NoError(t, trust.BindSigningAuthority(rt))
		params := *consensus.NewConsensusParams()
		params.NetworkProfileVersion = storage.ProfileHandoff
		params.BlockRate, params.LocalTimeout = 60*time.Millisecond, time.Second
		var cm *consensus.ConsensusManager
		own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
			link, head, candidate, err := cm.Q3ActivationEvidence(epoch)
			if err != nil {
				return q3active.Bundle{}, err
			}
			return rt.BundleFor(link, head, candidate)
		}
		cm, err = consensus.NewConsensusManager(self, trust, seed.Orchestration, net.connect(self), f.ByStaking(id.StakingID).RK.Signer, seed.DB, obs, seed.Pins,
			consensus.WithConsensusParams(params), consensus.WithRecoveryProfile2(history), consensus.WithQ3(rt),
			consensus.WithEpochSwitch(&consensus.Q3EpochSwitch{Runtime: rt, Bundle: own}))
		require.NoError(t, err)

		sources, err := vrschedule.NewSources("")
		require.NoError(t, err)
		_, err = sources.Record(vrschedule.SourceEntry{Source: f.Src, CertUCTime: now})
		require.NoError(t, err)
		outputs, output := vrschedule.NewOutputs(), f.Out
		outputs.Put(world.Root(), &output)
		services := f.Services(pins, cm.VRStore())
		// the first block of an epoch closes the one before
		services.Deployment = storage.PosDeployment{RootNetwork: f.Dep.RootNetwork,
			Deployment: assignment.Deployment{NetworkWord: f.Dep.NetworkWord, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry}}
		closures := posclosure.New(posclosure.History{Partition: f.RC.Installed.PartitionID, Shard: f.RC.Installed.ShardID, TrustBases: trust,
			Orchestration: poshistory.OrchestrationHistory{Orchestration: seed.Orchestration}})
		services.Authority, services.Proposer = closures, posclosure.Proposer{Source: cm, Authority: closures, Deployment: services.Deployment, Registry: true}
		intents := &vrschedule.Intents{Deployment: f.Dep, Pins: pins, Config: rt.ProtocolConfig, Sources: sources, Outputs: outputs}
		services.Registry.Intents = intents
		cm.SetPosServices(services)
		require.NoError(t, cm.EnableVRHandoff(&handoffview.LeaderState{}, func(round uint64, parent *storage.ExecutedBlock, _ *rctypes.QuorumCert) ([][]byte, error) {
			step, err := vrschedule.LeaderRecords(r.plan, parent, round, r.shard, func(_, _ [32]byte) ([]byte, error) { return witness, nil }, crypto.SHA256)
			return step.Records, err
		}))
		require.NoError(t, rt.Attach(q3active.Participants{Root: cm, Safety: cm.SafetyModule(), Shard: rt.Trust(nil), Authority: rt.Trust(nil)}))
		require.NoError(t, rt.Recover(t.Context()))
		if first == nil {
			first = intents
		}
		r.cms, r.orchs = append(r.cms, cm), append(r.orchs, seed.Orchestration)
	}
	r.certify(first)
	return r
}

// certify makes the complete certificate of the output's intent: the possession proofs and the readiness of every elected validator.
func (r *registryRoots) certify(intents *vrschedule.Intents) {
	t := r.T
	t.Helper()
	parent, err := r.cms[0].VRStore().Block(10)
	require.NoError(t, err)
	q, on, err := r.cms[0].VRStore().VRQueryAt(parent)
	require.NoError(t, err)
	require.True(t, on)
	d, ok, err := intents.Derive(q)
	require.NoError(t, err)
	require.True(t, ok, "the roots derive the intent of the published output")
	r.BC = d.Body
	seated := r.Members[4]
	r.Members[4] = r.staged
	pops := r.PoPs(d.Intent)
	r.Members[4] = seated
	assembly := r.Assembly(d.Intent, d.Digest, 0, pops)
	r.Members[4] = r.staged
	certificate, _, _ := r.Certificate(d.Intent, assembly)
	r.Members[4] = seated
	keys, _ := r.Incumbents()
	r.plan, err = vrschedule.VerifyPlan(d, keys, 0, certificate)
	require.NoError(t, err)
}

func (r *registryRoots) run() {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, cm := range r.cms {
		wg.Add(1)
		go func() { defer wg.Done(); _ = cm.Run(ctx) }()
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-cm.CertificationResult():
				}
			}
		}()
	}
	r.T.Cleanup(func() { cancel(); wg.Wait() })
}

func (r *registryRoots) head(i int) (epoch, round uint64, control handoffstate.ControlState) {
	state, err := r.cms[i].VRStore().GetState()
	if err != nil || state.CommittedHead == nil || state.CommittedHead.Block == nil || state.CommittedHead.Control == nil {
		return 0, 0, handoffstate.ControlState{}
	}
	return state.CommittedHead.Block.Epoch, state.CommittedHead.Block.Round, *state.CommittedHead.Control
}

func (r *registryRoots) all(what string, cond func(i int) bool) {
	r.T.Helper()
	require.Eventually(r.T, func() bool {
		for i := range r.cms {
			if !cond(i) {
				return false
			}
		}
		return true
	}, 40*time.Second, 20*time.Millisecond, what)
}

// A seated validator stages a new binding, and the epoch change that installs it completes.
func TestRegistryLiveEpochChange(t *testing.T) {
	r := newRegistryRoots(t, nil)
	r.run()
	conf := r.assignment()
	require.EqualValues(t, 1, conf.Epoch)
	peers, err := shardnode.NewActivePeers(peer.ID("self"), r.RC.Installed.Validators)
	require.NoError(t, err)
	require.NoError(t, peers.Install(conf.Epoch, conf.Validators))
}

// assignment waits until the seated roots commit ordinary blocks of epoch 2, and returns the EVM shard's configuration there.
func (r *registryRoots) assignment() *types.PartitionDescriptionRecord {
	r.all("every seated root commits blocks of epoch 2", func(i int) bool {
		epoch, round, control := r.head(i)
		return epoch == 2 && round > 46 && control.Phase != "committed" || i == 3
	})
	_, round, _ := r.head(0)
	confs, err := r.orchs[0].ShardConfigs(round)
	require.NoError(r.T, err)
	return confs[r.shard]
}

// One seated validator stages a binding whose root node ID no root can install. The roots commit the epoch change, no root installs it, and
// the chain stops for good.
func TestRegistryLiveOneRootNodeIDStopsTheChain(t *testing.T) {
	r := newRegistryRoots(t, func(m *vrhandofffix.Member) { m.Root = "n1" })
	r.run()
	r.all("every root commits the epoch change", func(i int) bool { _, _, c := r.head(i); return c.Phase == "committed" })
	r.all("the installation fails on every root", func(i int) bool {
		s := r.cms[i].SwitchState()
		return s.Phase == consensus.SwitchFaulted && strings.Contains(s.Err, "failed to parse peer ID")
	})
	stopped := make([]uint64, len(r.cms))
	for i := range r.cms {
		_, stopped[i], _ = r.head(i)
	}
	time.Sleep(10 * time.Second)
	for i, cm := range r.cms {
		_, round, _ := r.head(i)
		require.Equal(t, stopped[i], round, "no further block")
		require.EqualValues(t, 1, cm.InstalledRootEpoch())
	}
}

// The same with the EVM node ID: the roots enter epoch 2, but no shard node can install the new assignment.
func TestRegistryLiveOneEVMNodeIDStopsTheShard(t *testing.T) {
	r := newRegistryRoots(t, func(m *vrhandofffix.Member) { m.EVM = "n1" })
	r.run()
	conf := r.assignment()
	require.EqualValues(t, 1, conf.Epoch)
	peers, err := shardnode.NewActivePeers(peer.ID("self"), r.RC.Installed.Validators)
	require.NoError(t, err)
	require.ErrorIs(t, peers.Install(conf.Epoch, conf.Validators), shardnode.ErrActivePeersInvalid)
}
