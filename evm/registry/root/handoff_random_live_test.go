package vrroot

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"maps"
	"math/rand/v2"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	trustactivation "github.com/unicitynetwork/bft-core/core/trustbase/activation"
	trusthistory "github.com/unicitynetwork/bft-core/core/trustbase/history"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	posclosure "github.com/unicitynetwork/bft-core/evm/pos/closure"
	poshistory "github.com/unicitynetwork/bft-core/evm/pos/history"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The randomized switch: a whole committee of live roots orders and installs the handoff of a registry result while messages are delayed and lost,
// a leader near the handoff is silent or shows its proposal to a few roots only, and roots stop and start again. When the faults end, every root
// must have installed the same successor with the same record, nobody may have signed the entry of another one, and the new epoch must commit blocks.
//
// HANDOFF_RANDOM_SEEDS is the number of seeds for each committee size (2 by default), HANDOFF_RANDOM_SEED runs a single one.
func TestRandomizedRegistryHandoff(t *testing.T) {
	number := func(name string, or uint64) uint64 {
		if s := os.Getenv(name); s != "" {
			v, err := strconv.ParseUint(s, 10, 64)
			require.NoError(t, err)
			return v
		}
		return or
	}
	first, last := uint64(1), number("HANDOFF_RANDOM_SEEDS", 2)
	if s := number("HANDOFF_RANDOM_SEED", 0); s != 0 {
		first, last = s, s
	}
	for _, n := range []int{7, 16} {
		for seed := first; seed <= last; seed++ {
			t.Run(fmt.Sprintf("%d members seed %d", n, seed), func(t *testing.T) {
				t.Parallel()
				defer func() {
					if t.Failed() {
						t.Logf("run it again with HANDOFF_RANDOM_SEED=%d", seed)
					}
				}()
				runRandomHandoff(t, n, seed)
			})
		}
	}
}

// randomRoot is a root whose storage outlives its process.
type randomRoot struct {
	checkpointVRRoot
	signer    abcrypto.Signer
	trustDB   *memorydb.MemoryDB
	historyDB *memorydb.MemoryDB
	runtimeDB *memorydb.MemoryDB
	entriesDB *memorydb.MemoryDB
	mu        sync.Mutex // guards the process, which the other roots ask for the activation
	started   bool
}

// authoredConn names the sender of the messages that carry their author, as the real transport does for every message.
type authoredConn struct{ *liveConn }

func (authoredConn) TrackOrigins() {}

func (authoredConn) TakeOrigin(msg any) (peer.ID, uint64, bool) {
	var author string
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		author = m.Block.Author
	case *abdrc.VoteMsg:
		author = m.Author
	case *abdrc.TimeoutMsg:
		author = m.Author
	default:
		return "", 0, false
	}
	id, err := peer.Decode(author)
	return id, 1 << 10, err == nil
}

// randomChain is what its roots have in common: the network, and the EVM state that publishes the registry's result with its proof.
type randomChain struct {
	*vrhandofffix.Fixture
	net       *liveNet
	roots     []*randomRoot
	genesis   *types.RootTrustBaseV1
	pins      vrstate.Pins
	stateRoot [32]byte
	witness   []byte
	published uint64
	shard     types.PartitionShardID
	plan      vrschedule.PreparePlan
}

// scaledRegistryFixture has n seated members. The elected committee is the same, with a new EVM key of the last one.
func scaledRegistryFixture(t *testing.T, n int) *vrhandofffix.Fixture {
	f := vrhandofffix.New(t)
	f.Members = map[uint64]vrhandofffix.Member{}
	for i := uint64(1); i <= uint64(n); i++ {
		f.Members[i] = vrhandofffix.NewMember(t, byte(i), byte(100+i))
	}
	f.K = nil
	var infos []*types.NodeInfo
	for i := uint64(1); i <= uint64(n); i++ {
		f.K = append(f.K, f.Identity(i))
		infos = append(infos, &types.NodeInfo{NodeID: f.Members[i].EVM, SigKey: f.Members[i].EK.Pub, Stake: 1})
	}
	installed := *f.RC.Installed
	installed.Validators, installed.PartitionParams = infos, maps.Clone(f.RC.Installed.PartitionParams)
	digest, err := assignment.IdentitiesDigest(f.K)
	require.NoError(t, err)
	base, err := assignment.AssignmentHash(&installed, digest)
	require.NoError(t, err)
	shard := types.PartitionShardID{PartitionID: vrhandofffix.EVMPart, ShardID: types.ShardID{}.Key()}
	f.RC.Installed, f.RC.Lifecycle.Incumbent, f.RC.Lifecycle.IncumbentAssignment = &installed, f.K, base
	f.RC.Fold = rootregistry.FoldContext{Network: vrhandofffix.Network, SuccessorRootEpoch: 2,
		Installed:    map[types.PartitionShardID]*types.PartitionDescriptionRecord{shard: &installed},
		EVMPartition: vrhandofffix.EVMPart, ControlPartition: handoffstate.D4ControlPartition}.Input()

	last := uint64(n)
	seat, spare := f.Members[last], vrhandofffix.NewMember(t, byte(n+1), byte(101+n))
	seat.EK, seat.EVM = spare.EK, spare.EVM
	f.Members[last] = seat
	f.J = append([]assignment.Identity(nil), f.K...)
	f.J[n-1] = f.Identity(last)
	f.J[n-1].Generation++
	f.Out = f.Output(f.J, nil)
	f.Out.State.Limits = vrschema.CommitteeLimits{NMin: 4, NTarget: uint32(n), NMax: 16}
	f.Src.OutputCommit, f.Src.CertRootRound = bytes.Clone(f.Out.State.Output.OutputCommit[:]), 5
	return f
}

func runRandomHandoff(t *testing.T, n int, seed uint64) {
	random := rand.New(rand.NewPCG(seed, uint64(n)))
	faulty := (n - 1) / 3
	f := scaledRegistryFixture(t, n)
	f.RC.Installed.T2Timeout = time.Hour
	if random.IntN(2) == 0 {
		f.RC.Installed.T2Timeout = time.Second // the last certificate of the EVM shard is repeated again and again
	}
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	world := vrhandofffix.OutputWorld(t, pins, f.Out.State, 500)
	witness, _, err := vrstate.BuildOutputWitness(t.Context(), world, pins, f.R)
	require.NoError(t, err)
	c := &randomChain{Fixture: f, net: &liveNet{}, pins: pins, stateRoot: world.Root(), witness: witness, published: types.NewTimestamp(),
		shard: types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}}
	var intents *vrschedule.Intents
	for i, k := range f.K {
		data := f.RootWithProtocol(world.Root(), c.published, q3format.Q3ConfigDerived)
		if i == 0 {
			c.genesis = data.Trust
		}
		id, err := peer.Decode(k.RootNodeID)
		require.NoError(t, err)
		r := &randomRoot{checkpointVRRoot: checkpointVRRoot{id: id, db: data.DB, orch: data.Orchestration, pins: data.Pins},
			signer: f.ByStaking(k.StakingID).RK.Signer, trustDB: memorydb.New(), historyDB: memorydb.New(), runtimeDB: memorydb.New(), entriesDB: memorydb.New()}
		c.roots = append(c.roots, r)
		intents = c.open(t, r)
	}
	roots := c.roots

	// the complete certificate of the successor
	parent, err := roots[0].cm.VRStore().Block(10)
	require.NoError(t, err)
	query, on, err := roots[0].cm.VRStore().VRQueryAt(parent)
	require.NoError(t, err)
	require.True(t, on)
	d, ok, err := intents.Derive(query)
	require.NoError(t, err)
	require.True(t, ok)
	f.BC = d.Body
	certificate, _, _ := f.Certificate(d.Intent, f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent)))
	keys, _ := f.Incumbents()
	c.plan, err = vrschedule.VerifyPlan(d, keys, 0, certificate)
	require.NoError(t, err)

	faults := newHandoffFaults(random, seed, n)
	c.net.filter, c.net.delay = faults.drop, faults.delay
	t.Logf("faults: %s, repeated EVM certificates %t", faults, f.RC.Installed.T2Timeout == time.Second)
	for _, r := range roots {
		r.run(t, c.net)
	}
	// roots that stop and start again, at most as many as may fail at a time
	var restarts sync.WaitGroup
	for _, i := range random.Perm(n)[:random.IntN(faulty+1)] {
		afterOrder, wait, down := random.IntN(3) > 0, time.Duration(random.IntN(1500))*time.Millisecond, time.Duration(random.IntN(1500))*time.Millisecond
		t.Logf("root %d stops %s after the %s, for %s", i, wait, map[bool]string{true: "handoff is proposed", false: "start"}[afterOrder], down)
		restarts.Go(func() {
			if afterOrder {
				select {
				case <-faults.ordered:
				case <-time.After(20 * time.Second):
				}
			}
			time.Sleep(wait)
			roots[i].stop()
			time.Sleep(down)
			c.open(t, roots[i])
			roots[i].run(t, c.net)
		})
	}
	restarts.Wait()
	select {
	case <-faults.ordered:
		time.Sleep(2 * time.Second)
	case <-time.After(20 * time.Second):
	}
	faults.end()

	defer func() {
		if t.Failed() {
			for i, r := range roots {
				epoch, round, control := r.head()
				t.Logf("root %d (%s): installed epoch %d, committed round %d of epoch %d, handoff %s", i, r.id, r.cm.InstalledRootEpoch(), round, epoch, control.Phase)
			}
		}
	}()
	var record []byte
	switched := func() bool {
		for _, r := range roots {
			epoch, round, _ := r.head()
			b, ok, err := r.rt.StagedBundleAt(t.Context(), 2)
			if err != nil || !ok || epoch != 2 || r.cm.InstalledRootEpoch() != 2 {
				return false
			}
			if final, err := storage.DecodeOrderedHandoffRecord(b.Snapshot.Control.RecordBytes); err != nil || round < final.ActivationRound+5 {
				return false
			}
		}
		return true
	}
	// A loaded machine makes rounds of seconds: only a chain that stands still, or that goes on without switching, has failed.
	var top uint64
	for start, moved := time.Now(), time.Now(); !switched(); time.Sleep(20 * time.Millisecond) {
		for _, r := range roots {
			if _, round, _ := r.head(); round > top {
				top, moved = round, time.Now()
			}
		}
		require.Less(t, time.Since(moved), 90*time.Second, "no root commits a block and not every root is in the new epoch")
		require.Less(t, time.Since(start), 10*time.Minute, "the roots commit blocks and not every root is in the new epoch")
	}
	var entry [32]byte
	for i, r := range roots {
		b, _, err := r.rt.StagedBundleAt(t.Context(), 2)
		require.NoError(t, err)
		if i == 0 {
			record = b.Snapshot.Control.RecordBytes
		}
		require.Equal(t, record, []byte(b.Snapshot.Control.RecordBytes), "root %d installed another record", i)
		if e, err := r.utb.Entry(2); err == nil {
			id, err := e.EntryID()
			require.NoError(t, err)
			require.True(t, entry == [32]byte{} || entry == id, "root %d holds another entry", i)
			entry = id
		}
	}
	final, err := storage.DecodeOrderedHandoffRecord(record)
	require.NoError(t, err)
	require.Equal(t, "commit", final.Kind)
	require.NotEqual(t, [32]byte{}, entry)
	faults.mu.Lock()
	defer faults.mu.Unlock()
	require.NotEmpty(t, faults.entries)
	for id := range faults.entries {
		require.Equal(t, entry, id, "an entry of another record was signed")
	}
	t.Logf("%d proposals of a handoff, record of round %d, activation at %d", len(faults.proposals), final.OrderedRound, final.ActivationRound)
}

// open starts the process of a root over its storage.
func (c *randomChain) open(t *testing.T, r *randomRoot) *vrschedule.Intents {
	t.Helper()
	obs := testobservability.Default(t)
	tb, err := tbstore.NewTrustBaseStore(r.trustDB, obs.Logger())
	require.NoError(t, err)
	if !r.started {
		require.NoError(t, tb.Store(c.genesis))
	}
	history, err := trusthistory.Open(t.Context(), r.historyDB, c.genesis, sha256.Sum256([]byte("random-handoff")), trustactivation.Verifier{})
	require.NoError(t, err)
	protocol, err := q3format.ConfigOf(c.genesis, q3format.Q3ConfigDerived)
	require.NoError(t, err)
	rt, err := q3active.New(q3active.Config{DB: r.runtimeDB, Genesis: c.genesis, Protocol: protocol})
	require.NoError(t, err)
	require.NoError(t, tb.BindSigningAuthority(rt))
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(c.genesis))
	require.NoError(t, err)
	id, err := entry.EntryID()
	require.NoError(t, err)
	entries, err := utbstore.Open(r.entriesDB, entry, id)
	require.NoError(t, err)
	params := *consensus.NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	params.BlockRate, params.LocalTimeout = 40*time.Millisecond, 2*time.Second
	change := &consensus.Q3EpochSwitch{Runtime: rt, Bundle: r.activation, Fetch: func(ctx context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error) {
		for _, other := range c.roots {
			if other.id == from && len(c.net.running("", from)) != 0 {
				return other.activation(ctx, epoch)
			}
		}
		return q3active.Bundle{}, consensus.ErrNoOwnActivation
	}}
	cm, err := consensus.NewConsensusManager(r.id, tb, r.orch, authoredConn{c.net.connect(r.id)}, r.signer, r.db, obs, r.pins, consensus.WithConsensusParams(params),
		consensus.WithRecoveryProfile2(history), consensus.WithQ3(rt), consensus.WithEpochSwitch(change), consensus.WithUTBStore(entries),
		consensus.WithWitnessFetcher(c.net.witness))
	require.NoError(t, err)
	r.mu.Lock()
	r.tb, r.rt, r.cm, r.utb, r.started = tb, rt, cm, entries, true
	r.mu.Unlock()
	require.NoError(t, rt.Attach(q3active.Participants{Root: cm, Safety: cm.SafetyModule(), Shard: rt.Trust(nil), Authority: rt.Trust(nil)}))
	require.NoError(t, rt.Recover(t.Context()))
	requests, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: cm, HashAlg: crypto.SHA256, Network: uint64(c.genesis.NetworkID),
		Version: 1, Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return r.orch.ShardConfigByEpoch(p, s, 0)
		}})
	require.NoError(t, err)
	cm.SetSuccessorRequestHistory(requests)
	cm.SetRecordFetcher(checkpointVRRecords{net: c.net, self: r.id})

	sources, err := vrschedule.NewSources("")
	require.NoError(t, err)
	_, err = sources.Record(vrschedule.SourceEntry{Source: c.Src, CertUCTime: c.published})
	require.NoError(t, err)
	outputs, output := vrschedule.NewOutputs(), c.Out
	outputs.Put(c.stateRoot, &output)
	services := c.Services(c.pins, cm.VRStore())
	services.Deployment = storage.PosDeployment{RootNetwork: c.Dep.RootNetwork,
		Deployment: assignment.Deployment{NetworkWord: c.Dep.NetworkWord, ChainID: c.Dep.ChainID, Custody: c.Dep.Registry}}
	closures := posclosure.New(posclosure.History{Partition: c.shard.PartitionID, Shard: c.RC.Installed.ShardID, TrustBases: tb,
		Orchestration: poshistory.OrchestrationHistory{Orchestration: r.orch}})
	services.Authority, services.Proposer = closures, posclosure.Proposer{Source: cm, Authority: closures, Deployment: services.Deployment, Registry: true}
	intents := &vrschedule.Intents{Deployment: c.Dep, Pins: c.pins, Config: rt.ProtocolConfig, Sources: sources, Outputs: outputs}
	services.Registry.Intents = intents
	cm.SetPosServices(services)
	require.NoError(t, cm.EnableVRHandoff(&handoffview.LeaderState{}, func(round uint64, parent *storage.ExecutedBlock, qc *rctypes.QuorumCert) ([][]byte, error) {
		if round != qc.GetRound()+1 {
			return nil, nil // as the registry's leader: an ordinary block after a timeout
		}
		step, err := vrschedule.LeaderRecords(c.plan, parent, round, c.shard, func(_, _ [32]byte) ([]byte, error) { return c.witness, nil },
			cm.VRStore().PrepareFreezeWindow, crypto.SHA256)
		return step.Records, err
	}))
	return intents
}

// activation is the root's evidence of the switch into an epoch: what it staged, or what it committed.
func (r *randomRoot) activation(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
	r.mu.Lock()
	rt, cm := r.rt, r.cm
	r.mu.Unlock()
	if b, ok, err := rt.StagedBundleAt(ctx, epoch); err == nil && ok {
		return b, nil
	}
	link, head, candidate, err := cm.Q3ActivationEvidence(epoch)
	if err != nil {
		return q3active.Bundle{}, err
	}
	return rt.BundleFor(link, head, candidate)
}

// handoffFaults decides the fate of every message from the seed, the message's round and its two ends.
type handoffFaults struct {
	seed      uint64
	n         int
	loss      float64
	maxDelay  time.Duration
	leader    string // what the leader of a round near the handoff does
	offset    uint64 // which round after the first proposal of a handoff
	shown     float64
	ordered   chan struct{}
	mu        sync.Mutex
	proposals map[uint64]bool
	first     uint64
	entries   map[[32]byte]bool
	over      bool
}

func newHandoffFaults(random *rand.Rand, seed uint64, n int) *handoffFaults {
	return &handoffFaults{seed: seed, n: n, loss: random.Float64() * 0.05, maxDelay: time.Duration(1+random.IntN(80)) * time.Millisecond,
		leader: []string{"honest", "silent", "hiding"}[random.IntN(3)], offset: random.Uint64N(4), shown: 0.1 + 0.6*random.Float64(),
		ordered: make(chan struct{}), proposals: map[uint64]bool{}, entries: map[[32]byte]bool{}}
}

func (h *handoffFaults) String() string {
	return fmt.Sprintf("loss %.1f%%, delay up to %s, %s leader %d rounds after the first handoff (shows its block to %.0f%%)", 100*h.loss, h.maxDelay,
		h.leader, h.offset, 100*h.shown)
}

func (h *handoffFaults) end() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.over = true
}

// roll is a number of [0, 1) fixed by the seed and the message.
func (h *handoffFaults) roll(what string, from, to peer.ID, msg any) float64 {
	hash := fnv.New64a()
	_ = binary.Write(hash, binary.BigEndian, []uint64{h.seed, uint64(h.n), messageRound(msg)})
	fmt.Fprintf(hash, "%s/%T/%s/%s", what, msg, from, to)
	return float64(rand.New(rand.NewPCG(hash.Sum64(), h.seed)).Uint64()>>11) / (1 << 53)
}

func messageRound(msg any) uint64 {
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		return m.Block.Round
	case *abdrc.VoteMsg:
		return m.VoteInfo.RoundNumber
	case *abdrc.TimeoutMsg:
		return m.Timeout.Round
	}
	return uint64(time.Now().UnixNano()) // a request that is repeated has another fate the next time
}

func (h *handoffFaults) drop(from, to peer.ID, msg any) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v, ok := msg.(*abdrc.VoteMsg); ok && v.UTB != nil {
		h.entries[v.UTB.EntryID()] = true
	}
	p, proposal := msg.(*abdrc.ProposalMsg)
	if proposal && p.Block.Payload != nil && len(p.Block.Payload.HandoffRecords) != 0 && !h.proposals[p.Block.Round] {
		h.proposals[p.Block.Round] = true
		if h.first == 0 {
			h.first = p.Block.Round
			close(h.ordered)
		}
	}
	if h.over || from == to {
		return false
	}
	if proposal && h.first != 0 && p.Block.Round == h.first+h.offset {
		if h.leader == "silent" || h.leader == "hiding" && h.roll("show", from, to, msg) >= h.shown {
			return true
		}
	}
	return h.roll("loss", from, to, msg) < h.loss
}

func (h *handoffFaults) delay(from, to peer.ID, msg any) time.Duration {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.over || from == to {
		return 0
	}
	return time.Duration(h.roll("delay", from, to, msg) * float64(h.maxDelay))
}
