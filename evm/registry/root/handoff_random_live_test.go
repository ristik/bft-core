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
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	handoffview "github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	trustactivation "github.com/unicitynetwork/bft-core/core/trustbase/activation"
	trusthistory "github.com/unicitynetwork/bft-core/core/trustbase/history"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	posclosure "github.com/unicitynetwork/bft-core/evm/pos/closure"
	poshistory "github.com/unicitynetwork/bft-core/evm/pos/history"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vradmit "github.com/unicitynetwork/bft-core/evm/registry/admit"
	vrhandoff "github.com/unicitynetwork/bft-core/evm/registry/handoff"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The randomized switch: a whole committee of live roots orders and installs the handoff of a registry result while the EVM shard goes on
// certifying blocks, in some runs as often as it can. Every root plans with its own coordinator. Messages are delayed and lost, and a leader near
// the handoff is silent, shows its proposal to a few roots only, orders the handoff in two different blocks of one round, or orders an invalid one.
// Some roots lack the certificate of the successor, some the source record of the result, and roots stop and start again. When the faults end,
// every root must have installed the same successor with the same record, which names the last certified EVM block; nobody may have signed the
// entry of another one, and the new epoch must commit blocks.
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
	unplanned bool // it is not given the certificate of the successor
	unsourced bool // it has no source record of the result
	lead      *Coordinator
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

// randomChain is what its roots have in common: the network, the EVM shard and the certificate of the successor.
type randomChain struct {
	*vrhandofffix.Fixture
	net         *liveNet
	roots       []*randomRoot
	genesis     *types.RootTrustBaseV1
	pins        vrstate.Pins
	evm         *randomEVM
	published   uint64
	shard       types.PartitionShardID
	certificate handoffview.ViewCertificate
	ready       chan struct{} // closed when the certificate is complete and faults may happen
	// the EVM keys of the committee in office; the last member is elected with another one
	incumbentEVM map[string]abcrypto.Signer
}

// randomEVM is the EVM shard. The registry's result stays published in all its states. It asks for the certification of its next block as soon as
// it has the certificate of the last one and has built the block.
type randomEVM struct {
	t      *testing.T
	output vradmit.OutputState
	pins   vrstate.Pins
	mu     sync.Mutex
	worlds []*evmstatetest.World
	byRoot map[[32]byte]int
	last   evmCertificate
	news   chan struct{}
	build  time.Duration
	// observe, if set, gets every certificate of every root
	observe func(*certification.CertificationResponse)
}

// evmCertificate is what the shard needs of its last certificate for the next request.
type evmCertificate struct {
	rootEpoch, rootRound, time uint64
	shardEpoch, shardRound     uint64 // of the next request
	state                      [32]byte
}

func evmBlockHash(n int) []byte {
	h := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("evm block"), uint64(n)))
	return h[:]
}

// world is the state after the n-th block.
func (e *randomEVM) world(n int) *evmstatetest.World {
	e.mu.Lock()
	defer e.mu.Unlock()
	for len(e.worlds) <= n {
		w := vrhandofffix.OutputWorld(e.t, e.pins, e.output, 500+uint64(len(e.worlds)))
		e.byRoot[w.Root()] = len(e.worlds)
		e.worlds = append(e.worlds, w)
	}
	return e.worlds[n]
}

func (e *randomEVM) at(root [32]byte) (*evmstatetest.World, int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	n, ok := e.byRoot[root]
	if !ok {
		return nil, 0, fmt.Errorf("no EVM state %x", root)
	}
	return e.worlds[n], n, nil
}

func (e *randomEVM) witness(ctx context.Context, _, root [32]byte, result vrword.Word) ([]byte, error) {
	w, _, err := e.at(root)
	if err != nil {
		return nil, err
	}
	raw, _, err := vrstate.BuildOutputWitness(ctx, w, e.pins, result)
	return raw, err
}

func (e *randomEVM) certified(cr *certification.CertificationResponse) {
	if e.observe != nil {
		e.observe(cr)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if seal := cr.UC.UnicitySeal; seal.RootChainRoundNumber > e.last.rootRound {
		e.last = evmCertificate{rootEpoch: seal.Epoch, rootRound: seal.RootChainRoundNumber, time: seal.Timestamp, shardEpoch: cr.Technical.Epoch,
			shardRound: cr.Technical.Round, state: [32]byte(cr.UC.InputRecord.Hash)}
		select {
		case e.news <- struct{}{}:
		default:
		}
	}
}

// runEVM is the shard in the old epoch.
func (c *randomChain) runEVM(ctx context.Context) {
	e := c.evm
	for {
		select {
		case <-ctx.Done():
			return
		case <-e.news:
			time.Sleep(e.build)
		case <-time.After(300 * time.Millisecond): // the request can be lost
		}
		e.mu.Lock()
		last := e.last
		e.mu.Unlock()
		if last.rootEpoch != 1 {
			continue
		}
		_, n, err := e.at(last.state)
		if err != nil {
			e.t.Error(err)
			return
		}
		root := e.world(n + 1).Root()
		var requests []*certification.BlockCertificationRequest
		for _, k := range c.K {
			r := &certification.BlockCertificationRequest{PartitionID: c.shard.PartitionID, ShardID: c.RC.Installed.ShardID, NodeID: k.EVMNodeID, InputRecord: &types.InputRecord{
				Version: 1, Epoch: last.shardEpoch, RoundNumber: last.shardRound, PreviousHash: last.state[:], Hash: root[:],
				BlockHash: evmBlockHash(n + 1), SummaryValue: []byte{}, Timestamp: last.time}}
			if err := r.Sign(c.incumbentEVM[string(k.StakingID)]); err != nil {
				e.t.Error(err)
				return
			}
			requests = append(requests, r)
		}
		for _, cm := range c.net.running("") {
			ask, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			_ = cm.RequestCertification(ask, consensus.IRChangeRequest{Partition: c.shard.PartitionID, Shard: c.RC.Installed.ShardID, Reason: consensus.Quorum, Requests: requests, RootEpoch: 1})
			cancel()
		}
	}
}

type randomReader struct{ c *randomChain }

func (r randomReader) OpenOutput(_ context.Context, _, root [32]byte) (*vrhandoff.Output, error) {
	if _, _, err := r.c.evm.at(root); err != nil {
		return nil, err
	}
	out := r.c.Out
	return &out, nil
}

// scaledRegistryFixture has n seated members. The elected committee is the same, with a new EVM key of the last one.
func scaledRegistryFixture(t *testing.T, n int) (*vrhandofffix.Fixture, map[string]abcrypto.Signer) {
	f := vrhandofffix.New(t)
	f.Members = map[uint64]vrhandofffix.Member{}
	for i := uint64(1); i <= uint64(n); i++ {
		f.Members[i] = vrhandofffix.NewMember(t, byte(i), byte(100+i))
	}
	f.K = nil
	evm := map[string]abcrypto.Signer{}
	var infos []*types.NodeInfo
	for i := uint64(1); i <= uint64(n); i++ {
		f.K = append(f.K, f.Identity(i))
		evm[string(vrhandofffix.StakingID(i))] = f.Members[i].EK.Signer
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
	return f, evm
}

// slower is by how much the round timeout and the limits of the randomized test grow. The race detector makes the trial execution of a
// handoff about twenty times slower, 4 s where a round has 2 s, and then no leader could ever get its handoff through.
var slower time.Duration = 1

func runRandomHandoff(t *testing.T, n int, seed uint64) {
	random := rand.New(rand.NewPCG(seed, uint64(n)))
	faulty := (n - 1) / 3
	f, incumbentEVM := scaledRegistryFixture(t, n)
	f.RC.Installed.T2Timeout = time.Hour
	if random.IntN(2) == 0 {
		f.RC.Installed.T2Timeout = time.Second // the last certificate of the EVM shard is repeated again and again
	}
	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	f.Src.EVMBlockHash = evmBlockHash(0)
	evm := &randomEVM{t: t, output: f.Out.State, pins: pins, byRoot: map[[32]byte]int{}, news: make(chan struct{}, 1)}
	if random.IntN(2) == 0 {
		evm.build = time.Duration(random.IntN(300)) * time.Millisecond
	}
	world := evm.world(0)
	published := types.NewTimestamp()
	evm.last = evmCertificate{rootEpoch: 1, rootRound: 10, time: published, shardRound: 2, state: world.Root()}
	c := &randomChain{Fixture: f, net: &liveNet{}, pins: pins, evm: evm, published: published, incumbentEVM: incumbentEVM, ready: make(chan struct{}),
		shard: types.PartitionShardID{PartitionID: f.RC.Installed.PartitionID, ShardID: f.RC.Installed.ShardID.Key()}}
	weak := random.Perm(n)
	unplanned, unsourced := random.IntN(faulty+1), random.IntN(faulty+1)
	var intents *vrschedule.Intents
	for i, k := range f.K {
		data := f.RootWithProtocol(world.Root(), c.published, q3format.Q3ConfigDerived)
		if i == 0 {
			c.genesis = data.Trust
		}
		id, err := peer.Decode(k.RootNodeID)
		require.NoError(t, err)
		r := &randomRoot{checkpointVRRoot: checkpointVRRoot{id: id, db: data.DB, orch: data.Orchestration, pins: data.Pins},
			unplanned: slices.Contains(weak[:unplanned], i), unsourced: slices.Contains(weak[n-unsourced:], i),
			signer: f.ByStaking(k.StakingID).RK.Signer, trustDB: memorydb.New(), historyDB: memorydb.New(), runtimeDB: memorydb.New(), entriesDB: memorydb.New()}
		c.roots = append(c.roots, r)
		if opened := c.open(t, r); !r.unsourced {
			intents = opened
		}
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
	c.certificate, _, _ = f.Certificate(d.Intent, f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent)))

	faults := newHandoffFaults(random, seed, n)
	faults.signer = func(id peer.ID) abcrypto.Signer {
		return roots[slices.IndexFunc(roots, func(r *randomRoot) bool { return r.id == id })].signer
	}
	t.Logf("faults: %s; the EVM builds for %s, repeated EVM certificates %t; %d roots without the certificate, %d without the source", faults, evm.build,
		f.RC.Installed.T2Timeout == time.Second, unplanned, unsourced)
	for _, r := range roots {
		c.run(t, r)
	}
	shard, stopShard := context.WithCancel(t.Context())
	var running sync.WaitGroup
	running.Go(func() { c.runEVM(shard) })
	defer func() { stopShard(); running.Wait() }()
	// The first block of the fixture has no block after it that commits it, so no root can recover from it: faults and certificates come later.
	require.Eventually(t, func() bool {
		return !slices.ContainsFunc(roots, func(r *randomRoot) bool { _, round, _ := r.head(); return round <= 10 })
	}, 2*time.Minute*slower, 10*time.Millisecond, "the roots commit blocks")
	c.net.inject(faults)
	close(c.ready)
	// roots that stop and start again, at most as many as may fail at a time
	var restarts sync.WaitGroup
	for _, i := range random.Perm(n)[:random.IntN(faulty+1)] {
		afterOrder, wait, down := random.IntN(3) > 0, time.Duration(random.IntN(1500))*time.Millisecond, time.Duration(random.IntN(1500))*time.Millisecond
		t.Logf("root %d stops %s after the %s, for %s", i, wait, map[bool]string{true: "handoff is proposed", false: "start"}[afterOrder], down)
		restarts.Go(func() {
			if afterOrder {
				select {
				case <-faults.ordered:
				case <-time.After(20 * time.Second * slower):
				}
			}
			time.Sleep(wait)
			roots[i].stop()
			time.Sleep(down)
			c.open(t, roots[i])
			c.run(t, roots[i])
		})
	}
	restarts.Wait()
	select {
	case <-faults.ordered:
		time.Sleep(2 * time.Second * slower)
	case <-time.After(20 * time.Second * slower):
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
		require.Less(t, time.Since(moved), 90*time.Second*slower, "no root commits a block and not every root is in the new epoch")
		require.Less(t, time.Since(start), 10*time.Minute*slower, "the roots commit blocks and not every root is in the new epoch")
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
	require.Contains(t, faults.valid, string(record), "the record of an invalid block")
	// the record names the last EVM block that the old epoch certified
	b, _, err := roots[0].rt.StagedBundleAt(t.Context(), 2)
	require.NoError(t, err)
	require.Equal(t, evmBlockHash(evm.newest(t)), []byte(b.Snapshot.Control.FrozenParent))
	// the shard nodes take the installed committee as their peers
	confs, err := roots[0].orch.ShardConfigs(final.ActivationRound)
	require.NoError(t, err)
	conf := confs[c.shard]
	require.EqualValues(t, 1, conf.Epoch)
	peers, err := shardnode.NewActivePeers(peer.ID("self"), f.RC.Installed.Validators)
	require.NoError(t, err)
	require.NoError(t, peers.Install(conf.Epoch, conf.Validators))
	require.NotEqual(t, [32]byte{}, entry)
	faults.mu.Lock()
	defer faults.mu.Unlock()
	require.NotEmpty(t, faults.entries)
	for id := range faults.entries {
		require.Equal(t, entry, id, "an entry of another record was signed")
	}
	t.Logf("%d proposals of a handoff, record of round %d, activation at %d, after EVM block %d", len(faults.proposals), final.OrderedRound,
		final.ActivationRound, evm.newest(t))
}

// newest is the number of the newest certified block.
func (e *randomEVM) newest(t *testing.T) int {
	e.mu.Lock()
	last := e.last
	e.mu.Unlock()
	_, n, err := e.at(last.state)
	require.NoError(t, err)
	return n
}

// run starts the root's loops and gives its coordinator the certificate of the successor.
func (c *randomChain) run(t *testing.T, r *randomRoot) {
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Go(func() { _ = r.cm.Run(ctx) })
	wg.Go(func() {
		for {
			select {
			case <-ctx.Done():
				return
			case crs := <-r.cm.CertificationResult():
				if crs.Partition == c.shard.PartitionID {
					c.evm.certified(crs)
				}
			}
		}
	})
	lead := r.lead
	if !r.unplanned {
		wg.Go(func() {
			select {
			case <-c.ready:
			case <-ctx.Done():
			}
			for r.cm.InstalledRootEpoch() == 1 && lead.SubmitVRCertificate(c.certificate) != nil && ctx.Err() == nil {
				time.Sleep(5 * time.Millisecond)
			}
		})
	}
	c.net.serve(r.id, r.cm)
	r.stop = sync.OnceFunc(func() { c.net.serve(r.id, nil); cancel(); lead.Close(); wg.Wait() })
	t.Cleanup(r.stop)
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
	params.BlockRate, params.LocalTimeout = 40*time.Millisecond, 2*time.Second*slower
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
	if !r.unsourced {
		_, err = sources.Record(vrschedule.SourceEntry{Source: c.Src, CertUCTime: c.published})
		require.NoError(t, err)
	}
	services := c.Services(c.pins, cm.VRStore())
	services.Deployment = storage.PosDeployment{RootNetwork: c.Dep.RootNetwork,
		Deployment: assignment.Deployment{NetworkWord: c.Dep.NetworkWord, ChainID: c.Dep.ChainID, Custody: c.Dep.Registry}}
	closures := posclosure.New(posclosure.History{Partition: c.shard.PartitionID, Shard: c.RC.Installed.ShardID, TrustBases: tb,
		Orchestration: poshistory.OrchestrationHistory{Orchestration: r.orch}})
	services.Authority, services.Proposer = closures, posclosure.Proposer{Source: cm, Authority: closures, Deployment: services.Deployment, Registry: true}
	intents := &vrschedule.Intents{Deployment: c.Dep, Pins: c.pins, Config: rt.ProtocolConfig, Sources: sources, Outputs: vrschedule.NewOutputs()}
	services.Registry.Intents = intents
	cm.SetPosServices(services)
	r.lead, err = New(t.Context(), cm, VRHandoffConfig{Intents: intents, Reader: randomReader{c}, EVM: c.shard, Witness: c.evm.witness, Signer: r.signer})
	require.NoError(t, err)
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
	signer    func(peer.ID) abcrypto.Signer
	twins     map[uint64]*abdrc.ProposalMsg // the other proposal of a round
	valid     map[string]bool               // the records of valid blocks
}

func newHandoffFaults(random *rand.Rand, seed uint64, n int) *handoffFaults {
	return &handoffFaults{seed: seed, n: n, loss: random.Float64() * 0.05, maxDelay: time.Duration(1+random.IntN(80)) * time.Millisecond,
		leader: []string{"honest", "silent", "hiding", "equivocating", "invalid"}[random.IntN(5)], offset: random.Uint64N(4), shown: 0.1 + 0.6*random.Float64(),
		ordered: make(chan struct{}), proposals: map[uint64]bool{}, entries: map[[32]byte]bool{}, twins: map[uint64]*abdrc.ProposalMsg{}, valid: map[string]bool{}}
}

func (n *liveNet) inject(h *handoffFaults) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.filter, n.delay, n.replace = h.drop, h.delay, h.replace
}

func (h *handoffFaults) String() string {
	return fmt.Sprintf("loss %.1f%%, delay up to %s, %s leader %d rounds after the first handoff (shows its block to %.0f%%)", 100*h.loss, h.maxDelay,
		h.leader, h.offset, 100*h.shown)
}

// replace gives some receivers of the first handoff proposals another block of the same round: a valid one with another set of members ready, or an
// invalid one with a later activation. The faulty leader itself votes for its first block.
func (h *handoffFaults) replace(from, to peer.ID, msg any) any {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := msg.(*abdrc.ProposalMsg)
	if !ok || p.Block.Payload == nil || len(p.Block.Payload.HandoffRecords) != 2 {
		return msg
	}
	h.valid[string(p.Block.Payload.HandoffRecords[0])] = true
	if h.over || from == to || h.leader != "equivocating" && h.leader != "invalid" || len(h.proposals) > 1+int(h.offset) || h.roll("show", from, to, msg) < h.shown/2 {
		return msg
	}
	twin := h.twins[p.Block.Round]
	if twin == nil {
		block, payload := *p.Block, *p.Block.Payload
		payload.HandoffRecords = slices.Clone(payload.HandoffRecords)
		if h.leader == "equivocating" {
			companion, err := handoffview.DecodeFreezeV5(payload.HandoffRecords[1])
			if err != nil {
				panic(err)
			}
			companion.Certificate.Readiness = companion.Certificate.Readiness[1:]
			if payload.HandoffRecords[1], err = companion.Encode(); err != nil {
				panic(err)
			}
		} else {
			record, err := storage.DecodeOrderedHandoffRecord(payload.HandoffRecords[0])
			if err != nil {
				panic(err)
			}
			record.ActivationRound++
			payload.HandoffRecords[0] = record.Bytes()
		}
		block.Payload = &payload
		twin = &abdrc.ProposalMsg{Block: &block, LastRoundTc: p.LastRoundTc}
		if err := twin.Sign(h.signer(from)); err != nil {
			panic(err)
		}
		h.twins[p.Block.Round] = twin
	}
	return twin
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
