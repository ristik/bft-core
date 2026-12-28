package vrroot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/pos/state/evmstatetest"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	vrschema "github.com/unicitynetwork/bft-core/evm/registry/schema"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// timedEVM is the execution layer of the shard's validators, which share it. Its registry is the model of the contracts. It imports the records of
// the roots, applies 16 in a block and puts the timing record in force at the Boundary.
type timedEVM struct {
	t       *testing.T
	pins    vrstate.Pins
	states  *randomEVM // of the blocks, for the roots' planner
	records func() []rootrecords.Record
	result  vrword.Word
	from,
	to certification.Pace

	mu     sync.Mutex
	blocks map[string]*timedBlock
}

type timedBlock struct {
	shardnode.Block
	parent   *timedBlock
	imported int // records of the roots, with those of the parents
	record   vrschema.Parameters
	world    *evmstatetest.World
}

// registry is the registry after the block parent and one more that imports the first upTo records.
func (e *timedEVM) registry(parent *timedBlock, number uint64, upTo int) vrschema.Parameters {
	module := [20]byte{1}
	vr := vrschema.NewVRModel(module)
	id, err := vr.Queue(rootregistry.KindSetParameters, 160)
	require.NoError(e.t, err)
	vr.Progress, vr.UCTime = vrschema.DelayRounds, vrschema.DelaySeconds
	require.NoError(e.t, vr.Execute(id, module, vrschema.StepOK))
	require.NoError(e.t, vr.ReserveParameters(e.result, 0, vrschema.MinEpochGap))
	imports := []int{upTo}
	for b := parent; b != nil; b = b.parent {
		imports = append(imports, b.imported)
	}
	slices.Reverse(imports)
	all, done := e.records(), 0
	for _, n := range imports {
		for _, r := range all[done:n] {
			log := vrschema.LogRecord{Kind: uint8(r.Kind), ResultID: vrword.At(r.Data, 0)}
			if r.Kind == rootrecords.KindBoundary {
				b, err := recordcodec.DecodeBoundary(r.Data)
				require.NoError(e.t, err)
				log.Recovered, log.RejectedBitmap = b.Recovered, b.RejectedBitmap
			}
			vr.Import(log)
		}
		done = n
		vr.Apply(16)
	}
	require.Equal(e.t, uint8(vrschema.HealthHealthy), vr.Health)
	if parent != nil && parent.record.ChangeID != 0 {
		return parent.record
	}
	in := func(p certification.Pace) vrschema.Parameters {
		m := p.Millis()
		return vrschema.Parameters{RootRound: m[0], EarlyEnd: m[1], BlockInterval: m[2], T2: m[3], Version: vrschema.ParametersVersion}
	}
	if vr.Changes[id].State != vrschema.ChActive {
		return in(e.from)
	}
	record := in(e.to)
	record.ChangeID, record.FirstBlock = id, number+1
	return record
}

// block makes the block after parent that imports the first upTo records, or returns it.
func (e *timedEVM) block(parent *timedBlock, round uint64, upTo int) *timedBlock {
	e.mu.Lock()
	defer e.mu.Unlock()
	b := &timedBlock{parent: parent, imported: upTo}
	raw := binary.BigEndian.AppendUint64(binary.BigEndian.AppendUint64(nil, round), uint64(upTo)) // #nosec G115 -- small
	if parent != nil {
		b.Number, b.ParentHash = parent.Number+1, parent.Hash
	}
	hash := sha256.Sum256(append(bytes.Clone(b.ParentHash), raw...))
	if old := e.blocks[string(hash[:])]; old != nil {
		return old
	}
	b.record = e.registry(parent, b.Number, upTo)
	words, err := b.record.Words()
	require.NoError(e.t, err)
	registry, seal := vrhandofffix.OutputContracts(e.t, e.pins, e.states.output, 500+round)
	for i, slot := range vrschema.ParametersSlots() {
		registry.Storage[slot] = words[i]
	}
	b.world = evmstatetest.NewWorld(e.t, registry, seal)
	root := b.world.Root()
	b.Hash, b.StateRoot, b.Raw, b.BlockSize = hash[:], root[:], raw, uint64(len(raw))
	e.blocks[string(b.Hash)] = b
	e.states.mu.Lock()
	e.states.byRoot[root] = len(e.states.worlds)
	e.states.worlds = append(e.states.worlds, b.world)
	e.states.mu.Unlock()
	return b
}

func (e *timedEVM) find(hash []byte) *timedBlock {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.blocks[string(hash)]
}

// pace reads the timing record with a proof against the certified state root.
func (e *timedEVM) pace(ctx context.Context, parent shardnode.BlockRef) (certification.Pace, bool, error) {
	b := e.find(parent.Hash)
	if b == nil {
		return certification.Pace{}, false, fmt.Errorf("no block %x", parent.Hash)
	}
	p, err := vrstate.ReadParameters(ctx, b.world, e.pins.Registry, e.pins.RegistryCode, [32]byte(parent.StateRoot))
	if err != nil {
		return certification.Pace{}, false, err
	}
	pace, err := certification.PaceOfMillis(p.RootRound, p.EarlyEnd, p.BlockInterval, p.T2)
	return pace, p.Version != 0, err
}

// timedValidator is a validator of the shard. It runs the real round over the shared execution layer.
type timedValidator struct {
	evm   *timedEVM
	id    string
	round *shardnode.Round
	inbox chan *certification.CertificationResponse

	mu    sync.Mutex
	head  *timedBlock
	built map[shardnode.BuildID]*timedBlock
	seen  uint64 // the root round of the last certificate
	paces []certification.Pace
	idle  int // waits for a silent leader
	lost  []error
}

func (v *timedValidator) Head(context.Context) (shardnode.BlockRef, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return shardnode.BlockRef{Number: v.head.Number, Hash: v.head.Hash, StateRoot: v.head.StateRoot}, nil
}

func (v *timedValidator) GenesisBlock(context.Context) (shardnode.BlockRef, error) {
	b := v.head
	for ; b.parent != nil; b = b.parent {
	}
	return shardnode.BlockRef{Number: b.Number, Hash: b.Hash, StateRoot: b.StateRoot}, nil
}

func (v *timedValidator) Commit(_ context.Context, hash shardnode.Hash) (shardnode.Status, error) {
	b := v.evm.find(hash)
	if b == nil {
		return shardnode.StatusSyncing, nil
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.head = b
	return shardnode.StatusValid, nil
}

func (v *timedValidator) Build(_ context.Context, p shardnode.RoundParams) (shardnode.BuildID, error) {
	b := v.evm.block(v.evm.find(p.Parent.Hash), p.Round, len(v.evm.records()))
	v.mu.Lock()
	defer v.mu.Unlock()
	id := shardnode.BuildID(fmt.Sprint(p.Round))
	v.built[id] = b
	return id, nil
}

func (v *timedValidator) Seal(_ context.Context, id shardnode.BuildID) (shardnode.Block, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.built[id] == nil {
		return shardnode.Block{}, errors.New("no such build")
	}
	return v.built[id].Block, nil
}

func (v *timedValidator) Verify(_ context.Context, b shardnode.Block, p shardnode.RoundParams) (shardnode.Status, error) {
	parent := v.evm.find(p.Parent.Hash)
	if own := v.evm.block(parent, binary.BigEndian.Uint64(b.Raw), int(binary.BigEndian.Uint64(b.Raw[8:]))); !bytes.Equal(own.StateRoot, b.StateRoot) { // #nosec G115 -- small
		return shardnode.StatusInvalid, nil
	}
	return shardnode.StatusValid, nil
}

func (v *timedValidator) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case cr := <-v.inbox:
			err := v.round.HandleCertificate(ctx, &cr.UC, &cr.Technical)
			v.mu.Lock()
			switch {
			case ctx.Err() != nil:
			case errors.Is(err, context.DeadlineExceeded):
				v.idle++
			case err != nil:
				v.lost = append(v.lost, err)
			}
			v.mu.Unlock()
		}
	}
}

// timedShard connects the validators with each other and with the roots.
type timedShard struct {
	*randomChain
	evm        *timedEVM
	validators []*timedValidator

	mu         sync.Mutex
	posted     chan struct{} // closed at the next Publish
	proposals  map[uint64]shardnode.Block
	requests   []*certification.BlockCertificationRequest // for the newest certificate
	newest     *certification.CertificationResponse
	acked      int                  // certified blocks when the first one of the new epoch was certified
	delivered  map[string]time.Time // by block hash, the first certificate
	signed     map[string]time.Time // by parent hash, the first signature on a child
	chain      []*timedBlock        // certified blocks in order
	repeats    []time.Duration      // from the certificate of a block to its repeat, where the leader was silent
	repeatedBy []certification.Pace // the values of the roots then
	quiet      bool
	epochs     []uint64
}

// silentBefore is the number of certified blocks after which the first leader is silent.
const silentBefore = 2

func (s *timedShard) Publish(_ context.Context, round uint64, b shardnode.Block) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proposals[round] = b
	close(s.posted)
	s.posted = make(chan struct{})
	return nil
}

func (s *timedShard) Await(ctx context.Context, round uint64, _ string) (shardnode.Block, error) {
	for {
		s.mu.Lock()
		b, ok := s.proposals[round]
		posted := s.posted
		s.mu.Unlock()
		if ok {
			return b, nil
		}
		select {
		case <-posted:
		case <-ctx.Done():
			return shardnode.Block{}, ctx.Err()
		}
	}
}

// Submit collects the requests of the validators, as the roots do, and gives them to every root.
func (s *timedShard) Submit(_ context.Context, r *certification.BlockCertificationRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.InputRecord.RoundNumber != s.newest.Technical.Round {
		return nil
	}
	parent := string(s.newest.UC.InputRecord.BlockHash)
	if _, ok := s.signed[parent]; !ok {
		s.signed[parent] = time.Now()
	}
	s.requests = append(s.requests, r)
	return nil
}

// ask gives the newest requests to the roots until there is a newer certificate.
func (s *timedShard) ask(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
		s.mu.Lock()
		requests, epoch := slices.Clone(s.requests), uint64(0)
		if s.newest != nil {
			epoch = s.newest.UC.GetRootEpoch()
		}
		s.mu.Unlock()
		if len(requests) <= len(s.validators)*2/3 {
			continue
		}
		for _, cm := range s.net.running("") {
			send, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
			_ = cm.RequestCertification(send, consensus.IRChangeRequest{Partition: s.shard.PartitionID, Shard: s.RC.Installed.ShardID, Reason: consensus.Quorum,
				Requests: requests, RootEpoch: epoch})
			cancel()
		}
	}
}

// certified gives a new certificate to the validators.
func (s *timedShard) certified(cr *certification.CertificationResponse) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.newest != nil && cr.UC.GetRootRoundNumber() <= s.newest.UC.GetRootRoundNumber() {
		return
	}
	hash := string(cr.UC.InputRecord.BlockHash)
	first, repeat := s.delivered[hash]
	if !repeat {
		s.delivered[hash] = time.Now()
		if b := s.evm.find(cr.UC.InputRecord.BlockHash); b != nil {
			s.chain = append(s.chain, b)
			s.epochs = append(s.epochs, cr.UC.GetRootEpoch())
		}
	} else if s.quiet {
		s.repeats = append(s.repeats, time.Since(first))
		s.repeatedBy = append(s.repeatedBy, s.rootPace())
	}
	s.newest, s.requests = cr, nil
	if s.acked == 0 && cr.UC.GetRootEpoch() == 2 && !repeat {
		s.acked = len(s.chain)
	}
	// a leader is silent once before the change, right after the roots have switched, and when the shard has switched too
	s.quiet = !repeat && (len(s.chain) == silentBefore || s.acked != 0 && (len(s.chain) == s.acked || len(s.chain) == s.acked+2))
	for _, v := range s.validators {
		if s.quiet && v.id == cr.Technical.Leader {
			continue
		}
		v.inbox <- cr
	}
}

// rootPace are the values in force after the last committed block of the first root.
func (s *timedShard) rootPace() certification.Pace {
	_, _, control := s.roots[0].head()
	pace, err := storage.PaceAt(s.roots[0].orch, control)
	require.NoError(s.evm.t, err)
	return pace
}

// A network of four live roots and four shard validators goes through a change of the timing values in real time. The roots order the result of the
// registry with its proof, install the next epoch and take the new values with the acknowledgement. The validators run the real round and take them
// from the state of the EVM, a block later. A leader is silent before the change, between the two switches and after them.
func TestTimingChangeOnARunningNetwork(t *testing.T) {
	for _, step := range [][2][4]uint64{
		{{800, 500, 4_000, 12_000}, {500, 250, 2_000, 10_000}},
		{{800, 500, 2_000, 10_000}, {900, 600, 4_000, 12_000}},
	} {
		t.Run(fmt.Sprintf("%v to %v", step[0], step[1]), func(t *testing.T) {
			t.Parallel()
			pace := func(m [4]uint64) certification.Pace {
				p, err := certification.PaceOfMillis(m[0], m[1], m[2], m[3])
				require.NoError(t, err)
				return p
			}
			runTimingChange(t, pace(step[0]), pace(step[1]))
		})
	}
}

func runTimingChange(t *testing.T, from, to certification.Pace) {
	require.NoError(t, to.CheckStep(from))
	const n = 4
	f, _ := scaledRegistryFixture(t, n)
	// the fixture elects a member with another EVM key; a timing result elects nobody
	member := f.Members[n]
	fresh := vrhandofffix.NewMember(t, n, 100+n)
	member.EK, member.EVM = fresh.EK, fresh.EVM
	f.Members[n] = member
	conf := f.RC.Installed
	conf.T2Timeout = from.T2
	conf.PartitionParams = maps.Clone(conf.PartitionParams)
	conf.PartitionParams[certification.RootRoundLengthParam] = from.RootRound.String()
	conf.PartitionParams[certification.MinCertifiedBlockIntervalParam] = from.BlockInterval.String()
	f.K[n-1] = f.Identity(n)
	conf.Validators[n-1] = &types.NodeInfo{NodeID: member.EVM, SigKey: member.EK.Pub, Stake: 1}
	digest, err := assignment.IdentitiesDigest(f.K)
	require.NoError(t, err)
	f.RC.Lifecycle.Incumbent = f.K
	f.RC.Lifecycle.IncumbentAssignment, err = assignment.AssignmentHash(conf, digest)
	require.NoError(t, err)
	m := to.Millis()
	payload, err := rootregistry.EncodeChange(rootregistry.KindSetParameters, uint64(rootregistry.ParametersVersion), m[0], m[1], m[2], m[3])
	require.NoError(t, err)
	f.J = slices.Clone(f.K)
	f.Out = f.Output(f.J, []rootregistry.RegistryChange{{ID: 1, Kind: uint64(rootregistry.KindSetParameters), Payload: payload}})
	f.Src.OutputCommit = bytes.Clone(f.Out.State.Output.OutputCommit[:])

	pins := vrstate.Pins{Registry: f.Dep.Registry, RegistryCode: f.Dep.RegistryCode, NetworkWord: f.Dep.NetworkWord,
		SealRegistry: vrschema.SealRegistry, SealRegistryCode: vrschema.Keccak([]byte("seal code"))}
	states := &randomEVM{t: t, output: f.Out.State, pins: pins, byRoot: map[[32]byte]int{}, news: make(chan struct{}, 1)}
	c := &randomChain{Fixture: f, net: &liveNet{}, pins: pins, evm: states, published: types.NewTimestamp(), ready: make(chan struct{}),
		shard: types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}}
	evm := &timedEVM{t: t, pins: pins, states: states, result: f.R, from: from, to: to, blocks: map[string]*timedBlock{}}
	evm.records = func() []rootrecords.Record {
		if len(c.roots) == 0 {
			return nil
		}
		records, err := c.roots[0].cm.VRStore().Records(0, 64)
		require.NoError(t, err)
		return records
	}
	first := evm.block(nil, 0, 0)
	f.Src.EVMBlockHash = bytes.Clone(first.Hash)
	s := &timedShard{randomChain: c, evm: evm, posted: make(chan struct{}), proposals: map[uint64]shardnode.Block{}, delivered: map[string]time.Time{},
		signed: map[string]time.Time{}}
	states.observe = s.certified

	var intents *vrschedule.Intents
	for i, k := range f.K {
		data := f.RootWithProtocol(first.world.Root(), c.published, q3format.Q3ConfigDerived)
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
	parent, err := c.roots[0].cm.VRStore().Block(10)
	require.NoError(t, err)
	query, on, err := c.roots[0].cm.VRStore().VRQueryAt(parent)
	require.NoError(t, err)
	require.True(t, on)
	d, ok, err := intents.Derive(query)
	require.NoError(t, err)
	require.True(t, ok)
	f.BC = d.Body
	c.certificate, _, _ = f.Certificate(d.Intent, f.Assembly(d.Intent, d.Digest, 0, f.PoPs(d.Intent)))

	ctx, stop := context.WithCancel(t.Context())
	var running sync.WaitGroup
	defer func() { stop(); running.Wait() }()
	for _, k := range f.K {
		v := &timedValidator{evm: evm, id: k.EVMNodeID, inbox: make(chan *certification.CertificationResponse, 64), head: first, built: map[shardnode.BuildID]*timedBlock{}}
		v.round = shardnode.NewRound(k.EVMNodeID, conf.PartitionID, conf.ShardID, v, s, f.ByStaking(k.StakingID).EK.Signer, s, logger.New(t))
		v.round.SetPaceSource(evm.pace, func(p certification.Pace) {
			v.mu.Lock()
			defer v.mu.Unlock()
			v.paces = append(v.paces, p)
		})
		s.validators = append(s.validators, v)
		running.Go(func() { v.run(ctx) })
	}
	for _, r := range c.roots {
		c.run(t, r)
	}
	running.Go(func() { s.ask(ctx) })
	progress := func(what string, done func() bool) {
		t.Helper()
		require.Eventually(t, func() bool { s.mu.Lock(); defer s.mu.Unlock(); return done() }, 4*time.Minute*slower, 10*time.Millisecond, what)
	}
	progress("blocks before the change", func() bool { return len(s.chain) > silentBefore })
	require.Equal(t, from, s.rootPace())
	close(c.ready) // the roots may order the result now
	progress("blocks after the change", func() bool { return s.acked != 0 && len(s.chain) > s.acked+3 })
	stop()
	running.Wait()

	for i, r := range c.roots {
		epoch, _, control := r.head()
		require.EqualValues(t, 2, epoch, "root %d", i)
		pace, err := storage.PaceAt(r.orch, control)
		require.NoError(t, err)
		require.Equal(t, to, pace, "root %d", i)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	idle := 0
	for _, v := range s.validators {
		require.Empty(t, v.lost, v.id)
		idle += v.idle
		require.Equal(t, []certification.Pace{from, to}, v.paces, v.id)
	}
	for i, b := range s.chain[:len(s.chain)-1] {
		waited := s.signed[string(b.Hash)].Sub(s.delivered[string(b.Hash)])
		t.Logf("block %d: root epoch %d, interval of its child %d ms, signed after %s", b.Number, s.epochs[i], b.record.BlockInterval, waited)
		wait, err := certification.SigningWait(time.Duration(b.record.BlockInterval) * time.Millisecond) // #nosec G115 -- small
		require.NoError(t, err)
		require.GreaterOrEqual(t, waited, wait, "block %d", b.Number)
	}
	require.Equal(t, 3*(n-1), idle, "the others give up on a silent leader before the repeat certificate comes")
	t.Logf("repeat certificates after %s", s.repeats)
	require.Len(t, s.repeats, 3, "one for each silent leader")
	for i, took := range s.repeats {
		require.GreaterOrEqual(t, took, s.repeatedBy[i].T2-time.Second, "repeat %d", i)
	}
	require.Equal(t, []certification.Pace{from, to, to}, s.repeatedBy)
	interval := func(b *timedBlock) time.Duration { return time.Duration(b.record.BlockInterval) * time.Millisecond } // #nosec G115 -- small
	require.Equal(t, from.BlockInterval, interval(s.chain[s.acked-1]), "the roots have switched, the shard has not")
	require.Equal(t, to.BlockInterval, interval(s.chain[s.acked]))
}
