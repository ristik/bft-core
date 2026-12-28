package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// rulesRoot is one live root of epoch 1 with the V3 rules.
type rulesRoot struct {
	node                          *testutils.TestNode
	path                          string // of db
	db                            storage.BoltDB
	orch                          *partitions.Orchestration
	trustDB, historyDB, journalDB *memorydb.MemoryDB
	utbDB                         *memorydb.MemoryDB
	cm                            *ConsensusManager
	custody                       *CheckpointCustody // a checkpoint-started root's signer custody
	rt                            *q3active.Runtime
	stop                          func()
	// fetch, when set before open, lets the root acquire an activation it does not hold the commit of from a root peer, as a lagging
	// checkpoint follower does in production
	fetch func(ctx context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error)
}

// rulesCluster is four live roots that run a whole root-only epoch change (Prepare, endorsements, Freeze, commit record, in-process switch
// into epoch 2). Any one leader can be made faulty for one record kind.
type rulesCluster struct {
	t     *testing.T
	net   *skewedNet
	old   *types.RootTrustBaseV1
	tuple q3format.ProtocolConfig // the chain's protocol, pinned at the genesis
	roots []*rulesRoot
	fault atomic.Pointer[leaderFault]
	// blockTime, when set before run, returns the time a leader proposes its block with, given the honest one
	blockTime func(leader peer.ID, block *rctypes.BlockData) uint64
	// fromGenesis starts every root on its genesis state instead of the round-40 certified seed: the whole root chain is then executed from
	// genesis (a genesis-replay reference), which a differential against a checkpoint-started follower is judged on
	fromGenesis bool
	// shard is the EVM shard's one validator, which certifyShard signs with
	shard *testutils.TestNode
	// followersAcquire wires every follow-only root opened after it is set to acquire the next activation from the cluster's roots
	followersAcquire bool
	// importUnfinished leaves the import of every follow-only root opened after it is set without its last write, as a crash would
	importUnfinished bool
	// beforeEndorse, when set, runs in handoff after the plan's Prepare is committed and before the roots endorse it
	beforeEndorse func(abdrc.HandoffApprovalMsg)
	// rootSeats is the number of roots (four unless set before they open)
	rootSeats int
	// shardSeats is the number of the shard's validators (one unless set before the roots open), shardNodes are all of them
	shardSeats int
	shardNodes []*testutils.TestNode
	// shardT2 and localTimeout, when set before the roots open, replace the shard's hour and the roots' four seconds
	shardT2, localTimeout time.Duration
	// certificate, when set before the roots run, gets every certificate a root hands out for its shards
	certificate func(*rulesRoot, *certification.CertificationResponse)
	// moreShards are genesis shards without a state besides the EVM shard, set before the roots open
	moreShards []*types.PartitionDescriptionRecord
	// gated, when set, is a root whose voting gate is closed: handoff requires it to refuse its endorsement, and the others to be the quorum
	gated *rulesRoot
}

// leaderFault changes the record of one kind in the proposal of the first leader that orders it. Every later proposal is left alone: one
// leader, one fault.
type leaderFault struct {
	kind   string
	change func(*handoffstate.OrderedHandoffRecord)
	// companion replaces the record's companion (no companion when it returns nil); nil leaves it as it is
	companion func([]byte) []byte
	by        atomic.Pointer[peer.ID]
	round     atomic.Uint64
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
	if ok && n.c.blockTime != nil {
		if time := n.c.blockTime(n.id, p.Block); time != p.Block.Timestamp {
			changed, block := *p, *p.Block
			block.Timestamp, changed.Block = time, &block
			if err := changed.Sign(n.signer); err != nil {
				return err
			}
			msg, p = &changed, &changed
		}
	}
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
	records := changed.Block.Payload.HandoffRecords
	records[0] = record.Bytes()
	if f.companion != nil {
		records = records[:1]
		if c := f.companion(p.Block.Payload.HandoffRecords[len(p.Block.Payload.HandoffRecords)-1]); c != nil {
			records = append(records, c)
		}
		changed.Block.Payload.HandoffRecords = records
	}
	if err := changed.Sign(n.signer); err != nil {
		return err
	}
	return n.skewedConn.Send(ctx, &changed, to...)
}

func newRulesCluster(t *testing.T) *rulesCluster {
	t.Helper()
	return newRulesClusterOf(t, q3format.Q3Config)
}

func newRulesClusterOf(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig) *rulesCluster {
	t.Helper()
	return newRulesClusterWithCadence(t, tuple, nil)
}

func newRulesClusterWithCadence(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig, shardParams map[string]string) *rulesCluster {
	t.Helper()
	return newRulesClusterWith(t, tuple, shardParams, false)
}

// newGenesisRulesClusterOf starts the four roots on their genesis state, so every root executes the whole root chain from genesis: the
// genesis-replay reference a checkpoint-started follower is compared against.
func newGenesisRulesClusterOf(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig) *rulesCluster {
	t.Helper()
	return newRulesClusterWith(t, tuple, nil, true)
}

func newRulesClusterWith(t *testing.T, tuple func(uint64, [32]byte) q3format.ProtocolConfig, shardParams map[string]string,
	fromGenesis bool, set ...func(*rulesCluster),
) *rulesCluster {
	t.Helper()
	c := &rulesCluster{t: t, net: newSkewedNet(t), fromGenesis: fromGenesis, rootSeats: 4, shardSeats: 1, shardT2: time.Hour, localTimeout: 4 * time.Second}
	for _, f := range set {
		f(c)
	}
	nodes, infos := testutils.CreateTestNodes(t, c.rootSeats)
	signers := make(map[string]abcrypto.Signer, len(nodes))
	for _, n := range nodes {
		signers[n.PeerConf.ID.String()] = n.Signer
	}
	old, err := types.NewTrustBase(5, infos)
	require.NoError(t, err)
	for id, s := range signers {
		require.NoError(t, old.Sign(id, s))
	}
	c.old = old
	shardSigners, shardNodes := testutils.CreateTestNodes(t, c.shardSeats)
	c.shard, c.shardNodes = shardSigners[0], shardSigners
	c.tuple, err = q3format.ConfigOf(old, tuple)
	require.NoError(t, err)
	for _, n := range nodes {
		dir := t.TempDir()
		r := &rulesRoot{node: n, path: filepath.Join(dir, "root.db"), trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
		r.db, err = storage.NewBoltStorage(r.path, storage.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.db.Close() })
		r.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger(), partitions.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = r.orch.Close() })
		c.roots = append(c.roots, r)
		c.open(r)
		conf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8,
			TypeIDLen: 8, UnitIDLen: 256, EpochStart: 1, T2Timeout: c.shardT2, Validators: shardNodes, PartitionParams: maps.Clone(shardParams)}
		require.NoError(t, storage.AssignIndependentEVMIDs(conf))
		require.NoError(t, r.orch.InitGenesisShardConfigs(append([]*types.PartitionDescriptionRecord{conf}, c.moreShards...)...))
	}
	if c.fromGenesis {
		// the chain's base is the genesis state plus the EVM shard's first certified block, a fixture because the harness runs no shard
		// nodes; every root block from the base on is executed by every root
		checkpoint, _ := liveCheckpoint(t, c.roots[0].cm, signers, 2, nil)
		for _, r := range c.roots {
			s, err := storage.NewFromCheckpoint(crypto.SHA256, checkpoint, r.db, r.orch, r.cm.log, storage.GenesisPins{}, storage.ProfileHandoff)
			require.NoError(t, err)
			require.NoError(t, configureHandoffAuthorities(s, old, nil, r.rt, nil))
			s.SetLeaderInputs(r.cm.blockStore().LeaderInputs())
			s.SetSuccessorRequestHistory(r.cm.blockStore().SuccessorRequestHistory())
			if c.tuple.UTB() {
				s.SetUTBBinding(utbBindingFor(r.cm.trustBaseStore.SigningConfig, s, r.cm.utbStore.Entry, r.cm.utbProfile))
				s.SetUTBRetention(utbRetentionFor(r.cm.trustBaseStore.SigningConfig, r.cm.trustBaseStore, s, r.cm.utbStore, r.cm.log))
			}
			r.cm.storeRef.Store(s)
		}
		t.Cleanup(c.stop)
		return c
	}
	checkpoint, _ := liveCheckpoint(t, c.roots[0].cm, signers, 40, nil)
	for _, r := range c.roots {
		s, err := storage.NewFromCheckpoint(crypto.SHA256, checkpoint, r.db, r.orch, r.cm.log, storage.GenesisPins{}, storage.ProfileHandoff)
		require.NoError(t, err)
		require.NoError(t, configureHandoffAuthorities(s, old, nil, r.rt, nil))
		s.SetLeaderInputs(r.cm.blockStore().LeaderInputs())
		s.SetSuccessorRequestHistory(r.cm.blockStore().SuccessorRequestHistory())
		if c.tuple.UTB() { // the collaborators NewConsensusManager gives its own store
			s.SetUTBBinding(utbBindingFor(r.cm.trustBaseStore.SigningConfig, s, r.cm.utbStore.Entry, r.cm.utbProfile))
			s.SetUTBRetention(utbRetentionFor(r.cm.trustBaseStore.SigningConfig, r.cm.trustBaseStore, s, r.cm.utbStore, r.cm.log))
		}
		r.cm.storeRef.Store(s)
	}
	t.Cleanup(c.stop)
	return c
}

// open builds a root's manager over its stores.
func (c *rulesCluster) open(r *rulesRoot) {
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
	r.rt, err = q3active.New(q3active.Config{DB: r.journalDB, Genesis: c.old, Protocol: c.tuple})
	require.NoError(t, err)
	require.NoError(t, trust.BindSigningAuthority(r.rt))
	params := *NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	// longer than most stalls of a loaded machine
	params.BlockRate, params.LocalTimeout = 60*time.Millisecond, c.localTimeout
	// this root's own evidence of the committed activation, as the root node wires it
	own := func(_ context.Context, epoch uint64) (q3active.Bundle, error) {
		link, head, candidate, err := r.cm.Q3ActivationEvidence(epoch)
		if err != nil {
			return q3active.Bundle{}, err
		}
		return r.rt.BundleFor(link, head, candidate)
	}
	connection := c.net.connect(r.node.PeerConf.ID)
	var link RootNet = &leaderNet{skewedConn: connection, c: c, signer: r.node.Signer}
	signer := r.node.Signer
	marker, err := r.db.CheckpointFollowerEntry()
	require.NoError(t, err)
	if marker != ([32]byte{}) {
		link, signer = connection, nil
	}
	opts := []Option{WithConsensusParams(params), WithRecoveryProfile2(history), WithQ3(r.rt),
		WithEpochSwitch(&Q3EpochSwitch{Runtime: r.rt, Bundle: own, Fetch: r.fetch})}
	if r.custody != nil {
		opts = append(opts, WithCheckpointCustody(*r.custody))
	}
	if c.tuple.UTB() {
		opts = append(opts, WithUTBStore(openGenesisUTBStore(t, r.utbDB, c.old)))
	}
	r.cm, err = NewConsensusManager(r.node.PeerConf.ID, trust, r.orch, link, signer, r.db, obs, storage.GenesisPins{}, opts...)
	require.NoError(t, err)
	require.NoError(t, r.rt.Attach(q3active.Participants{Root: r.cm, Safety: r.cm.safety, Shard: r.rt.Trust(nil), Authority: r.rt.Trust(nil)}))
	require.NoError(t, r.rt.Recover(context.Background()))
	// the request history the successor's request authority is judged with at H, as the root node sets it at startup
	requests, err := r.rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: r.cm, HashAlg: crypto.SHA256, Network: uint64(c.old.NetworkID), Version: 1,
		Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return r.orch.ShardConfigByEpoch(p, s, 0)
		}})
	require.NoError(t, err)
	r.cm.SetSuccessorRequestHistory(requests)
}

func (c *rulesCluster) run() {
	for _, r := range c.roots {
		c.runRoot(r)
	}
}

func (c *rulesCluster) runRoot(r *rulesRoot) {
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
			case cr := <-cm.certResultCh:
				if c.certificate != nil {
					c.certificate(r, cr)
				}
			}
		}
	}()
	r.stop = func() { cancel(); wg.Wait() }
}

func (c *rulesCluster) stop() {
	for _, r := range c.roots {
		if r.stop != nil {
			r.stop()
			r.stop = nil
		}
	}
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

// plan derives a successor on the first root, lets the caller change its body, and signs that body with every successor key.
// Revision 4 retains the incumbent weights. Earlier revisions exercise a reweighting to 6,1,1,1.
func (c *rulesCluster) plan(change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	return c.planWith(nil, "", change)
}

// planEpoch is plan for the successor of the epoch the cluster is in: epoch 2 is the first change, epoch 3 the change that follows it (the
// committee's weights are the ones the previous plan installed, which is what a checkpoint-profile chain retains).
func (c *rulesCluster) planEpoch(epoch uint64, change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	return c.planEpochWith(epoch, nil, "", change)
}

// planWith is plan with a fifth member (weight 1) under the given node ID.
func (c *rulesCluster) planWith(fifth *testutils.TestNode, id string, change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	return c.planEpochWith(2, fifth, id, change)
}

// planEpochWith is planWith for a named successor epoch.
func (c *rulesCluster) planEpochWith(epoch uint64, fifth *testutils.TestNode, id string, change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	c.t.Helper()
	if fifth == nil {
		return c.planEpochWithKey(epoch, "", nil, nil, change)
	}
	v, err := fifth.Signer.Verifier()
	require.NoError(c.t, err)
	key, err := v.MarshalPublicKey()
	require.NoError(c.t, err)
	return c.planEpochWithKey(epoch, id, key, fifth.Signer, change)
}

// planWithKey is plan with a fifth member (weight 1) of the given node ID and key, whose receipt signer signs its readiness receipt.
func (c *rulesCluster) planWithKey(id string, key []byte, receiptSigner abcrypto.Signer, change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	return c.planEpochWithKey(2, id, key, receiptSigner, change)
}

// planEpochWithKey is planWithKey for a named successor epoch.
func (c *rulesCluster) planEpochWithKey(epoch uint64, id string, key []byte, receiptSigner abcrypto.Signer, change func(*q3format.BodyV3)) abdrc.HandoffApprovalMsg {
	t := c.t
	t.Helper()
	next := *c.old
	next.Epoch, next.RootNodes = epoch, nil
	signers := map[string]abcrypto.Signer{}
	for i, n := range c.old.RootNodes {
		stake := n.Stake
		if !c.tuple.Derived() && i == 0 {
			stake = 6
		}
		next.RootNodes = append(next.RootNodes, &types.NodeInfo{NodeID: n.NodeID, SigKey: n.SigKey, Stake: stake})
	}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	var extra *types.NodeInfo
	if key != nil {
		extra = &types.NodeInfo{NodeID: id, SigKey: key, Stake: 1}
		if !c.tuple.Derived() {
			next.RootNodes = append(next.RootNodes, extra)
		}
		signers[id] = receiptSigner
	}
	state, err := c.roots[0].cm.blockStore().GetState()
	require.NoError(t, err)
	cm := c.roots[0].cm
	cand, err := cm.v3CandidateFromState(&next, state, nil)
	require.NoError(t, err)
	if extra != nil && c.tuple.Derived() {
		// Construct the invalid member cases after the production planner has
		// returned the legal control. Bind and sign the invalid bodies as sent.
		body := &cand.Body
		body.Members = append(body.Members, trust.Member{StakingID: id, NodeID: id, ConsensusKey: extra.SigKey, Weight: extra.Stake})
		sort.Slice(body.Members, func(i, j int) bool { return body.Members[i].NodeID < body.Members[j].NodeID })
		var total uint64
		for _, m := range body.Members {
			total += m.Weight
		}
		body.RootThreshold = trust.RootQuorumThreshold(total)
		cand.Candidate, err = handoffstate.D4OperatorCandidateDigest(body.Members)
		require.NoError(t, err)
		predecessor, err := cm.handoffPredecessor()
		require.NoError(t, err)
		body.ChangeRecordHash = handoffstate.D4CandidateContextHash(body.Network, predecessor, cand.Attempt, cand.Candidate[:], body.EarliestActivation)
	}
	if change != nil {
		change(&cand.Body)
	}
	var receipts []q3format.Receipt
	for _, m := range cand.Body.Members {
		receipt, err := q3format.SignReceipt(q3format.ContextFor(cand.Body, cand.Attempt, cand.Candidate), m.NodeID, signers[m.NodeID])
		require.NoError(t, err)
		receipts = append(receipts, receipt)
	}
	raw, err := q3format.EncodeReceipts(receipts)
	require.NoError(t, err)
	return abdrc.HandoffApprovalMsg{Body: cand.Body.Encode(), Candidate: bytes.Clone(cand.Candidate[:]), ActivationRound: cand.ActivationRound,
		Attempt: cand.Attempt, Receipts: raw}
}

// handoffAttempts is how many attempts handoff plans, the operator tool's --max-attempts default.
const handoffAttempts = 3

// handoff is the operators' part of the epoch change, as the operator tool (`ubft root handoff propose`) does it: every root accepts the
// plan, and every root endorses it at once when the plan's Prepare is committed. A Prepare whose freeze lapses before the endorsements
// land (no Freeze within its window of rounds: on a loaded host the rounds can outrun the endorsements) makes the attempt dead, and
// the operator re-plans the next attempt once the lapsed one's cooldown has passed. Each lapse is logged, and running out of attempts
// is the error: a defect that lapses every Prepare still fails. plan is called once per attempt. It returns the first error of an
// honest root.
func (c *rulesCluster) handoff(plan func() abdrc.HandoffApprovalMsg) error {
	for attempt := 1; ; attempt++ {
		p := plan()
		err := c.handoffAttempt(p)
		if !errors.Is(err, ErrPrepareLapsed) {
			return err
		}
		if attempt >= handoffAttempts {
			return fmt.Errorf("handoff: gave up after %d attempts: %w", attempt, err)
		}
		c.t.Logf("handoff: the Prepare of attempt %d lapsed before it was endorsed (%v); re-planning after its cooldown", p.Attempt, err)
		c.all(60*time.Second, "the lapsed attempt's cooldown passes", func(r *rulesRoot) bool {
			_, round, control := r.head()
			return storage.PrepareMayFollowLapse(&control, backoff.Moment{Round: round})
		})
	}
}

// planned is a planner whose first attempt is the given plan, made earlier, and whose later attempts are re-planned.
func planned(first abdrc.HandoffApprovalMsg, replan func() abdrc.HandoffApprovalMsg) func() abdrc.HandoffApprovalMsg {
	used := false
	return func() abdrc.HandoffApprovalMsg {
		if used {
			return replan()
		}
		used = true
		return first
	}
}

// handoffAttempt hands every root the plan, and endorses it at every root in parallel once that root has committed the plan's own Prepare,
// as the operator tool does: each root waits for its own commit, so a root that lags does not hold the others' endorsements back. A root
// whose chain already froze the plan without its endorsement is fine (nothing is left for it to endorse), provided a quorum of the roots
// endorsed; any other refusal is the error.
func (c *rulesCluster) handoffAttempt(plan abdrc.HandoffApprovalMsg) error {
	if c.gated != nil {
		// The closed gate leaves exactly three voters. Once one has
		// committed Prepare, keep its next vote in flight until we have
		// observed the refusal and the three genuine endorsements. Otherwise
		// the incumbents can spend the entire Freeze window while the
		// checkpoint follower processes the same Prepare.
		first := c.roots[0]
		release := c.net.holdVotes(c.t, func(from peer.ID, _ *abdrc.VoteMsg) bool {
			if from != first.node.PeerConf.ID {
				return false
			}
			_, _, control := first.head()
			return control.Phase == "prepared" && control.Attempt == plan.Attempt
		})
		defer release()
	}
	for _, r := range c.roots {
		if err := r.cm.AcceptHandoffIntent(plan); err != nil {
			return err
		}
	}
	if c.beforeEndorse != nil {
		c.beforeEndorse(plan)
	}
	endorse := func(r *rulesRoot) error {
		for deadline := time.Now().Add(60 * time.Second); ; time.Sleep(20 * time.Millisecond) {
			err := r.cm.EndorseHandoff(context.Background(), plan)
			// a root that is switching epochs refuses every operator call until the successor is published
			if !errors.Is(err, ErrEndorseBeforePrepare) && !errors.Is(err, ErrSwitching) || time.Now().After(deadline) {
				return err
			}
		}
	}
	endorsers := c.roots
	if c.gated != nil {
		// asked before the others endorse, so that no Freeze can come before its answer
		if err := endorse(c.gated); errors.Is(err, ErrPrepareLapsed) {
			return err
		} else if !errors.Is(err, ErrCheckpointVotingClosed) {
			return fmt.Errorf("handoff: the root with the closed voting gate did not refuse attempt %d for it: %v", plan.Attempt, err)
		}
		endorsers = slices.DeleteFunc(slices.Clone(c.roots), func(r *rulesRoot) bool { return r == c.gated })
	}
	errs := make([]error, len(endorsers))
	var wg sync.WaitGroup
	for i, r := range endorsers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs[i] = endorse(r)
		}()
	}
	wg.Wait()
	endorsed := 0
	for i, err := range errs {
		switch {
		case err == nil:
			endorsed++
		case errors.Is(err, ErrPrepareLapsed):
			return err
		case errors.Is(err, ErrEndorseAfterFreeze):
			c.t.Logf("handoff: root %d found attempt %d frozen before it endorsed", i, plan.Attempt)
			errs[i] = nil
		}
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	if quorum := len(c.roots)*2/3 + 1; endorsed < quorum {
		return fmt.Errorf("handoff: %d of %d roots endorsed attempt %d, a quorum is %d", endorsed, len(c.roots), plan.Attempt, quorum)
	}
	return nil
}

// The harness's operator step re-plans an attempt whose Prepare lapsed before it was endorsed, as the operator tool does, and gives up
// after handoffAttempts: a Prepare that always lapses fails the test.
func TestHandoffReplansALapsedPrepare(t *testing.T) {
	lapse := func(c *rulesCluster) func(abdrc.HandoffApprovalMsg) {
		return func(plan abdrc.HandoffApprovalMsg) {
			c.all(60*time.Second, "the attempt's Prepare lapses", func(r *rulesRoot) bool {
				_, round, control := r.head()
				return control.Attempt == plan.Attempt && storage.PrepareLapsed(&control, backoff.Moment{Round: round})
			})
		}
	}
	t.Run("one lapse", func(t *testing.T) {
		c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
		c.run()
		var attempts []uint64
		c.beforeEndorse = func(plan abdrc.HandoffApprovalMsg) {
			if attempts = append(attempts, plan.Attempt); len(attempts) == 1 {
				lapse(c)(plan)
			}
		}
		require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
		require.Len(t, attempts, 2)
		require.Greater(t, attempts[1], attempts[0], "the re-plan is the next attempt")
		c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	})
	t.Run("every attempt lapses", func(t *testing.T) {
		c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
		c.run()
		c.beforeEndorse = lapse(c)
		err := c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) })
		require.ErrorIs(t, err, ErrPrepareLapsed)
		require.ErrorContains(t, err, fmt.Sprintf("gave up after %d attempts", handoffAttempts))
		require.EqualValues(t, 1, c.roots[0].cm.InstalledRootEpoch())
	})
}

// An operator whose handover succeeded may reach a root that has already installed the new epoch: a quorum endorses, and the fourth root is
// asked only after its own switch. It answers that the plan's epoch is installed, both before and after the new epoch has committed blocks of
// its own. Any other plan is still refused as before.
func TestEndorseAfterTheRootSwitched(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	c.run()
	plan := c.plan(nil)
	otherBody := c.plan(func(b *q3format.BodyV3) { b.EarliestActivation++ })
	for _, r := range c.roots {
		require.NoError(t, r.cm.AcceptHandoffIntent(plan))
	}
	for _, r := range c.roots[:3] {
		require.Eventually(t, func() bool {
			err := r.cm.EndorseHandoff(context.Background(), plan)
			if errors.Is(err, ErrEndorseBeforePrepare) {
				return false
			}
			require.NoError(t, err)
			return true
		}, 60*time.Second, 20*time.Millisecond)
	}
	late := c.roots[3]
	require.Eventually(t, func() bool { return late.cm.InstalledRootEpoch() == 2 }, 60*time.Second, 20*time.Millisecond)

	otherAttempt := plan
	otherAttempt.Attempt++
	otherCandidate := plan
	otherCandidate.Candidate = bytes.Repeat([]byte{1}, len(plan.Candidate))
	check := func() {
		err := late.cm.EndorseHandoff(context.Background(), plan)
		require.ErrorIs(t, err, ErrEndorseAfterFreeze)
		require.NotErrorIs(t, err, ErrHandoffApproval)
		require.ErrorContains(t, err, "this plan's epoch 2 is already installed")
		for name, other := range map[string]abdrc.HandoffApprovalMsg{"body": otherBody, "attempt": otherAttempt, "candidate": otherCandidate} {
			err := late.cm.EndorseHandoff(context.Background(), other)
			require.ErrorIs(t, err, ErrHandoffApproval, name)
			require.NotErrorIs(t, err, ErrEndorseAfterFreeze, name)
		}
	}
	check()
	require.True(t, c.commits(2, 3, 60*time.Second))
	check()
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
	for name, tuple := range map[string]func(uint64, [32]byte) q3format.ProtocolConfig{"revision 2": q3format.Q3Config, "revision 4": q3format.Q3ConfigDerived,
		"revision 4 amended": q3format.Q3ConfigCheckpointConsent} {
		t.Run(name, func(t *testing.T) {
			c := newRulesClusterOf(t, tuple)
			c.run()
			require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
			c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
			require.True(t, c.commits(2, 3, 30*time.Second))
			// ruling 5: in revision 4 each root staged what the final check derived for H and promoted it with the checkpoint, and its
			// installation derived the same (a difference refuses the install)
			for _, r := range c.roots {
				root, output, err := r.db.HandoffOutput(2)
				require.NoError(t, err)
				require.Equal(t, name != "revision 2", output != nil, r.node.PeerConf.ID.String())
				if output != nil {
					require.Equal(t, []byte(r.cm.epochAnchor.StateRoot), root, "promoted with the H the root installed")
				}
			}
			if c.tuple.UTBFinal() {
				requireSuccessorEntries(t, c, c.tuple.Checkpoint())
			}
		})
	}
}

// requireSuccessorEntries checks the signed successor entry every root installed: one entry for all, whose state field is the checkpoint descriptor's hash
// of the H the roots installed on a chain of the checkpoint profile, and the body's state summary on any other.
func requireSuccessorEntries(t *testing.T, c *rulesCluster, amended bool) {
	t.Helper()
	var id [32]byte
	for i, r := range c.roots {
		entry, err := r.cm.utbStore.Entry(2)
		require.NoError(t, err)
		got, err := entry.EntryID()
		require.NoError(t, err)
		if i == 0 {
			id = got
		}
		require.Equal(t, id, got, "one successor entry for every root")
		summary := r.cm.trustBase.Load().StateHash
		if !amended {
			require.Equal(t, []byte(summary), []byte(entry.StateHash), "the body's state summary")
			continue
		}
		require.Len(t, entry.StateHash, 32)
		require.NotEqual(t, []byte(summary), []byte(entry.StateHash), "never the projected state summary")
		// opened against the H this root installed: the record from its verified history and the EVM leaf from the shard's certificate (a root-only
		// handoff keeps its input record and configuration), not through the builder
		hentry, err := r.rt.History().ForEpoch(2)
		require.NoError(t, err)
		verified, _, ok := hentry.Handoff()
		require.True(t, ok)
		cr, err := r.cm.blockStore().GetCertificate(8, types.ShardID{})
		require.NoError(t, err)
		evm := &storage.ShardInfo{ShardID: types.ShardID{}, ShardConfHash: cr.UC.ShardConfHash, IR: cr.UC.InputRecord}
		prev, err := r.cm.utbStore.Entry(1)
		require.NoError(t, err)
		prevID, err := prev.EntryID()
		require.NoError(t, err)
		d, err := checkpoint.New(prevID, verified.Record, verified.Root, 8, evm.ShardID, evm.ShardConfHash, evm.IR)
		require.NoError(t, err)
		raw, err := d.Encode()
		require.NoError(t, err)
		opened, err := checkpoint.Open(checkpoint.Checkpoint, entry, raw)
		require.NoError(t, err)
		require.Equal(t, bytes.Repeat([]byte{5}, 32), opened.BlockHash[:], "N is the EVM block the Prepare froze (liveCheckpoint)")
		require.Equal(t, []byte(r.cm.epochAnchor.StateRoot), opened.HandoffRoot[:])
		require.Equal(t, verified.Record.ActivationRound, entry.EpochStart)
	}
}

// A root that missed the inline Prepare recovers through the normal state
// response path after the committed head has advanced past that block.
func TestLiveRevision4RecoveryFromACheckpointPastPrepare(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
	lagging, holder := c.roots[3], c.roots[0]
	// A second recovery can race the switch. Ordinary state responses
	// cannot cross epochs. Give the late root the same authenticated
	// activation source as a live follower, and serve the Freeze bytes
	// by hash if it still catches up in the old epoch.
	lagging.cm.switcher.(*Q3EpochSwitch).Fetch = c.activationFromPeers()
	lagging.cm.witnesses = func(ctx context.Context, hash [32]byte, ids []peer.ID, limit int) ([]byte, error) {
		for _, r := range c.roots[:3] {
			if slices.Contains(ids, r.node.PeerConf.ID) {
				if data, err := r.cm.blockStore().Witness(hash); err == nil && len(data) <= limit {
					return data, nil
				}
			}
		}
		return nil, storage.ErrWitnessUnavailable
	}
	id := lagging.node.PeerConf.ID
	var online atomic.Bool
	c.net.setFilter(func(_, to peer.ID, _ any) bool { return to == id && !online.Load() })
	// Preserve the post-Prepare checkpoint until the late root has
	// installed it. The original three voters are all needed until then.
	release := c.net.holdVotes(t, func(from peer.ID, _ *abdrc.VoteMsg) bool {
		if from != holder.node.PeerConf.ID {
			return false
		}
		_, round, control := holder.head()
		return control.Phase == "prepared" && round > control.OrderedRound
	})
	defer release()
	plan := c.plan(nil)
	body, err := q3format.DecodeBody(plan.Body)
	require.NoError(t, err)
	receipts, err := q3format.DecodeReceipts(plan.Receipts)
	require.NoError(t, err)
	for _, m := range body.Members {
		if m.Weight == 1 {
			receipts = slices.DeleteFunc(receipts, func(r q3format.Receipt) bool { return r.NodeID == m.NodeID })
			break
		}
	}
	require.Len(t, receipts, 3)
	plan.Receipts, err = q3format.EncodeReceipts(receipts)
	require.NoError(t, err)
	for _, r := range c.roots[:3] {
		require.NoError(t, r.cm.AcceptHandoffIntent(plan))
		c.runRoot(r)
	}
	var state *abdrc.StateMsg
	require.Eventually(t, func() bool {
		candidate, err := holder.cm.blockStore().GetState()
		if err != nil || candidate.CommittedHead == nil || candidate.CommittedHead.Control == nil {
			return false
		}
		head, control := candidate.CommittedHead, candidate.CommittedHead.Control
		if control.Phase != "prepared" || head.Block.Round <= control.OrderedRound || storage.PrepareLapsed(control, backoff.Moment{Round: head.Block.Round}) {
			return false
		}
		state = candidate
		return true
	}, 25*time.Second, 20*time.Millisecond, "the quorum commits an ordinary checkpoint after Prepare")
	require.Empty(t, state.CommittedHead.Block.Payload.HandoffRecords, "this checkpoint does not carry the inline companion")
	target := state.CommittedHead.Qc
	for _, p := range state.Pending {
		if p.Qc.GetRound() > target.GetRound() {
			target = p.Qc
		}
	}
	_, err = lagging.cm.recovery.Set(target)
	require.NoError(t, err)
	online.Store(true)
	require.NoError(t, holder.cm.net.Send(t.Context(), state, id))
	c.runRoot(lagging)
	require.Eventually(t, func() bool {
		_, round, control := lagging.head()
		return round >= state.CommittedHead.GetRound() && control.Phase == "prepared" && bytes.Equal(control.RecordBytes, state.CommittedHead.Control.RecordBytes)
	}, 15*time.Second, 20*time.Millisecond, "the lagging root installs the peer's post-Prepare checkpoint")
	release()
	for _, r := range c.roots {
		require.NoError(t, r.cm.EndorseHandoff(t.Context(), plan))
	}
	c.all(25*time.Second, "each root switches to the successor", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 1, 15*time.Second), "the successor commits an ordinary block")
}

func TestRevision4StartupRejectsUnusablePrepareCadence(t *testing.T) {
	for _, tc := range []struct {
		name, interval, nominal, other, refusal string
	}{
		{"too long", "45s", "1s", "", "Prepare freeze window exceeds 120 rounds"},
		{"not a duration", "10s", "invalid", "", storage.NominalRootRoundDurationParam},
		{"too long in the rounds another shard sets", "40s", "", "800ms", "Prepare freeze window exceeds 120 rounds"},
		{"usable in the rounds another shard sets", "45s", "", "1400ms", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Simulate an existing database, written before startup checked the cadence.
			params := map[string]string{certification.MinCertifiedBlockIntervalParam: tc.interval}
			if tc.nominal != "" {
				params[storage.NominalRootRoundDurationParam] = tc.nominal
			}
			c := newRulesClusterWith(t, q3format.Q3Config, params, false, func(c *rulesCluster) {
				if tc.other != "" {
					_, validators := testutils.CreateTestNodes(t, 1)
					c.moreShards = []*types.PartitionDescriptionRecord{{Version: 1, NetworkID: 5, PartitionID: 9, PartitionTypeID: 9, TypeIDLen: 8, UnitIDLen: 256,
						EpochStart: 1, T2Timeout: time.Hour, Validators: validators, PartitionParams: map[string]string{storage.NominalRootRoundDurationParam: tc.other}}}
				}
			})
			cfg := q3format.Q3ConfigDerived(c.tuple.Network, c.tuple.Genesis)
			q := startupQ3{cfg: cfg, freeze: q3active.FreezeRules{Config: cfg}}
			err := configureHandoffAuthorities(c.roots[0].cm.blockStore(), c.old, nil, q, nil)
			if tc.refusal == "" {
				require.NoError(t, err)
				require.True(t, c.roots[0].cm.blockStore().DerivedRules())
				return
			}
			require.ErrorContains(t, err, tc.refusal)
			require.False(t, c.roots[0].cm.blockStore().DerivedRules())
		})
	}
}

func TestPrepareWindowIgnoresLocalBlockRate(t *testing.T) {
	for _, tc := range []struct {
		cadence string
		window  uint64
	}{{"1s", 24}, {"10s", 30}} {
		t.Run(tc.cadence, func(t *testing.T) {
			c := newRulesClusterWithCadence(t, q3format.Q3ConfigDerived, map[string]string{certification.MinCertifiedBlockIntervalParam: tc.cadence})
			plan := c.plan(nil)
			var first [][]byte
			for i, root := range c.roots[:2] {
				cm := root.cm
				cm.params.BlockRate = time.Duration(i+1) * 750 * time.Millisecond
				store := cm.blockStore()
				qc := store.GetHighQc()
				parent, err := store.Block(qc.GetRound())
				require.NoError(t, err)
				round := parent.GetRound() + 1
				records, err := cm.prepareRecordFor(plan, parent, round)
				require.NoError(t, err)
				require.Len(t, records, 2)
				prepare, err := storage.DecodeOrderedHandoffRecord(records[0])
				require.NoError(t, err)
				require.Equal(t, round+tc.window+storage.HandoffActivationMarginRounds, prepare.ActivationRound)
				if i == 0 {
					first = records
				} else {
					require.Equal(t, first, records)
				}
				block := &rctypes.BlockData{Version: 3, Round: round, Epoch: 1, Timestamp: types.NewTimestamp(), Qc: qc,
					Payload: &rctypes.Payload{Version: 3, HandoffRecords: records}}
				require.NoError(t, store.TrialExecute(block, nil))
			}
		})
	}
}

// The Prepare's successor is also checked against the state it would take over from. Here the EVM hasn't acknowledged its last assignment yet, so
// the Freeze of any new successor would be refused: the EVM isn't paused for one.
func TestAPrepareIsJudgedOverItsParentState(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
	cm := c.roots[0].cm
	plan := c.plan(nil)
	predecessor, err := cm.handoffPredecessor()
	require.NoError(t, err)
	qc := cm.blockStore().GetHighQc()
	parent, err := cm.blockStore().Block(qc.GetRound())
	require.NoError(t, err)
	round := parent.GetRound() + 1
	activation, ok := storage.PrepareActivationRound(round)
	require.True(t, ok)
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "prepare", OrderedRound: round, ActivationRound: activation, PredecessorBodyID: predecessor,
		NextBodyID: c.bodyID(plan), FrozenID: make([]byte, 32), SuccessorTRHash: make([]byte, 32)}
	companion, err := storage.PrepareCompanion(plan.Body, plan.Candidate, plan.CandidatePreimage, plan.Receipts)
	require.NoError(t, err)
	block := &rctypes.BlockData{Version: 3, Round: round, Epoch: 1, Timestamp: types.NewTimestamp(), Qc: qc,
		Payload: &rctypes.Payload{Version: 3, HandoffRecords: [][]byte{record.Bytes(), companion}}}
	require.NoError(t, cm.blockStore().TrialExecute(block, nil), "the control")

	evm := parent.ShardState.States[types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}]
	evm.TR.Epoch++
	err = cm.blockStore().TrialExecute(block, nil)
	require.ErrorIs(t, err, storage.ErrPrepareSuccessor)
	require.ErrorIs(t, err, storage.ErrAssignmentAckPending)
	require.Equal(t, handoffRefusedLocal, handoffRefusalClass(err), "the EVM still runs, so the next parent can give another answer")
}

// In protocol revision 4 one faulty leader can't even pause the EVM for a successor that the epoch change couldn't complete with. Every honest
// root refuses its Prepare, so the EVM isn't paused, the next leader orders the good one with the same attempt, and the epoch change completes.
func TestLiveOneLeaderCannotPrepareASuccessorNoRootInstalls(t *testing.T) {
	encode := func(p abdrc.HandoffApprovalMsg) []byte {
		raw, err := storage.PrepareCompanion(p.Body, p.Candidate, p.CandidatePreimage, p.Receipts)
		require.NoError(t, err)
		return raw
	}
	for name, bad := range map[string]func(*rulesCluster) *abdrc.HandoffApprovalMsg{
		"no successor": func(*rulesCluster) *abdrc.HandoffApprovalMsg { return nil },
		"another protocol tuple": func(c *rulesCluster) *abdrc.HandoffApprovalMsg {
			p := c.plan(func(b *q3format.BodyV3) { b.Config = q3format.Q3ConfigUTBFinal(b.Network, b.Config.Genesis) })
			return &p
		},
		"a member that isn't ready": func(c *rulesCluster) *abdrc.HandoffApprovalMsg {
			p, other := c.plan(nil), c.plan(func(b *q3format.BodyV3) { b.EarliestActivation++ })
			p.Receipts = other.Receipts
			return &p
		},
		"a candidate the body doesn't commit to": func(c *rulesCluster) *abdrc.HandoffApprovalMsg {
			p := c.plan(nil)
			p.Candidate = bytes.Repeat([]byte{7}, 32)
			return &p
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
			good, plan := c.plan(nil), bad(c)
			fault := &leaderFault{kind: "prepare", change: func(*handoffstate.OrderedHandoffRecord) {}, companion: func([]byte) []byte { return nil }}
			if plan != nil {
				id, raw := c.bodyID(*plan), encode(*plan)
				fault.change = func(r *handoffstate.OrderedHandoffRecord) { r.NextBodyID = id }
				fault.companion = func([]byte) []byte { return raw }
			}
			c.fault.Store(fault)
			c.run()
			require.NoError(t, c.handoff(planned(good, func() abdrc.HandoffApprovalMsg { return c.plan(nil) })))
			require.NotNil(t, fault.by.Load(), "the faulty proposal was sent")
			c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
			require.True(t, c.commits(2, 3, 30*time.Second))
			for _, r := range c.roots {
				entry, ok := r.rt.Activated(2)
				require.True(t, ok)
				v, _, ok := entry.Handoff()
				require.True(t, ok)
				require.Zero(t, v.Record.Attempt, "the bad Prepare used up no attempt")
				require.Equal(t, c.bodyID(good), []byte(v.Record.NextBodyID))
			}
		})
	}
}

func activationFault(kind string, activation uint64) *leaderFault {
	return &leaderFault{kind: kind, change: func(r *handoffstate.OrderedHandoffRecord) { r.ActivationRound = activation }}
}

// In protocol revision 4 one faulty leader can't choose the activation round (#1495). Every honest root refuses its Prepare or Commit, the
// round times out, the next leader orders the record again, and the epoch change completes with the activation round that the ordered rounds
// determine. A chain of an older tuple keeps its later-activation rule (#1511 final review B1; storage's
// TestALaterActivationIsLegalBeforeRevisionFourOnly).
func TestLiveOneLeaderCannotChooseTheActivationRound(t *testing.T) {
	for _, kind := range []string{"prepare", "commit"} {
		for name, activation := range map[string]uint64{"the last round": ^uint64(0), "twenty rounds before the last": ^uint64(0) - 20, "2^62": 1 << 62, "one hundred rounds on": 172} {
			t.Run(kind+", "+name, func(t *testing.T) {
				c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
				fault := activationFault(kind, activation)
				c.fault.Store(fault)
				c.run()
				require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
				c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
				require.True(t, c.commits(2, 3, 30*time.Second))
				require.NotNil(t, fault.by.Load(), "the faulty proposal was sent")
				for _, r := range c.roots {
					entry, ok := r.rt.Activated(2)
					require.True(t, ok)
					v, _, ok := entry.Handoff()
					require.True(t, ok)
					if kind == "commit" {
						require.Greater(t, v.Record.OrderedRound, fault.round.Load(), "another leader ordered it, in a later round")
					}
					require.NotEqual(t, activation, v.Record.ActivationRound)
					require.LessOrEqual(t, v.Record.ActivationRound, v.Record.OrderedRound+storage.PrepareActivationFloorRounds)
				}
			})
		}
	}
}

// In protocol revision 4 no honest root accepts or endorses a plan for a successor body that no root can install: another protocol tuple than
// the chain's, a version 2 body, a member whose node ID isn't a canonical peer ID, a state summary that is no hash. No root admits its Freeze,
// even with the endorsements of the whole committee (#1495), and the epoch change completes with the chain's own plan. A chain of an older
// tuple keeps the Freeze its binaries ordered (TestTheFreezeOfAnOlderChainIsTheOlderDecodersDomain).
func TestLiveRootsRefuseABodyNoRootInstalls(t *testing.T) {
	fifth := func(id func(peer.ID) string) func(*rulesCluster) abdrc.HandoffApprovalMsg {
		return func(c *rulesCluster) abdrc.HandoffApprovalMsg {
			n := c.fifthMember()
			return c.planWith(n, id(n.PeerConf.ID), nil)
		}
	}
	for name, plan := range map[string]func(*rulesCluster) abdrc.HandoffApprovalMsg{
		"revision": func(c *rulesCluster) abdrc.HandoffApprovalMsg {
			return c.plan(func(b *q3format.BodyV3) { b.Config = q3format.Q3ConfigUTBFinal(b.Network, b.Config.Genesis) })
		},
		"genesis": func(c *rulesCluster) abdrc.HandoffApprovalMsg {
			return c.plan(func(b *q3format.BodyV3) { b.Config = q3format.Q3Config(b.Network, [32]byte{9}) })
		},
		"version 2 body":               (*rulesCluster).planV2,
		"a node ID that is no peer ID": fifth(func(peer.ID) string { return "n1" }),
		"another text of a peer ID":    fifth(otherText),
		"a state summary that is no hash": func(c *rulesCluster) abdrc.HandoffApprovalMsg {
			return c.plan(func(b *q3format.BodyV3) { b.StateSummary = []byte{1} })
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := newRulesClusterOf(t, q3format.Q3ConfigDerived)
			good, bad := c.plan(nil), plan(c)
			for _, r := range c.roots {
				require.ErrorIs(t, r.cm.AcceptHandoffIntent(bad), ErrHandoffApproval)
				require.NoError(t, c.verifyFreeze(r, good), "the control: the same Freeze with the chain's own tuple")
				require.ErrorIs(t, c.verifyFreeze(r, bad), storage.ErrHandoffRecord)
			}
			// a faulty leader's Prepare of the bad body is refused by every honest root in revision 4
			// (TestLiveOneLeaderCannotPrepareASuccessorNoRootInstalls): the good plan is prepared, and no root endorses the bad one
			c.run()
			for _, r := range c.roots {
				require.NoError(t, r.cm.AcceptHandoffIntent(good))
			}
			c.awaitPhase("prepared")
			for _, r := range c.roots {
				require.ErrorIs(t, r.cm.EndorseHandoff(context.Background(), bad), ErrHandoffApproval)
				require.NoError(t, r.cm.EndorseHandoff(context.Background(), good))
			}
			c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
			require.True(t, c.commits(2, 3, 30*time.Second))
		})
	}
}

// The body language of the Freeze is the version gate q3format.FreezeBodyRule, which every Freeze route passes (#1511 final review B1, A2). A
// chain of an older tuple admits, at block admission and on replay alike (VerifyFreezeCompanion is the predicate of both), the domain of the
// older binaries' decoder: a body of revision 2 or 3, with either vote codec of revision 3, whatever its tuple is next to the chain's (the
// installation alone requires the chain's tuple), and never a body of revision 4, which the older decoder refuses. A chain of revision 4
// admits its own tuple only. Each plan's receipts are signed for its own body, so the tuple is the only difference.
func TestTheFreezeOfAnOlderChainIsTheOlderDecodersDomain(t *testing.T) {
	tuples := []struct {
		name  string
		tuple func(uint64, [32]byte) q3format.ProtocolConfig
	}{
		{"revision 2", q3format.Q3Config}, {"revision 3, vote codec 4", q3format.Q3ConfigUTBFinal},
		{"revision 4", q3format.Q3ConfigDerived},
	}
	for _, pin := range tuples {
		t.Run("a chain of "+pin.name, func(t *testing.T) {
			c := newRulesClusterOf(t, pin.tuple)
			for _, body := range tuples {
				plan := c.plan(func(b *q3format.BodyV3) { b.Config = body.tuple(b.Network, b.Config.Genesis) })
				admitted := c.tuple.Derived() == (body.name == "revision 4") && (!c.tuple.Derived() || body.name == pin.name)
				for _, r := range c.roots {
					err := c.verifyFreeze(r, plan)
					if admitted {
						require.NoError(t, err, "a body of %s", body.name)
					} else {
						require.ErrorIs(t, err, storage.ErrHandoffRecord, "a body of %s", body.name)
						require.ErrorIs(t, err, q3format.ErrConfig, "a body of %s", body.name)
					}
				}
			}
		})
	}
}

// bodyID is the identity of a plan's successor body, whatever its version and tuple.
func (c *rulesCluster) bodyID(plan abdrc.HandoffApprovalMsg) []byte {
	if b, err := q3format.DecodeBody(plan.Body); err == nil {
		id := b.Identity()
		return id[:]
	}
	b, err := storage.DecodeHandoffBody(plan.Body)
	require.NoError(c.t, err)
	id := b.Identity()
	return id[:]
}

// verifyFreeze gives a root the Freeze of a plan with the endorsements of the whole committee.
func (c *rulesCluster) verifyFreeze(r *rulesRoot, plan abdrc.HandoffApprovalMsg) error {
	t := c.t
	predecessor, err := r.cm.handoffPredecessor()
	require.NoError(t, err)
	var summary []byte
	if b, err := q3format.DecodeBody(plan.Body); err == nil {
		summary = b.StateSummary
	} else {
		b, err := storage.DecodeHandoffBody(plan.Body)
		require.NoError(t, err)
		summary = b.StateSummary
	}
	id, parent := c.bodyID(plan), bytes.Repeat([]byte{5}, 32)
	record := handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "freeze", Attempt: plan.Attempt, OrderedRound: 42, ActivationRound: 73, PredecessorBodyID: predecessor,
		NextBodyID: id, FrozenID: handoffstate.D4FrozenID(id, summary, parent, plan.Candidate, plan.Attempt, predecessor), SuccessorTRHash: make([]byte, 32)}
	message, err := storage.EndorsementBytes(record)
	require.NoError(t, err)
	signatures := map[string]hex.Bytes{}
	for _, o := range c.roots {
		signatures[o.node.PeerConf.ID.String()], err = o.node.Signer.SignBytes(message)
		require.NoError(t, err)
	}
	companion, err := (storage.FreezeV3Authorization{Version: 3, Body: plan.Body, Parent: parent, Candidate: plan.Candidate, Receipts: plan.Receipts, Signatures: signatures}).Bytes()
	if len(plan.Receipts) == 0 {
		companion, err = (storage.FreezeAuthorization{Version: 1, Body: plan.Body, Parent: parent, Candidate: plan.Candidate, Signatures: signatures}).Bytes()
	}
	require.NoError(t, err)
	_, err = r.cm.blockStore().VerifyFreezeCompanion(record, companion)
	return err
}

// fifthMember is a joining root for the cases of a successor of five.
func (c *rulesCluster) fifthMember() *testutils.TestNode {
	nodes, _ := testutils.CreateTestNodes(c.t, 1)
	c.net.connect(nodes[0].PeerConf.ID)
	return nodes[0]
}

// otherText is a text of the peer ID that decodes to it and isn't its canonical one: the base58 CID.
func otherText(p peer.ID) string { return "z" + peer.ID(peer.ToCid(p).Bytes()).String() }

// The control of the successors with a fifth member: one that every root can install.
func TestLiveEpochChangeWithAFifthMember(t *testing.T) {
	c := newRulesCluster(t)
	c.run()
	fifth := c.fifthMember()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.planWith(fifth, fifth.PeerConf.ID.String(), nil) }))
	c.all(30*time.Second, "every root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second))
}
