package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	dto "github.com/prometheus/client_model/go"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	tbstore "github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// expiryCluster is four live roots of one epoch over a connected mock network, every one restored from the same signed checkpoint: an
// opted-in endorsed handoff (N=24) whose H no root can build, because the Freeze bound an assignment candidate that no root holds and none
// can fetch. The checkpoint sits a few rounds before the Freeze's expiry.
type expiryCluster struct {
	t        *testing.T
	managers []*ConsensusManager
	net      *skewedNet
	freeze   handoffstate.OrderedHandoffRecord
	expiry   uint64
	head     uint64
	dbs      []storage.BoltDB
	shard    *storage.ShardInfo
	// committed records, per root, every block its store commits (round -> control digest and state root), from the commit observer
	mu                     sync.Mutex
	committed              []map[uint64]committedState
	delayProtectedObserver bool
}

type committedState struct {
	control, root []byte
	phase         string
	protected     uint64
}

func newExpiryCluster(t *testing.T, head, roundsToExpiry uint64, rootOnly bool) *expiryCluster {
	t.Helper()
	nodes, infos := testutils.CreateTestNodes(t, 4)
	signers := make(map[string]abcrypto.Signer, len(nodes))
	for _, n := range nodes {
		signers[n.PeerConf.ID.String()] = n.Signer
	}
	trust, err := types.NewTrustBase(5, infos)
	require.NoError(t, err)
	for id, s := range signers {
		require.NoError(t, trust.Sign(id, s))
	}
	_, shardNodes := testutils.CreateTestNodes(t, 1)
	shardConf := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 8, PartitionTypeID: 8, TypeIDLen: 8, UnitIDLen: 256,
		EpochStart: 1, T2Timeout: 5 * time.Second, Validators: shardNodes}
	params := NewConsensusParams()
	params.BlockRate = 90 * time.Millisecond
	params.LocalTimeout = 1000 * time.Millisecond
	params.NetworkProfileVersion = storage.ProfileHandoff
	// Keep proposals queued for slow receivers. The injected leader refusal is the fault in this fixture.
	c := &expiryCluster{t: t, net: newSkewedNet(t), head: head, expiry: head + roundsToExpiry}
	dbs := make([]storage.BoltDB, len(nodes))
	orchs := make([]*partitions.Orchestration, len(nodes))
	for i, n := range nodes {
		obs := testobservability.Default(t)
		dir := t.TempDir()
		db, err := storage.NewBoltStorage(filepath.Join(dir, "root.db"), storage.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = db.Close() })
		orch, err := partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), obs.Logger(), partitions.WithNoSync())
		require.NoError(t, err)
		t.Cleanup(func() { _ = orch.Close() })
		store, err := tbstore.NewTrustBaseStore(memorydb.New(), obs.Logger())
		require.NoError(t, err)
		require.NoError(t, store.Store(trust))
		history, err := trusthistorystore.Open(context.Background(), memorydb.New(), trust, sha256.Sum256([]byte("expiry-live")), trustactivation.Verifier{})
		require.NoError(t, err)
		cm, err := NewConsensusManager(n.PeerConf.ID, store, orch, c.net.connect(n.PeerConf.ID), n.Signer, db, obs, storage.GenesisPins{},
			WithConsensusParams(*params), WithRecoveryProfile2(history))
		require.NoError(t, err)
		require.NoError(t, orch.InitGenesisShardConfigs(shardConf))
		c.managers, dbs[i], orchs[i] = append(c.managers, cm), db, orch
	}

	// The endorsed state, built over the genesis state of the first root (every root has the same genesis).
	checkpoint, shard := liveCheckpoint(t, c.managers[0], signers, head, func(shard *storage.ShardInfo, _ *handoffstate.ControlState) *handoffstate.ControlState {
		pred, err := c.managers[0].handoffPredecessor()
		require.NoError(t, err)
		f := c.expiry - vrrules.FreezeCommitExpiryRounds - 1
		c.freeze = handoffstate.OrderedHandoffRecord{Network: 5, Epoch: 1, Kind: "freeze", OrderedRound: f, ActivationRound: c.expiry + 100,
			PredecessorBodyID: pred, FrozenID: bytes.Repeat([]byte{2}, 32), NextBodyID: bytes.Repeat([]byte{3}, 32), SuccessorTRHash: make([]byte, 32)}
		control := &handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", OrderedRound: f, PredecessorBodyID: pred,
			RecordBytes: c.freeze.Bytes(), PreviousDigest: bytes.Repeat([]byte{1}, 32), FrozenParent: bytes.Clone(shard.IR.BlockHash),
			CommitDeadlineRounds: vrrules.FreezeCommitExpiryRounds, CommitExpiryRound: c.expiry}
		if !rootOnly {
			control.CandidateDigest = bytes.Repeat([]byte{4}, 32) // assignment-bearing: H needs a candidate no root holds
		}
		return control
	})
	c.dbs, c.shard = dbs, shard
	for i, cm := range c.managers {
		s, err := storage.NewFromCheckpoint(crypto.SHA256, checkpoint, dbs[i], orchs[i], cm.log, storage.GenesisPins{}, storage.ProfileHandoff)
		require.NoError(t, err)
		require.NoError(t, s.ConfigureHandoffAuthority(trust))
		cm.storeRef.Store(s)
		c.committed = append(c.committed, map[uint64]committedState{})
		var delayOnce sync.Once
		s.SetCommitObserver(func(blocks []*storage.ExecutedBlock) {
			if i == 0 && c.delayProtectedObserver {
				for _, b := range blocks {
					ctl := b.ShardState.Control
					if ctl.Phase == "aborted" && ctl.ProtectedBlocks == 0 {
						// The store publishes its commit before invoking this observer.
						delayOnce.Do(func() { time.Sleep(500 * time.Millisecond) })
					}
				}
			}
			c.mu.Lock()
			defer c.mu.Unlock()
			for _, b := range blocks {
				ctl := b.ShardState.Control
				c.committed[i][b.GetRound()] = committedState{control: ctl.Digest(), root: bytes.Clone(b.RootHash), phase: ctl.Phase, protected: ctl.ProtectedBlocks}
			}
		})
	}
	return c
}

// liveCheckpoint is the committed checkpoint at round head of epoch 1 that live roots are restored from, signed by the given roots: a
// certified shard over the genesis state of cm, and the control state the caller gives (nil keeps the genesis one).
// liveCheckpoint stages a verified boundary at head: the seed block and its execution, then the head block with the shard's certificate. A
// non-nil control hook rewrites the head's control state.
func liveCheckpoint(t *testing.T, cm *ConsensusManager, signers map[string]abcrypto.Signer, head uint64,
	control func(*storage.ShardInfo, *handoffstate.ControlState) *handoffstate.ControlState) (*abdrc.CommittedBlock, *storage.ShardInfo) {
	t.Helper()
	// A seed block executed over the genesis picks up the configured shard (as the leader fixtures do); its state is the base.
	seedStore := cm.blockStore()
	_, err := seedStore.Add(&rctypes.BlockData{Version: 3, Round: 2, Epoch: 1, Timestamp: types.NewTimestamp(), Qc: seedStore.GetHighQc(),
		Payload: &rctypes.Payload{Version: 3}}, nil)
	require.NoError(t, err)
	seed, err := seedStore.Block(2)
	require.NoError(t, err)
	state := seed.ShardState
	key := types.PartitionShardID{PartitionID: 8, ShardID: types.ShardID{}.Key()}
	shard := *state.States[key]
	ir := *shard.IR
	ir.BlockHash, ir.Hash = bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{0x37}, 32)
	// a certified EVM block of a positive shard round, as a checkpoint descriptor (amended revision 4) requires
	if ir.RoundNumber == 0 {
		ir.RoundNumber, shard.TR.Round = shard.TR.Round, shard.TR.Round+1
		confs, err := cm.orchestration.ShardConfigs(2)
		require.NoError(t, err)
		if ids, err := storage.IndependentEVMIdentities(confs[key]); err == nil && len(ids) > 1 {
			shard.TR.Leader = identityfix.OrderLeader(confs[key], ids, shard.AssignmentStart, shard.TR.Round)
		}
		if ir.SummaryValue == nil {
			ir.SummaryValue = []byte{}
		}
		if ir.Timestamp == 0 {
			ir.Timestamp = types.NewTimestamp()
		}
	}
	shard.IR, shard.RootHash = &ir, bytes.Clone(ir.Hash)
	// certified by the seal of the block before the head and not changed since
	ts := types.NewTimestamp()
	shard.Reference = rctypes.ShardReference{Round: head - 1, Time: ts, Epoch: 1}
	state.States = map[types.PartitionShardID]*storage.ShardInfo{key: &shard}
	if control != nil {
		state.Control = control(&shard, state.Control)
	}
	tree, shardTrees, err := state.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	cfg, err := cm.trustBaseStore.SigningConfig(1)
	require.NoError(t, err)
	sign := func(vote *rctypes.RoundInfo, commit []byte, committedRound uint64) *rctypes.QuorumCert {
		h, err := vote.Hash(crypto.SHA256)
		require.NoError(t, err)
		seal := &types.UnicitySeal{Version: 1, NetworkID: 5, PreviousHash: h, Hash: commit}
		if commit != nil {
			seal.RootChainRoundNumber, seal.Epoch, seal.Timestamp = committedRound, 1, vote.Timestamp
		}
		msg, err := seal.SigBytes()
		require.NoError(t, err)
		qc := &rctypes.QuorumCert{VoteInfo: vote, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}, Envelope: cfg.Envelope()}
		for id, s := range signers {
			sig, err := s.SignBytes(msg)
			require.NoError(t, err)
			qc.Signatures[id] = sig
		}
		return qc
	}
	parentQC := sign(&rctypes.RoundInfo{RoundNumber: head - 1, ParentRoundNumber: head - 2, Epoch: 1, Timestamp: ts,
		CurrentRootHash: bytes.Repeat([]byte{9}, 32)}, nil, 0)
	block := &rctypes.BlockData{Version: 3, Round: head, Epoch: 1, Timestamp: ts, Qc: parentQC, Payload: &rctypes.Payload{Version: 3}}
	qc := sign(&rctypes.RoundInfo{RoundNumber: head, ParentRoundNumber: head - 1, Epoch: 1, Timestamp: ts, CurrentRootHash: tree.RootHash()}, nil, 0)
	commitQC := sign(qc.VoteInfo, tree.RootHash(), head)
	// the shard's certificate of the head: without it a root that falls behind cannot recover from the others
	uc := &types.UnicityCertificate{Version: 1, InputRecord: shard.IR, ShardConfHash: shard.ShardConfHash, UnicitySeal: commitQC.LedgerCommitInfo}
	uc.TRHash, err = shard.TR.Hash()
	require.NoError(t, err)
	uc.ShardTreeCertificate, err = shardTrees[8].Certificate(shard.ShardID)
	require.NoError(t, err)
	uc.UnicityTreeCertificate, err = tree.Certificate(8)
	require.NoError(t, err)
	uc.UnicitySeal.Signatures = commitQC.Signatures
	checkpoint := &abdrc.CommittedBlock{Block: block, Qc: qc, CommitQc: commitQC, Control: state.Control,
		ShardInfo: []abdrc.ShardInfo{{Partition: 8, T2Timeout: shard.T2Timeout, RootHash: shard.RootHash, PrevEpochStat: shard.PrevEpochStat,
			Stat: shard.Stat, PrevEpochFees: shard.PrevEpochFees, Fees: shard.Fees, UC: uc, TR: &shard.TR, IR: shard.IR, IRTR: shard.TR, ShardConfHash: shard.ShardConfHash, Reference: &shard.Reference, AssignmentStart: shard.AssignmentStart}}}
	return checkpoint, &shard
}

func (c *expiryCluster) leaderOf(round uint64) int {
	id, err := c.managers[0].leaderSelector.GetLeaderForRound(round)
	require.NoError(c.t, err)
	for i, cm := range c.managers {
		if cm.id == id {
			return i
		}
	}
	c.t.Fatalf("no leader for round %d", round)
	return -1
}

func (c *expiryCluster) run() {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for _, cm := range c.managers {
		wg.Add(1)
		go func(cm *ConsensusManager) {
			defer wg.Done()
			_ = cm.Run(ctx)
		}(cm)
		go func(cm *ConsensusManager) { // nobody consumes the certificates otherwise
			for {
				select {
				case <-ctx.Done():
					return
				case <-cm.certResultCh:
				}
			}
		}(cm)
	}
	c.t.Cleanup(func() { cancel(); wg.Wait() })
}

func stallCount(t *testing.T, x *ConsensusManager, phase string) float64 {
	var m dto.Metric
	require.NoError(t, x.handoffStallCnt.WithLabelValues(phase).Write(&m))
	return m.GetCounter().GetValue()
}

// Multi-root (live managers, real executor, signed votes): before the cutoff every leader fails to build H and proposes ordinary blocks; at
// the expiry round the leader whose local trial refuses the mandatory Abort signs nothing (no ordinary fallback), its round times out, and
// the next leader orders the same Freeze-bound Abort, which the old root QC commits on all four roots to one state. The two protected
// ordinary blocks follow and every root reports the expiry Abort in its status.
func TestLiveRootsCommitTheExpiryAbortPastAFaultyLeader(t *testing.T) {
	c := newExpiryCluster(t, 40, 3, false)
	c.delayProtectedObserver = true
	faulty := c.leaderOf(c.expiry)
	refusal := errors.New("forced expiry trial refusal")
	c.managers[faulty].handoffTrial = func(b *rctypes.BlockData) error {
		if len(b.Payload.HandoffRecords) != 0 {
			return refusal
		}
		return nil
	}
	type proposal struct {
		author  string
		round   uint64
		records int
	}
	var mu sync.Mutex
	var proposals []proposal
	c.net.setFilter(func(_, _ peer.ID, msg any) bool {
		if p, ok := msg.(*abdrc.ProposalMsg); ok && p.Block != nil && p.Block.Payload != nil {
			mu.Lock()
			proposals = append(proposals, proposal{p.Block.Author, p.Block.Round, len(p.Block.Payload.HandoffRecords)})
			mu.Unlock()
		}
		return false
	})
	c.run()

	// done once every root has committed the Abort and both protected blocks
	abortRound := func(cm *ConsensusManager) uint64 {
		d := cm.HandoffDeadline()
		if d == nil || d.Phase != "aborted" || d.ProtectedBlocks != 0 {
			return 0
		}
		return d.OrderedRound
	}
	require.Eventually(t, func() bool {
		for _, cm := range c.managers {
			if abortRound(cm) == 0 {
				return false
			}
		}
		// A committed store can be visible before its observer has run.
		// Wait for the same Abort and final protected-block rounds in all
		// four observations before comparing their recorded state digests.
		ordered := abortRound(c.managers[0])
		c.mu.Lock()
		defer c.mu.Unlock()
		var lastProtected uint64
		for round, state := range c.committed[0] {
			if state.phase == "aborted" && state.protected == 0 && (lastProtected == 0 || round < lastProtected) {
				lastProtected = round
			}
		}
		if lastProtected == 0 {
			return false
		}
		for _, observed := range c.committed {
			if _, ok := observed[ordered]; !ok {
				return false
			}
			if _, ok := observed[lastProtected]; !ok {
				return false
			}
		}
		return true
	}, 60*time.Second, 50*time.Millisecond, "every root commits and observes the expiry Abort and its protected blocks")

	ordered := abortRound(c.managers[0])
	require.Greater(t, ordered, c.expiry, "the faulty leader's expiry round produced no block")
	for i, cm := range c.managers {
		d := cm.HandoffDeadline()
		require.Equal(t, "expiry_abort", d.Outcome)
		require.Equal(t, c.expiry, d.CommitExpiryRound)
		require.Equal(t, ordered, d.OrderedRound, "root %d", i)
		require.Equal(t, c.freeze.Attempt, d.Attempt)
		committed, err := cm.blockStore().GetState()
		require.NoError(t, err)
		require.Greater(t, committed.CommittedHead.Block.Round, ordered)
	}
	// Every root's commit observer saw the Abort's block and the block that consumed the last protected turn: at each round all four
	// committed, they hold one control digest and one state root (astra review of #1398, P3).
	c.mu.Lock()
	common := 0
	var protectedDone uint64
	for round, first := range c.committed[0] {
		for i := 1; i < len(c.committed); i++ {
			other, ok := c.committed[i][round]
			if !ok {
				first.root = nil
				break
			}
			require.Equal(t, first.control, other.control, "root %d at committed round %d", i, round)
			require.Equal(t, first.root, other.root, "root %d at committed round %d", i, round)
		}
		if first.root != nil {
			common++
			if first.phase == "aborted" && first.protected == 0 && (protectedDone == 0 || round < protectedDone) {
				protectedDone = round
			}
		}
	}
	abort, ok := c.committed[0][ordered]
	c.mu.Unlock()
	require.True(t, ok, "the Abort's block was committed through the observer")
	require.Equal(t, "aborted", abort.phase)
	require.EqualValues(t, 2, abort.protected)
	for i := range c.committed {
		c.mu.Lock()
		_, atAbort := c.committed[i][ordered]
		_, atDone := c.committed[i][protectedDone]
		c.mu.Unlock()
		require.True(t, atAbort && atDone, "root %d committed the Abort and the last protected block through its observer", i)
	}
	require.NotZero(t, protectedDone)
	require.Greater(t, protectedDone, ordered)
	require.GreaterOrEqual(t, common, 3, "the Abort and both protected blocks are common committed rounds")
	require.GreaterOrEqual(t, stallCount(t, c.managers[faulty], handoffStallExpiryAbort), 1.0, "the faulty leader surfaced the fault")
	require.GreaterOrEqual(t, refusedCount(t, c.managers[faulty], "abort", handoffRefusedLocal), 1.0)
	builds := 0.0
	for _, cm := range c.managers {
		builds += stallCount(t, cm, handoffStallCommitBuild)
	}
	require.GreaterOrEqual(t, builds, 1.0, "before the cutoff the leaders reported the Commit they could not build")

	mu.Lock()
	defer mu.Unlock()
	sawAbort := false
	for _, p := range proposals {
		switch {
		case p.round >= c.expiry && p.round < ordered:
			t.Fatalf("round %d before the ordered Abort carries a proposal (author %s, %d records)", p.round, p.author, p.records)
		case p.round == ordered:
			require.Equal(t, 2, p.records, "the expiry Abort and its companion")
			sawAbort = true
		case p.round < c.expiry:
			require.Zero(t, p.records, "no H can be built before the cutoff")
		}
	}
	require.True(t, sawAbort)
	for _, p := range proposals {
		if p.author == c.managers[faulty].id.String() {
			require.False(t, p.round >= c.expiry && p.round <= ordered, "the faulty leader signed no proposal at or past the cutoff before the Abort")
		}
	}
}

// B's reconstruction under the opted-in rule: a leader that holds no plan and no VR certificate builds H from the authenticated Freeze and
// its verified retained inputs (a root-only Freeze: the frozen shard's unchanged technical record), and its own executor admits it. Before
// the cutoff a refused H still leaves an ordinary proposal (#1306); the cutoff only removes that fallback.
func TestLeaderReconstructsHFromTheAuthenticatedFreezeBeforeExpiry(t *testing.T) {
	for _, refused := range []bool{false, true} {
		t.Run(map[bool]string{false: "admitted", true: "refused"}[refused], func(t *testing.T) {
			c := newExpiryCluster(t, 40, 3, true)
			round := c.head + 1
			i := c.leaderOf(round)
			cm := c.managers[i]
			// the successor body is retained (the evidence a committing vote reads); nothing else is
			require.NoError(t, c.dbs[i].StoreHandoffBody(c.freeze.NextBodyID, bytes.Repeat([]byte{0x6b}, 64)))
			records, err := cm.handoffRecordsForRound(round, cm.blockStore().GetHighQc())
			require.NoError(t, err)
			require.Len(t, records, 1)
			h, err := storage.DecodeOrderedHandoffRecord(records[0])
			require.NoError(t, err)
			tr, err := c.shard.TR.Hash()
			require.NoError(t, err)
			require.Equal(t, "commit", h.Kind)
			require.Equal(t, round, h.OrderedRound)
			require.Equal(t, c.freeze.FrozenID, h.FrozenID)
			require.Equal(t, c.freeze.NextBodyID, h.NextBodyID)
			require.Equal(t, tr, h.SuccessorTRHash, "a root-only H commits the frozen shard's unchanged technical record")
			require.Zero(t, stallCount(t, cm, handoffStallCommitBuild))

			sent := make(chan *abdrc.ProposalMsg, 8)
			c.net.setFilter(func(_, _ peer.ID, msg any) bool {
				if p, ok := msg.(*abdrc.ProposalMsg); ok {
					sent <- p
				}
				return true // nobody else runs
			})
			if refused {
				cm.handoffTrial = func(*rctypes.BlockData) error { return errors.New("forced Commit refusal") }
			}
			cm.pacemaker.Reset(context.Background(), c.head, nil, nil)
			t.Cleanup(cm.pacemaker.Stop)
			cm.processNewRoundEvent(context.Background())
			var p *abdrc.ProposalMsg
			select {
			case p = <-sent:
			case <-time.After(5 * time.Second):
				t.Fatal("no proposal")
			}
			require.Equal(t, round, p.Block.Round)
			require.Less(t, round, c.expiry)
			if !refused {
				require.Len(t, p.Block.Payload.HandoffRecords, 1, "the real trial admits the reconstructed H")
				require.Equal(t, records[0], p.Block.Payload.HandoffRecords[0])
				return
			}
			require.Empty(t, p.Block.Payload.HandoffRecords, "before the cutoff the ordinary proposal remains")
			require.EqualValues(t, 1, refusedCount(t, cm, "commit", handoffRefusedLocal))
			require.Zero(t, stallCount(t, cm, handoffStallExpiryAbort))
		})
	}
}
