package consensus

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

// openFollowOnlyRoot opens a fifth root from a verified boundary the way `checkpoint-import` publishes one: a store marked as a checkpoint
// follower (so the manager refuses to sign), the chain's genesis orchestration and the boundary's activation installed.
func (c *rulesCluster) openFollowOnlyRoot(t *testing.T, oracle *rulesRoot, bundle q3active.Bundle, entryID [32]byte) *rulesRoot {
	t.Helper()
	return c.importFollowOnlyRoot(t, oracle, []q3active.Bundle{bundle}, entryID, nil)
}

// importFollowOnlyRoot is the import's own sequence: the follower and import marks in one write, the activations of epochs 2..N in order,
// the archive's staged history (stage, when set), and the import's last write. bundles are the activations of epochs 2..N.
func (c *rulesCluster) importFollowOnlyRoot(t *testing.T, oracle *rulesRoot, bundles []q3active.Bundle, entryID [32]byte, stage func(*storage.BoltDB)) *rulesRoot {
	t.Helper()
	follower := &rulesRoot{node: testutils.NewTestNode(t), trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	dir := t.TempDir()
	var err error
	follower.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = follower.db.Close() })
	require.NoError(t, follower.db.MarkCheckpointImport(entryID, uint64(len(bundles))+1))
	follower.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = follower.orch.Close() })
	genesis, err := oracle.orch.ShardConfigs(1)
	require.NoError(t, err)
	follower.orch.EnableHandoffProfile()
	require.NoError(t, follower.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	if c.followersAcquire {
		follower.fetch = c.activationFromPeers()
	}
	c.open(follower)
	for _, bundle := range bundles {
		require.NoError(t, follower.rt.Activate(t.Context(), bundle))
	}
	if stage != nil {
		stage(&follower.db)
	}
	if !c.importUnfinished {
		require.NoError(t, follower.db.FinishCheckpointImport())
	}
	return follower
}

// rootReplay is what a root has committed at a round: the executed root, the control state and the retained record prefix. A genesis-replay
// reference and a checkpoint-started follower must agree on every part of it.
type rootReplay struct {
	Epoch, Round uint64
	Root         []byte
	Control      []byte
	Count        uint64
	Tip          [32]byte
	Records      []rootrecords.Record
	// Duties is what the store could prove of every observer's duty at that commit: the reference's own report, taken as it committed, so
	// the comparison with the follower's is of the same position and not of a report read later.
	Duties []storage.DutyStatus
}

// prefixOf reads the record prefix a store retains.
func prefixOf(store *storage.BlockStore) rootReplay {
	var out rootReplay
	if count, ok := store.RecordCount(); ok {
		out.Count = count
		records, err := store.Records(0, int(count))
		if err == nil {
			out.Records = records
			if count > 0 {
				out.Tip = records[count-1].ID
			}
		}
	}
	return out
}

// replayOf reads a committed block and the record prefix a store retains besides it.
func replayOf(store *storage.BlockStore, block *storage.ExecutedBlock, control []byte) rootReplay {
	out := prefixOf(store)
	out.Epoch, out.Round, out.Root, out.Control = block.BlockData.Epoch, block.BlockData.Round, bytes.Clone(block.RootHash), bytes.Clone(control)
	return out
}

// replayCapture records what a root committed, round by round, as it commits it: a root keeps no block history to read afterwards.
type replayCapture struct {
	mu sync.Mutex
	by map[uint64]rootReplay
	// evm is the certified EVM shard as each commit carried it: what a replay of those rounds has to reproduce.
	evm map[uint64]*storage.ShardInfo
}

func captureCommits(store *storage.BlockStore) *replayCapture {
	c := &replayCapture{by: map[uint64]rootReplay{}, evm: map[uint64]*storage.ShardInfo{}}
	store.SetCommitObserver(func(blocks []*storage.ExecutedBlock) {
		for _, block := range blocks {
			if block.ShardState.Control == nil {
				continue
			}
			replay := replayOf(store, block, block.ShardState.Control.Digest())
			replay.Duties = store.DutiesOrZero()
			c.mu.Lock()
			for _, shard := range block.ShardState.States {
				c.evm[block.BlockData.Round] = shard
			}
			c.by[block.BlockData.Round] = replay
			c.mu.Unlock()
		}
	})
	return c
}

// shardAt is the certified shard as the commit at that round carried it.
func (c *replayCapture) shardAt(round uint64) (*storage.ShardInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	shard, ok := c.evm[round]
	return shard, ok
}

// rounds lists the rounds this store committed, in order.
func (c *replayCapture) rounds() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]uint64, 0, len(c.by))
	for round := range c.by {
		out = append(out, round)
	}
	slices.Sort(out)
	return out
}

// contiguousThrough is the last round a root reached by executing every block in order, starting at the round it was published at, and how
// many times its progress passed over rounds it did not execute.

// requireFollowerAccounting holds a follower's report to what the differential itself saw it install. The differential samples heads, and a
// follower may install rounds between samples, so the relation is a bound: the contiguous round covers at least what was seen, the jump count
// covers at least the seen gaps, and - the property that matters - a follower that reports rounds past its contiguous round must count the jumps
// it took to get there. A follow path that installs a peer's committed head over unexecuted blocks and still reports contiguous progress fails
// the last assertion. The report is read while the follower runs, so the install a sample names may still be in flight: it is polled until the
// report accounts for what the sample saw.
func requireFollowerAccounting(t *testing.T, follower *ConsensusManager, installed []uint64, start, round uint64) {
	t.Helper()
	wantContiguous, wantGaps := contiguousThrough(installed[1:], start)
	require.Eventually(t, func() bool {
		st := follower.CheckpointStatus()
		return st.Round >= round && st.ContiguousRound >= wantContiguous && st.ContiguousRound >= start &&
			st.RecoveryJumps >= wantGaps && st.ContiguousRound <= st.Round &&
			(st.ContiguousRound == st.Round || st.RecoveryJumps > 0)
	}, 10*time.Second, 20*time.Millisecond,
		"the follower reports contiguous round %d and %d jumps after installing round %d (contiguous round %d, %d jumps, round %d)",
		wantContiguous, wantGaps, round, follower.CheckpointStatus().ContiguousRound, follower.CheckpointStatus().RecoveryJumps,
		follower.CheckpointStatus().Round)
}
func contiguousThrough(rounds []uint64, start uint64) (uint64, uint64) {
	last, gaps := start, uint64(0)
	for _, round := range rounds {
		if round <= last {
			continue
		}
		if round > last+1 {
			gaps++
			continue
		}
		last = round
	}
	return last, gaps
}

func (c *replayCapture) at(round uint64) (rootReplay, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	replay, ok := c.by[round]
	return replay, ok
}

// requireSameDuties holds two duty reports equal at a position, naming it.
func requireSameDuties(t *testing.T, want, got []storage.DutyStatus, at string) {
	t.Helper()
	require.Equal(t, len(want), len(got), "duty kinds at %s", at)
	for i := range want {
		require.Equal(t, want[i].Kind, got[i].Kind, "duty %d kind at %s", i, at)
		require.Equal(t, want[i].State, got[i].State, "duty %s state at %s", want[i].Kind, at)
		require.Equal(t, want[i].Work, got[i].Work, "duty %s work at %s", want[i].Kind, at)
		require.Equal(t, want[i].Missing, got[i].Missing, "duty %s missing range at %s", want[i].Kind, at)
	}
}

// owingTheGap is the reference's report as a follower whose jump passed over rounds owes it: the VR duty also names those rounds, which nothing
// replays in this harness. gap is what the follower's store recorded before its report was derived.
func owingTheGap(t *testing.T, reference, follower []storage.DutyStatus, gap *storage.CheckpointReplayGap) []storage.DutyStatus {
	t.Helper()
	want := slices.Clone(reference)
	for i, duty := range follower {
		if duty.Kind != storage.DutyVR || i >= len(want) || gap == nil && duty.State != storage.DutyBackfilling {
			continue
		}
		require.Equal(t, storage.DutyBackfilling, duty.State, "the passed-over rounds are owed: %s", duty.Detail)
		require.NotNil(t, duty.Missing)
		want[i].State, want[i].Missing = duty.State, duty.Missing
	}
	return want
}

// requireSameReplay holds every part of two committed states equal, naming the round they were committed at.
func requireSameReplay(t *testing.T, want, got rootReplay) {
	t.Helper()
	require.Equal(t, want.Round, got.Round)
	require.Equal(t, want.Epoch, got.Epoch, "epoch at round %d", want.Round)
	require.Equal(t, want.Root, got.Root, "committed root at round %d", want.Round)
	require.Equal(t, want.Control, got.Control, "control state at round %d", want.Round)
	require.Equal(t, want.Count, got.Count, "record count at round %d", want.Round)
	require.Equal(t, want.Tip, got.Tip, "record tip at round %d", want.Round)
	require.Equal(t, len(want.Records), len(got.Records), "record prefix length at round %d", want.Round)
	if want.Duties != nil || got.Duties != nil {
		requireSameDuties(t, want.Duties, got.Duties, fmt.Sprintf("round %d", want.Round))
	}
	for i := range want.Records {
		require.Equal(t, want.Records[i], got.Records[i], "record %d of the prefix at round %d", i, want.Round)
	}
}

// TestLiveCheckpointFollowerMatchesAGenesisReplay is the differential: four roots execute the chain from its genesis base, a fifth root starts at
// the verified handoff boundary as a checkpoint follower, and the two agree on the committed root, the control state, the retained record prefix
// and its tip at H and at every suffix commit the follower installs.
func TestLiveCheckpointFollowerMatchesAGenesisReplay(t *testing.T) {
	runGenesisDifferential(t, differentialOptions{suffix: 6, allDutiesAtH: true})
}

// differentialOptions shape one run of the genesis-replay differential.
type differentialOptions struct {
	// suffix is how many commits after H the follower must install and be compared at.
	suffix int
	// beforeBoundary runs on the cluster once the chain is committing and before the first handoff is planned: the fixture hook a case needs.
	beforeBoundary func(*rulesCluster)
	// allDutiesAtH requires every duty to be accounted for at H (the plain handoff). A case whose boundary legitimately carries outstanding
	// work (an open election, a staged primary) sets it false and asserts its own expectation.
	allDutiesAtH bool
}

// differentialRun is what one run left behind, for the case-specific assertions.
type differentialRun struct {
	reference *rulesRoot
	follower  *rulesRoot
	// boundary is the authenticated snapshot the follower started from: the block, its control state and its shard records.
	boundary *abdrc.CommittedBlock
	// epoch is the follower's start epoch (the boundary's successor epoch) and h its round.
	epoch, h uint64
	// rounds are the reference's committed rounds the follower installed, H first.
	installed []uint64
	// executed is the reference's record of every commit, for a case that needs to read one.
	executed *replayCapture
}

// runGenesisDifferential runs the differential and holds the follower to the reference at H and after every suffix commit. It returns the run
// so a case can assert what its fixture made the boundary.
func runGenesisDifferential(t *testing.T, opts differentialOptions) differentialRun {
	t.Helper()
	if opts.suffix == 0 {
		opts.suffix = 6
	}
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	reference := c.roots[0]
	executed := captureCommits(reference.cm.blockStore())
	c.run()
	require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks from its genesis base")
	if opts.beforeBoundary != nil {
		opts.beforeBoundary(c)
	}
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "the incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	const start uint64 = 2
	bundle, ok, err := reference.rt.StagedBundle(start)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := reference.cm.utbStore.Entry(start)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	boundary := prefixOf(reference.cm.blockStore())
	boundary.Duties = reference.cm.CheckpointDuties().Duties
	follower := c.openFollowOnlyRoot(t, reference, bundle, entryID)
	id := follower.node.PeerConf.ID
	var signed atomic.Bool
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			switch msg.(type) {
			case *abdrc.ProposalMsg, *abdrc.VoteMsg, *abdrc.TimeoutMsg, *abdrc.HandoffApprovalMsg, *abdrc.HandoffAbortApprovalMsg:
				signed.Store(true)
			}
		}
		return false
	})
	c.runRoot(follower)
	t.Cleanup(follower.stop)

	// H: the follower starts at exactly the state the reference committed at the boundary round. The boundary's own certificate names that
	// round's root and control state (it is the reference's committed head, staged from the reference's store), and the import installs the
	// record prefix the reference retained when it published the boundary.
	state, err := follower.cm.GetState()
	require.NoError(t, err)
	require.NotNil(t, state.CommittedHead)
	h := state.CommittedHead.Block.Round
	require.Equal(t, start, state.CommittedHead.Block.Epoch)
	require.Equal(t, bundle.Snapshot.Control.Digest(), state.CommittedHead.Control.Digest(), "the follower starts at the boundary's control state")
	require.Equal(t, []byte(bundle.Snapshot.CommitQc.LedgerCommitInfo.Hash), []byte(state.CommittedHead.Anchor.StateRoot),
		"the follower starts at the boundary's committed root")
	gotH := replayOf(follower.cm.blockStore(), &storage.ExecutedBlock{BlockData: state.CommittedHead.Block, RootHash: state.CommittedHead.Anchor.StateRoot},
		state.CommittedHead.Control.Digest())
	require.Equal(t, boundary.Count, gotH.Count, "the import installs the reference's record count at the boundary")
	require.Equal(t, boundary.Tip, gotH.Tip, "the import installs the reference's record tip at the boundary")
	require.Equal(t, boundary.Records, gotH.Records, "the import installs the reference's record prefix at the boundary")

	// The duties: the follower derives what the boundary's state proves, and the report must be the reference's own at H — the incumbents
	// accumulated the same obligations block by block, the follower derives them from the committed state. A difference is a duty the
	// follower cannot account for, which closes voting.
	gotH.Duties = follower.cm.CheckpointDuties().Duties
	requireSameDuties(t, boundary.Duties, gotH.Duties, "H")
	if opts.allDutiesAtH {
		for _, duty := range gotH.Duties {
			require.NotEqual(t, storage.DutyMissing, duty.State, "duty %s is accounted for at H: %s", duty.Kind, duty.Detail)
		}
	}

	// the suffix: every head the follower installs after H is the reference's commit at that round, in every part
	last := h
	installed := []uint64{h}
	for i := 0; i < opts.suffix; i++ {
		var round uint64
		require.Eventually(t, func() bool {
			state, err := follower.cm.GetState()
			if err != nil || state.CommittedHead == nil || state.CommittedHead.Block.Round <= last {
				return false
			}
			round = state.CommittedHead.Block.Round
			return true
		}, 30*time.Second, 25*time.Millisecond, "the follower installs suffix commit %d after round %d", i+1, last)
		want, ok := executed.at(round)
		require.True(t, ok, "the reference committed round %d", round)
		block, err := follower.cm.blockStore().Block(round)
		require.NoError(t, err, "the follower holds the block it committed at round %d", round)
		require.NotNil(t, block.ShardState.Control)
		got := replayOf(follower.cm.blockStore(), block, block.ShardState.Control.Digest())
		gap := follower.cm.blockStore().CheckpointReplayGap()
		got.Duties = follower.cm.CheckpointDuties().Duties
		want.Duties = owingTheGap(t, want.Duties, got.Duties, gap)
		requireSameReplay(t, want, got)
		requireSameDuties(t, want.Duties, got.Duties, fmt.Sprintf("round %d", round))
		// The follower's own accounting of what it executed must agree with the heads it installed: a head installed over blocks it never
		// executed is counted, and the contiguous round stops at the gap, so the follow path cannot pass a jump off as verified replay.
		installed = append(installed, round)
		requireFollowerAccounting(t, follower.cm, installed, h, round)
		last = round
	}
	requireFollowerAccounting(t, follower.cm, installed, h, last)
	require.False(t, signed.Load(), "a checkpoint follower signs no consensus message")
	return differentialRun{reference: reference, follower: follower, boundary: bundle.Snapshot, epoch: start, h: h, installed: installed,
		executed: executed}
}

// proverFunc adapts a function to the manager's CustodyProver.
type proverFunc func(ctx context.Context, stateRoot, blockHash [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error)

func (f proverFunc) ProveCustody(ctx context.Context, stateRoot, blockHash [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
	return f(ctx, stateRoot, blockHash, want)
}

// dutyOf selects one observer's duty from a report.
func dutyOf(report storage.Duties, kind storage.DutyKind) storage.DutyStatus {
	for _, d := range report.Duties {
		if d.Kind == kind {
			return d
		}
	}
	return storage.DutyStatus{}
}

// A checkpoint follower's custody duty is proved against the head's certified EVM state, never assumed: a substituted cursor leaves it
// missing with the range it names, the committed cursor completes it, and an unchanged head does not re-prove.
func TestCheckpointFollowerCustodyDutyIsProvedNotAssumed(t *testing.T) {
	c := newGenesisRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	reference := c.roots[0]
	c.run()
	require.True(t, c.commits(1, 4, 30*time.Second), "the chain commits its first ordinary blocks from its genesis base")
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "the incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	bundle, ok, err := reference.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := reference.cm.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	follower := c.openFollowOnlyRoot(t, reference, bundle, entryID)

	// The proof is only meaningful against a certified EVM state; the harness chain certifies one at its boundary.
	control, _ := follower.cm.blockStore().CommittedControl()
	require.NotNil(t, control)
	stateRoot, blockHash, ok := follower.cm.blockStore().CertifiedEVMHead(control.FrozenParent)
	require.True(t, ok, "the boundary commits a certified EVM state")

	var calls atomic.Int32
	follower.cm.SetCustodyProver(proverFunc(func(_ context.Context, root, block [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
		calls.Add(1)
		require.Equal(t, stateRoot, root, "the reader is asked for the head's certified state root")
		require.Equal(t, blockHash, block, "and for the block that root belongs to")
		return storage.CustodyFacts{Present: true, RecordCursor: want.Count + 1}, nil
	}))
	missing := dutyOf(follower.cm.CheckpointDuties(), storage.DutyCustody)
	require.Equal(t, storage.DutyMissing, missing.State, missing.Detail)
	require.Contains(t, missing.Detail, "consumed")
	require.EqualValues(t, 1, calls.Load())

	// The head has not moved, so the cached proof is the head's: the reader is not asked again, and the report is the same.
	require.Equal(t, missing, dutyOf(follower.cm.CheckpointDuties(), storage.DutyCustody))
	require.EqualValues(t, 1, calls.Load(), "an unchanged head does not re-prove")

	// Facts handed in beside the installed reader are not a proof of the head's obligations: the reader is asked again and its cursor counts.
	follower.cm.SetCustodyFacts(&storage.CustodyFacts{Present: true, StateRoot: stateRoot, BlockHash: blockHash, RecordCursor: dutyWanted(t, control.Pos).Count})
	asserted := dutyOf(follower.cm.CheckpointDuties(), storage.DutyCustody)
	require.Equal(t, storage.DutyMissing, asserted.State, asserted.Detail)
	require.EqualValues(t, 2, calls.Load(), "supplied facts are re-proven, never taken in place of the reader's proof")

	// A proof of the committed cursor completes the duty.
	follower.cm.SetCustodyProver(proverFunc(func(_ context.Context, root, block [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error) {
		calls.Add(1)
		require.Equal(t, stateRoot, root)
		require.Equal(t, blockHash, block)
		require.Equal(t, dutyWanted(t, control.Pos).Count, want.Count)
		return storage.CustodyFacts{Present: true, RecordCursor: want.Count}, nil
	}))
	proved := dutyOf(follower.cm.CheckpointDuties(), storage.DutyCustody)
	require.Equal(t, storage.DutyReconstructed, proved.State, proved.Detail)
	require.EqualValues(t, 3, calls.Load())
}

// dutyWanted is the custody obligation set of a committed source state.
func dutyWanted(t *testing.T, pos []byte) storage.CustodyObligations {
	t.Helper()
	want, err := storage.CustodyObligationsOf(pos)
	require.NoError(t, err)
	return want
}

// Serve only bundles actually staged by the requested peer. The receiving
// root authenticates a fetched activation against its own history.
func (c *rulesCluster) activationFromPeers() func(context.Context, peer.ID, uint64) (q3active.Bundle, error) {
	roots := slices.Clone(c.roots)
	return func(ctx context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error) {
		for _, r := range roots {
			if r.node.PeerConf.ID != from {
				continue
			}
			b, ok, err := r.rt.StagedBundleAt(ctx, epoch)
			if err != nil || !ok {
				return q3active.Bundle{}, fmt.Errorf("root %s does not serve epoch %d yet: %v", from, epoch, err)
			}
			return b, nil
		}
		return q3active.Bundle{}, fmt.Errorf("unknown root %s", from)
	}
}
