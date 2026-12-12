package consensus

import (
	"bytes"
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
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

func TestLiveCheckpointFollowerFollowsAnExecutedHandoff(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	follower := &rulesRoot{node: testutils.NewTestNode(t), trustDB: memorydb.New(), historyDB: memorydb.New(), journalDB: memorydb.New(), utbDB: memorydb.New()}
	id := follower.node.PeerConf.ID
	var signed atomic.Bool
	var received sync.Map
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			switch msg.(type) {
			case *abdrc.ProposalMsg, *abdrc.VoteMsg, *abdrc.TimeoutMsg, *abdrc.HandoffApprovalMsg, *abdrc.HandoffAbortApprovalMsg:
				signed.Store(true)
			}
		}
		if to == id {
			if state, ok := msg.(*abdrc.StateMsg); ok && state.CommittedHead != nil && state.CommittedHead.CommitQc != nil {
				received.Store(state.CommittedHead.GetRound(), state.CommittedHead)
			}
		}
		return false
	})
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "incumbents installed the executed handoff", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	voter := c.roots[0]
	bundle, ok, err := voter.rt.StagedBundle(2)
	require.NoError(t, err)
	require.True(t, ok)
	entry, err := voter.cm.utbStore.Entry(2)
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)

	dir := t.TempDir()
	follower.db, err = storage.NewBoltStorage(filepath.Join(dir, "root.db"))
	require.NoError(t, err)
	t.Cleanup(func() { _ = follower.db.Close() })
	require.NoError(t, follower.db.MarkCheckpointFollower(entryID))
	follower.orch, err = partitions.NewOrchestration(5, filepath.Join(dir, "orchestration.db"), testobservability.Default(t).Logger())
	require.NoError(t, err)
	t.Cleanup(func() { _ = follower.orch.Close() })
	genesis, err := voter.orch.ShardConfigs(1)
	require.NoError(t, err)
	follower.orch.EnableHandoffProfile()
	require.NoError(t, follower.orch.InitGenesisShardConfigs(slices.Collect(maps.Values(genesis))...))
	c.open(follower)
	require.NoError(t, follower.rt.Activate(t.Context(), bundle))
	installed, err := follower.cm.GetState()
	require.NoError(t, err)
	require.Equal(t, bundle.Snapshot.Control.Digest(), installed.CommittedHead.Control.Digest())
	require.Equal(t, []byte(bundle.Snapshot.CommitQc.LedgerCommitInfo.Hash), installed.CommittedHead.Anchor.StateRoot)

	c.runRoot(follower)
	t.Cleanup(follower.stop)
	last := installed.CommittedHead.GetRound()
	for range 2 {
		require.Eventually(t, func() bool {
			state, err := follower.cm.GetState()
			if err != nil || state.CommittedHead.GetRound() <= last || state.CommittedHead.CommitQc == nil {
				return false
			}
			got := state.CommittedHead
			want, ok := received.Load(got.GetRound())
			if !ok {
				return false
			}
			head := want.(*abdrc.CommittedBlock)
			if !bytes.Equal(head.Control.Digest(), got.Control.Digest()) || !bytes.Equal(head.CommitQc.LedgerCommitInfo.Hash, got.CommitQc.LedgerCommitInfo.Hash) {
				return false
			}
			last = got.GetRound()
			return true
		}, 15*time.Second, 50*time.Millisecond, "the follower should install a newer verified head equal to its peer's executed head")
	}
	require.False(t, signed.Load())
}
