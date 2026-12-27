package consensus

import (
	"context"
	"crypto"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	test "github.com/unicitynetwork/bft-core/internal/testutils"
	"github.com/unicitynetwork/bft-go-base/types"
)

// aheadCluster is four roots whose chain so far was built block by block, every vote and timeout signed by the root's own safety module: an
// EVM block, the Prepare that binds it and the Freeze, on a branch that need not show the commit of the EVM block. Three roots know that
// commit from a certificate outside the branch and have endorsed the handoff; the fourth, lagging, has not seen it.
type aheadCluster struct {
	*rulesCluster
	evm  []byte // block hash of the EVM block the Prepare binds
	head uint64 // round of the Freeze
	// lagging and offline are the roots' places in roots
	lagging, offline int
}

const aheadEVM, aheadPrepare, aheadCommit = 41, 43, 44 // rounds

func (c *aheadCluster) add(b *rctypes.BlockData, roots ...int) {
	c.t.Helper()
	for _, i := range roots {
		raw, err := types.Cbor.Marshal(b)
		require.NoError(c.t, err)
		own := new(rctypes.BlockData)
		require.NoError(c.t, types.Cbor.Unmarshal(raw, own))
		cm := c.roots[i].cm
		_, err = cm.blockStore().Add(own, cm.irReqVerifier)
		require.NoError(c.t, err, "root %d, round %d", i, b.Round)
	}
}

// block is the proposal of the round, by its leader, on top of the block qc certifies.
func (c *aheadCluster) block(round uint64, qc *rctypes.QuorumCert, payload rctypes.Payload) *rctypes.BlockData {
	c.t.Helper()
	payload.Version = 3
	return &rctypes.BlockData{Version: 3, Author: c.roots[c.leaderOf(round)].cm.id.String(), Round: round, Epoch: c.roots[0].cm.InstalledRootEpoch(), Timestamp: max(types.NewTimestamp(), qc.VoteInfo.Timestamp), Qc: qc, Payload: &payload}
}

// certify collects the votes of the roots for a block they executed. No root learns the certificate from it.
func (c *aheadCluster) certify(b *rctypes.BlockData, tc *rctypes.TimeoutCert, roots ...int) *rctypes.QuorumCert {
	c.t.Helper()
	votes := NewVoteRegister()
	var qc *rctypes.QuorumCert
	for _, i := range roots {
		cm := c.roots[i].cm
		executed, err := cm.blockStore().Block(b.Round)
		require.NoError(c.t, err)
		vote, err := cm.safety.MakeVote(executed.BlockData, executed.RootHash, cm.blockStore().GetHighQc(), tc)
		require.NoError(c.t, err, "root %d, round %d", i, b.Round)
		formed, err := votes.InsertVote(vote, cm.trustBase.Load())
		require.NoError(c.t, err)
		if formed != nil {
			qc = formed
		}
	}
	require.NotNil(c.t, qc)
	return qc
}

func (c *aheadCluster) learn(qc *rctypes.QuorumCert, roots ...int) {
	c.t.Helper()
	for _, i := range roots {
		_, err := c.roots[i].cm.blockStore().ProcessQc(qc)
		require.NoError(c.t, err, "root %d, certificate of round %d", i, qc.GetRound())
	}
}

// timeout is the certificate of the round's timeouts, each root's with the highest certificate it knows.
func (c *aheadCluster) timeout(round uint64, previous *rctypes.TimeoutCert, roots ...int) *rctypes.TimeoutCert {
	c.t.Helper()
	votes := NewVoteRegister()
	var tc *rctypes.TimeoutCert
	for _, i := range roots {
		cm := c.roots[i].cm
		msg := abdrc.NewTimeoutMsg(rctypes.NewTimeout(round, cm.InstalledRootEpoch(), cm.blockStore().GetHighQc()), cm.id.String(), previous)
		require.NoError(c.t, cm.safety.SignTimeout(msg, previous), "root %d, round %d", i, round)
		formed, _, err := votes.InsertTimeoutVote(msg, cm.trustBase.Load())
		require.NoError(c.t, err)
		if formed != nil {
			tc = formed
		}
	}
	require.NotNil(c.t, tc)
	return tc
}

func (c *aheadCluster) leaderOf(round uint64) int {
	c.t.Helper()
	leader, err := c.roots[0].cm.leaderSelector.GetLeaderForRound(round)
	require.NoError(c.t, err)
	return slices.IndexFunc(c.roots, func(r *rulesRoot) bool { return r.cm.id == leader })
}

func (c *aheadCluster) committedEVM(i int) []byte {
	c.t.Helper()
	si, err := c.roots[i].cm.ShardInfo(8, types.ShardID{})
	require.NoError(c.t, err)
	return si.LastCR.UC.InputRecord.BlockHash
}

// aheadStart says how the start differs.
type aheadStart struct {
	deadline bool // the attempt has an abort deadline
	noPlan   bool // the lagging root does not hold the operator's plan, as after a restart
	shown    bool // the Freeze follows its parent directly: its certificate shows the commit the lagging root lacks
}

func newAheadCluster(t *testing.T, start aheadStart) *aheadCluster {
	t.Helper()
	c := &aheadCluster{rulesCluster: newRulesClusterWith(t, q3format.Q3ConfigDerived, nil, false, func(c *rulesCluster) { c.localTimeout = time.Second })}
	// the leader of the round after aheadCommit collects its votes and goes offline later; the lagging root leads the round after that
	c.offline, c.lagging = c.leaderOf(aheadCommit+1), c.leaderOf(aheadCommit+2)
	require.NotEqual(t, c.offline, c.lagging)
	all := []int{0, 1, 2, 3}
	online := slices.DeleteFunc(slices.Clone(all), func(i int) bool { return i == c.offline })
	ahead := slices.DeleteFunc(slices.Clone(all), func(i int) bool { return i == c.lagging })
	var approvals []*abdrc.HandoffApprovalMsg
	c.net.setFilter(func(_, _ peer.ID, msg any) bool {
		if m, ok := msg.(*abdrc.HandoffApprovalMsg); ok {
			approvals = append(approvals, m)
		}
		return true // nothing is delivered before the roots run
	})
	plan := c.plan(nil)
	for i, r := range c.roots {
		if i != c.lagging || !start.noPlan {
			require.NoError(t, r.cm.AcceptHandoffIntent(plan))
		}
	}

	// round 41: the EVM block
	si, err := c.roots[0].cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	last := si.LastCR
	ir := &types.InputRecord{Version: 1, PreviousHash: last.UC.InputRecord.Hash, Hash: test.RandomBytes(32), BlockHash: test.RandomBytes(32),
		SummaryValue: []byte{1}, RoundNumber: last.Technical.Round, Epoch: last.Technical.Epoch, Timestamp: last.UC.UnicitySeal.Timestamp}
	c.evm = ir.BlockHash
	b := c.block(aheadEVM, c.roots[0].cm.blockStore().GetHighQc(), rctypes.Payload{Requests: []*rctypes.IRChangeReq{{Partition: 8, CertReason: rctypes.Quorum,
		Requests: []*certification.BlockCertificationRequest{testutils.CreateBlockCertificationRequest(t, ir, 8, c.shard)}}}})
	c.add(b, all...)
	qc := c.certify(b, nil, all...)
	c.learn(qc, all...)

	// round 42 times out, round 43: the Prepare
	tc := c.timeout(aheadEVM+1, nil, online...)
	records, err := c.roots[ahead[0]].cm.handoffRecordsForRound(aheadPrepare, qc)
	require.NoError(t, err)
	require.NotEmpty(t, records)
	b = c.block(aheadPrepare, qc, rctypes.Payload{HandoffRecords: records})
	c.add(b, all...)
	if start.deadline {
		// the rule is one of a validator-registry chain, which selects it for the attempt in the state of the Prepare: here every root's
		// state gets it by hand, and all that follows from it is the executor's
		for _, r := range c.roots {
			executed, err := r.cm.blockStore().Block(aheadPrepare)
			require.NoError(t, err)
			executed.ShardState.Control.CommitDeadlineRounds = vrrules.FreezeCommitExpiryRounds
			tree, _, err := executed.ShardState.UnicityTree(crypto.SHA256)
			require.NoError(t, err)
			executed.RootHash = tree.RootHash()
		}
	}
	prepared := c.certify(b, tc, all...)
	c.learn(prepared, all...)

	// round 44: its certificate commits the Prepare and with it the EVM block. The proposal of round 45, which carries it, is late: rounds
	// 44 and 45 time out, then it reaches the two other online roots and never the lagging one
	b = c.block(aheadCommit, prepared, rctypes.Payload{})
	c.add(b, all...)
	commit := c.certify(b, nil, ahead...)
	tc = c.timeout(aheadCommit+1, c.timeout(aheadCommit, nil, online...), online...)
	c.learn(commit, ahead...)
	for _, i := range ahead {
		require.NoError(t, c.roots[i].cm.EndorseHandoff(context.Background(), plan))
	}
	for i, r := range c.roots {
		for _, a := range approvals {
			if a.Signer != r.cm.id.String() && (i != c.lagging || !start.noPlan) {
				require.NoError(t, r.cm.onHandoffApprovalMsg(context.Background(), a))
			}
		}
	}

	// round 46: the lagging root's block, on the highest certificate it and the timeouts know, the Prepare's
	b = c.block(aheadCommit+2, prepared, rctypes.Payload{})
	c.add(b, all...)
	qc = c.certify(b, tc, online...)
	c.learn(qc, all...)
	c.head, tc = b.Round+1, nil
	if !start.shown { // round 47 times out
		c.head, tc = b.Round+2, c.timeout(b.Round+1, nil, online...)
	}
	// the Freeze
	records, err = c.roots[ahead[0]].cm.handoffRecordsForRound(c.head, qc)
	require.NoError(t, err)
	require.Len(t, records, 2)
	b = c.block(c.head, qc, rctypes.Payload{HandoffRecords: records})
	c.add(b, all...)
	qc = c.certify(b, tc, online...)
	if start.shown {
		c.learn(qc, ahead...)
	} else {
		c.learn(qc, all...)
	}

	require.NotEqual(t, c.evm, c.committedEVM(c.lagging), "the lagging root has not committed the frozen EVM block")
	for _, i := range ahead {
		require.Equal(t, c.evm, c.committedEVM(i))
	}
	executed, err := c.roots[c.lagging].cm.blockStore().Block(c.head)
	require.NoError(t, err)
	require.Equal(t, "endorsed", executed.ShardState.Control.Phase)
	require.Equal(t, start.deadline, executed.ShardState.Control.CommitExpiryRound != 0)
	return c
}

// A root whose vote is needed may lack the commit of the frozen EVM block that the leaders know. The commit record must not stop the chain
// then: the handoff goes on, without an abort (#1772).
func TestCommitRecordOfALeaderAheadDoesNotStopTheChain(t *testing.T) {
	for name, start := range map[string]aheadStart{
		"no deadline": {},
		"no deadline, lagging root without a plan": {noPlan: true},
		"deadline": {deadline: true},
	} {
		t.Run(name, func(t *testing.T) {
			c := newAheadCluster(t, start)
			lagging := c.roots[c.lagging].cm.id.String()
			var mu sync.Mutex
			seen := map[uint64]string{}
			c.net.setFilter(func(_, _ peer.ID, msg any) bool {
				p, ok := msg.(*abdrc.ProposalMsg)
				if !ok || p.Block.Epoch != 1 {
					return false
				}
				mu.Lock()
				defer mu.Unlock()
				if _, known := seen[p.Block.Round]; !known {
					kind := "ordinary"
					if len(p.Block.Payload.HandoffRecords) != 0 {
						if r, err := storage.DecodeOrderedHandoffRecord(p.Block.Payload.HandoffRecords[0]); err == nil {
							kind = r.Kind
						}
					}
					seen[p.Block.Round] = kind
					t.Logf("round %d on %d, lagging leader %t: %s", p.Block.Round, p.Block.GetParentRound(), p.Block.Author == lagging, kind)
				}
				return false
			})
			c.roots = slices.Delete(slices.Clone(c.roots), c.offline, c.offline+1) // offline: it never runs
			c.run()
			c.all(60*time.Second, "every online root is in epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
			mu.Lock()
			defer mu.Unlock()
			for round, kind := range seen {
				require.NotEqual(t, "abort", kind, "round %d", round)
			}
		})
	}
}

// The certificate a proposal carries is applied before its record is judged: when it shows the commit of the frozen EVM block, a root that
// lacked that commit has it by then and votes for the commit record.
func TestCommitRecordIsAcceptedWhenItsCertificateShowsTheCommit(t *testing.T) {
	for name, start := range map[string]aheadStart{"no deadline": {shown: true}, "deadline": {shown: true, deadline: true}} {
		t.Run(name, func(t *testing.T) {
			c := newAheadCluster(t, start)
			leader, lagging := c.roots[c.leaderOf(c.head+1)].cm, c.roots[c.lagging].cm
			require.NotEqual(t, leader, lagging)
			qc := leader.blockStore().GetHighQc()
			records, err := leader.handoffRecordsForRound(c.head+1, qc)
			require.NoError(t, err)
			require.Len(t, records, 1)
			record, err := storage.DecodeOrderedHandoffRecord(records[0])
			require.NoError(t, err)
			require.Equal(t, "commit", record.Kind)
			proposal := &abdrc.ProposalMsg{Block: c.block(c.head+1, qc, rctypes.Payload{HandoffRecords: records})}
			require.NoError(t, leader.safety.Sign(1, proposal))
			lagging.pacemaker.Reset(t.Context(), c.head-1, nil, nil)
			t.Cleanup(lagging.pacemaker.Stop)
			require.NoError(t, lagging.onProposalMsg(t.Context(), proposal))
			require.Equal(t, c.evm, c.committedEVM(c.lagging))
			voted, err := lagging.safety.storage.GetHighestVotedRound()
			require.NoError(t, err)
			require.Equal(t, c.head+1, voted)
		})
	}
}
