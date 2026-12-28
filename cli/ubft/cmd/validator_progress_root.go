package cmd

import (
	"bytes"
	"context"
	"crypto"
	"fmt"
	"math"

	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"

	"github.com/unicitynetwork/bft-go-base/types"
)

func (r *validatorProgressReport) readRoot(ctx context.Context, path string, entries []*types.RootTrustBaseV2, partition types.PartitionID, windows map[[32]byte]uint64) error {
	db, err := storage.OpenBoltStorageReadOnlyContext(ctx, path)
	if err != nil {
		return err
	}
	defer db.Close()
	trust := make(map[uint64]*types.RootTrustBaseV2, len(entries))
	for _, e := range entries {
		trust[e.Epoch] = e
	}
	root, err := db.ReadCommittedRoot(ctx)
	if err != nil {
		return err
	}
	for i := range r.Epochs {
		e := &r.Epochs[i]
		entry := trust[e.Epoch]
		head, shards, err := progressRootLeaderHead(ctx, db, root, entry)
		if err != nil {
			return err
		}
		// every handoff ends its epoch, so the configurations at the epoch's head are those of the whole epoch
		if evm := shards[types.PartitionShardID{PartitionID: partition, ShardID: types.ShardID{}.Key()}]; evm != nil && len(evm.ShardConfHash) == 32 {
			if seconds, ok := windows[[32]byte(evm.ShardConfHash)]; ok {
				e.prepareSeconds = &seconds
			}
		}
		var selector *leader.EpochReputation
		if head.State != nil {
			selector, err = leader.NewEpochReputation(head.State.Genesis, e.Epoch, e.Start, entry.QuorumThreshold, entry.RootNodes,
				func() (leader.LeaderHead, error) { return head, nil })
			if err != nil {
				return err
			}
		}
		stamp, err := e.countRootCuts(ctx, db, entry, selector, head)
		if err != nil {
			return err
		}
		if age := progressAge(r.ObservedAt, stamp); age != nil && (r.RootProgressSeconds == nil || *age < *r.RootProgressSeconds) {
			r.RootProgressSeconds = age
		}
	}
	return nil
}

func progressRootLeaderHead(ctx context.Context, db storage.BoltDB, root *storage.ExecutedBlock, e *types.RootTrustBaseV2) (leader.LeaderHead, map[types.PartitionShardID]*storage.ShardInfo, error) {
	var head leader.LeaderHead
	if err := ctx.Err(); err != nil {
		return head, nil, err
	}
	if root != nil && root.BlockData != nil && root.BlockData.Epoch == e.Epoch && root.CommitQc != nil && root.ShardState.Control != nil {
		if err := verifyProgressRootState(root.GetRound(), root.CommitQc, root.ShardState, e); err != nil {
			return head, nil, err
		}
		return leader.LeaderHead{Round: root.GetRound(), State: root.ShardState.Leader, Sealed: root.ShardState.Control.Phase == "committed"}, root.ShardState.States, ctx.Err()
	}
	raw, err := db.HandoffCheckpoint(e.Epoch + 1)
	if err != nil {
		return head, nil, err
	}
	if len(raw) == 0 {
		return head, nil, ctx.Err()
	}
	b, err := storage.DecodeHandoffCheckpoint(raw)
	if err != nil {
		return head, nil, err
	}
	if err := ctx.Err(); err != nil || b == nil {
		return head, nil, err
	}
	if b.Control == nil || b.Control.Phase != "committed" || b.Control.Epoch != e.Epoch {
		return head, nil, fmt.Errorf("invalid terminal checkpoint for epoch %d", e.Epoch)
	}
	state := storage.ShardStates{Control: b.Control, Leader: b.Leader, States: make(map[types.PartitionShardID]*storage.ShardInfo, len(b.ShardInfo))}
	for _, s := range b.ShardInfo {
		key := types.PartitionShardID{PartitionID: s.Partition, ShardID: s.Shard.Key()}
		if _, ok := state.States[key]; ok || s.IR == nil || s.TR == nil || s.Reference == nil {
			return head, nil, fmt.Errorf("invalid shard in checkpoint for epoch %d", e.Epoch)
		}
		state.States[key] = &storage.ShardInfo{PartitionID: s.Partition, ShardID: s.Shard, IR: s.IR, TR: *s.TR, ShardConfHash: s.ShardConfHash, Reference: *s.Reference}
	}
	if err := verifyProgressRootState(b.GetRound(), b.CommitQc, state, e); err != nil {
		return head, nil, err
	}
	return leader.LeaderHead{Round: b.GetRound(), State: b.Leader, Sealed: true}, state.States, ctx.Err()
}

func verifyProgressRootState(round uint64, qc *rctypes.QuorumCert, state storage.ShardStates, e *types.RootTrustBaseV2) error {
	if err := checkProgressQC(qc, e, true); err != nil {
		return err
	}
	tree, _, err := state.UnicityTree(crypto.SHA256)
	if err != nil {
		return err
	}
	if qc.GetParentRound() != round || !bytes.Equal(qc.LedgerCommitInfo.Hash, tree.RootHash()) {
		return fmt.Errorf("checkpoint at root round %d differs from its commit seal", round)
	}
	return nil
}

// The offline database is trusted. Check the structure and links used by the
// scan without trying to infer a certificate's signing rules from its wire data.
func checkProgressQC(qc *rctypes.QuorumCert, e *types.RootTrustBaseV2, committingSeal bool) error {
	if qc == nil || qc.VoteInfo == nil || qc.LedgerCommitInfo == nil || qc.VoteInfo.Epoch != e.Epoch ||
		(committingSeal && qc.LedgerCommitInfo.NetworkID != e.NetworkID) {
		return fmt.Errorf("missing or out-of-epoch root certificate for epoch %d", e.Epoch)
	}
	return nil
}

func verifyProgressCut(c storage.CutEntry, e *types.RootTrustBaseV2) error {
	if err := storage.VerifyDurableCut(c.Key, c.Cut); err != nil {
		return err
	}
	q, commit := c.Cut.Qc, c.Cut.CommitQc
	if err := checkProgressQC(commit, e, true); err != nil {
		return err
	}
	// The cut's own QC can carry a non-committing seal with network ID zero.
	if err := checkProgressQC(q, e, false); err != nil {
		return err
	}
	if q.GetRound() != c.Key.Round || commit.GetParentRound() != c.Key.Round ||
		!bytes.Equal(q.VoteInfo.CurrentRootHash, c.Key.TreeRoot[:]) || !bytes.Equal(commit.LedgerCommitInfo.Hash, c.Key.TreeRoot[:]) {
		return fmt.Errorf("root cut %d is not bound to its certificates", c.Key.Round)
	}
	return nil
}

// A cut records its own authenticated QC and immediate parent round. A gap
// between unlinked cuts is a coverage gap, even if both cuts are finalized.
func (e *progressEpoch) countRootCuts(ctx context.Context, db storage.BoltDB, trust *types.RootTrustBaseV2,
	selector *leader.EpochReputation, head leader.LeaderHead) (uint64, error) {
	after := storage.CutKey{Network: uint64(trust.NetworkID), Epoch: e.Epoch}
	var prev *storage.CutEntry
	var stamp uint64
	complete := true
	for {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		page, err := db.CutPageContext(ctx, &after, storage.MaxCutPage)
		if err != nil {
			return 0, err
		}
		if len(page) == 0 {
			break
		}
		for i := range page {
			if err := ctx.Err(); err != nil {
				return 0, err
			}
			cut := &page[i]
			if cut.Key.Network != after.Network || cut.Key.Epoch != e.Epoch {
				e.RootComplete = complete && selector != nil && reachesProgressHead(prev, head)
				return stamp, nil
			}
			if prev != nil && cut.Key.Round == prev.Key.Round {
				if cut.Key != prev.Key {
					return 0, fmt.Errorf("conflicting finalized root cuts for epoch %d round %d", e.Epoch, cut.Key.Round)
				}
				continue
			}
			if cut.Cut.CommitQc == nil || cut.Cut.Qc == nil {
				complete = false
				prev = nil
				continue
			}
			if err := verifyProgressCut(*cut, trust); err != nil {
				return 0, fmt.Errorf("root epoch %d round %d: %w", e.Epoch, cut.Key.Round, err)
			}
			parent, round := cut.Cut.Qc.GetParentRound(), cut.Key.Round
			switch {
			case prev != nil && parent == prev.Key.Round && round-parent <= 1<<20:
				known, err := e.countRootEdge(ctx, prev, cut, selector, uint64(len(trust.RootNodes)))
				if err != nil {
					return 0, err
				}
				complete = complete && known
			case prev == nil && parent == e.Start-1 && round >= e.Start && round-parent <= 1<<20 && selector != nil:
				known, err := e.countRootEdge(ctx, nil, cut, selector, uint64(len(trust.RootNodes)))
				if err != nil {
					return 0, err
				}
				complete = complete && known
			default:
				complete = false
			}
			// The cut's own QC binds its block timestamp. The commit seal's
			// timestamp can belong to a later certifying block.
			before := prev
			if before != nil && before.Key.Round != parent {
				before = nil
			}
			if selector != nil && e.rootClass(cut, before, round, uint64(len(trust.RootNodes))) == "ordinary" {
				stamp = max(stamp, cut.Cut.Qc.VoteInfo.Timestamp)
			}
			prev = cut
		}
		after = page[len(page)-1].Key
	}
	e.RootComplete = complete && selector != nil && reachesProgressHead(prev, head)
	return stamp, nil
}

func reachesProgressHead(cut *storage.CutEntry, head leader.LeaderHead) bool {
	if cut == nil {
		return false
	}
	// A historical checkpoint may precede additional committed suffix blocks.
	// The suffix cannot add ordinary rounds once H is in the covered path.
	return cut.Key.Round == head.Round ||
		(head.Sealed && cut.Key.Round >= head.Round && cut.Cut.Control.Phase == "committed")
}

// countRootEdge counts the rounds from the block of prev, the parent, to that of child. It reports whether all of them could be classified.
func (e *progressEpoch) countRootEdge(ctx context.Context, prev, child *storage.CutEntry, selector *leader.EpochReputation, seats uint64) (bool, error) {
	known := true
	first := child.Cut.Qc.GetParentRound() + 1
	for round := first; ; round++ {
		if (round-first)%256 == 0 {
			if err := ctx.Err(); err != nil {
				return false, err
			}
		}
		at := prev
		if round == child.Key.Round {
			at = child
		}
		class := e.rootClass(at, prev, round, seats)
		if selector == nil && class != "handoff" {
			// UTB members alone do not describe the active selector.
			class = "unknown"
		}
		known = known && class != "unknown"
		var c **progressCount
		switch class {
		case "ordinary":
			c = &e.Root
		case "bootstrap":
			c = &e.RootBootstrap
		case "handoff":
			c = &e.RootHandoff
		case "recovery":
			c = &e.RootRecovery
		}
		if c != nil {
			if *c == nil {
				*c = &progressCount{}
			}
			(*c).Rounds++
			if round != child.Key.Round {
				var id string
				if selector != nil && !(at != nil && at.Cut.Control != nil && at.Cut.Control.Phase == "committed") {
					p, err := selector.LeaderAtCut(first-1, round)
					if err == nil {
						id = p.String()
					}
				}
				(*c).miss(id, 1)
			}
		}
		if round == child.Key.Round {
			return known, ctx.Err()
		}
	}
}

// rootClass names the kind of a round by the control state at, which its block left or, if it has no block, its parent.
func (e *progressEpoch) rootClass(at, parent *storage.CutEntry, round, seats uint64) string {
	if at != nil && at.Cut.Control != nil {
		c := at.Cut.Control
		if c.Phase == "committed" || c.Phase == "endorsed" || (c.Phase == "aborted" && c.OrderedRound == round) {
			return "handoff"
		}
		if c.Phase == "prepared" {
			switch over, known := e.prepareOver(c, parent, round); {
			case !known:
				return "unknown"
			case !over:
				return "handoff"
			}
		}
	}
	lag, err := rctypes.LeaderLag(seats)
	if err != nil || round < e.Start {
		return "unknown"
	}
	if offset := round - e.Start; offset < lag {
		return "bootstrap"
	} else if (offset-lag)%leader.RecoverySpacing >= leader.RecoverySpacing-leader.RecoveryRun {
		return "recovery"
	}
	return "ordinary"
}

// prepareOver reports whether the window of the Prepare in c has ended in round, judged as the chain judges it: by the rounds and by the
// certified time of the parent block. known is false where only the time decides and the parent or the window is missing. With a timing record
// the state holds the window that the Prepare was ordered with; else it comes from the installed configuration.
func (e *progressEpoch) prepareOver(c *handoffstate.ControlState, parent *storage.CutEntry, round uint64) (over, known bool) {
	if !storage.PrepareLapsed(c, backoff.Moment{Round: round, ParentTime: math.MaxUint64}) {
		return false, true // the rounds alone keep it open
	}
	if storage.PrepareLapsed(c, backoff.StateMoment(round)) {
		return true, true // no time is recorded, or the next attempt has opened
	}
	if parent == nil || parent.Cut.Qc == nil || parent.Cut.Qc.VoteInfo == nil {
		return false, false
	}
	state, err := rootregistry.DecodeRootState(c.VR)
	if err != nil {
		return false, false
	}
	seconds := state.PrepareSeconds
	if seconds == 0 {
		if e.prepareSeconds == nil {
			return false, false
		}
		seconds = *e.prepareSeconds
	}
	return storage.PrepareLapsed(c, backoff.Moment{Round: round, ParentTime: parent.Cut.Qc.VoteInfo.Timestamp, WindowSeconds: seconds}), true
}
