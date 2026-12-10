package consensus

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

const (
	checkpointStateInterval = 2 * time.Second
	checkpointEpochInterval = 10 * time.Second
)

// checkpointFollow is owned by the consensus loop. A root outside the
// committee may receive no proposals, so it asks for ordinary recovery state.
type checkpointFollow struct {
	activationPeers []peer.ID
	cursor          uint64
	requested       peer.ID
	until           time.Time
	// gap is the replay position when the store cannot keep one durably. A bolt store records it itself and outlives a restart; a store that
	// does not is only ever as good as the process, so the report is kept here and read the same way.
	gap atomic.Pointer[storage.CheckpointReplayGap]
}

// noteCheckpointRecoveryInstalled records how the installed recovery reached its head. below is the round the store stood at when it was
// replaced; the blocks between it and the new head are only executed if the state message carried them, so a head above below+1 is a gap. The
// store keeps the gap durably and only ever widens it: contiguous progress stops where the first jump left unexecuted rounds, so neither a
// later adjacent recovery nor a restart can present the jump as replayed state.
func (x *ConsensusManager) noteCheckpointRecoveryInstalled(below, round uint64) {
	if !x.IsCheckpointFollower() || round <= below+1 {
		return
	}
	if recorded, durable := x.blockStore().RecordCheckpointReplay(below, round); durable {
		x.follow.gap.Store(recorded)
	} else {
		x.follow.gap.Store(storage.MergeCheckpointReplayGap(x.follow.gap.Load(), below, round))
	}
	x.log.Warn("checkpoint follower installed a peer head over rounds it did not execute",
		"fromRound", below, "toRound", round, "gaps", gapCount(x.follow.gap.Load()))
}

func gapCount(gap *storage.CheckpointReplayGap) uint64 {
	if gap == nil {
		return 0
	}
	return gap.Gaps
}

// SetCheckpointActivationPeers gives a follower alternate locators for the
// next activation when every root of its installed epoch has gone away.
// Bundles fetched from these peers still pass normal journal authentication.
// Set this before starting Run.
func (x *ConsensusManager) SetCheckpointActivationPeers(peers []peer.ID) {
	if x.IsCheckpointFollower() {
		x.follow.activationPeers = slices.Clone(peers)
	}
}

func (x *ConsensusManager) checkpointStateTicker() (<-chan time.Time, func()) {
	if !x.IsCheckpointFollower() {
		return nil, func() {}
	}
	ticker := time.NewTicker(checkpointStateInterval)
	return ticker.C, ticker.Stop
}

func (x *ConsensusManager) pollCheckpointState(ctx context.Context, now time.Time) {
	if x.recovery.InRecovery() {
		return
	}
	peers := x.Validators()
	for range peers {
		p := peers[x.follow.cursor%uint64(len(peers))]
		x.follow.cursor++
		if p == x.id {
			continue
		}
		x.follow.requested, x.follow.until = p, now.Add(checkpointStateInterval)
		if err := x.sendRecoveryBatch(ctx, []peer.ID{p}); err != nil {
			x.log.DebugContext(ctx, "checkpoint follower could not ask for peer state", "peer", p, logger.Error(err))
		}
		return
	}
}

// beginCheckpointRecovery treats the commit QC of a solicited, newer peer
// state as a recovery trigger. The normal response path verifies the entire
// head and stages execution of its pending ancestry before it writes state.
func (x *ConsensusManager) beginCheckpointRecovery(rsp *abdrc.StateMsg, origin messageOrigin, now time.Time) (bool, error) {
	if !x.IsCheckpointFollower() || x.recovery.InRecovery() || !origin.known || origin.from != x.follow.requested || !now.Before(x.follow.until) ||
		rsp == nil || rsp.CommittedHead == nil || rsp.CommittedHead.Block == nil {
		return false, nil
	}
	x.follow.requested = "" // one candidate response per poll
	head := rsp.CommittedHead
	store := x.blockStore()
	if head.Block.Epoch != x.InstalledRootEpoch() || head.GetRound() <= store.CommittedRound() {
		return false, nil
	}
	qc := head.CommitQc
	if qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != head.Block.Epoch || qc.GetRound() < store.GetHighQc().GetRound() {
		return false, nil
	}
	if err := rsp.CanRecoverToRound(qc.GetRound()); err != nil {
		return false, err
	}
	if err := qc.VerifyWith(x.trustBaseStore); err != nil {
		return false, fmt.Errorf("verify checkpoint follower peer QC: %w", err)
	}
	return x.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc}), nil
}

// A follower that fails after a recovery write must reopen its durable store.
var errCheckpointRecoveryWrite = errors.New("checkpoint follower recovery failed after a write")
