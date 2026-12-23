package consensus

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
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
}

type checkpointJumpPosition struct {
	epoch, round, jumps uint64
	err                 error
}

func (x *ConsensusManager) checkpointJumpPosition() checkpointJumpPosition {
	if !x.IsCheckpointFollower() {
		return checkpointJumpPosition{}
	}
	store := x.blockStore()
	epoch, round := store.CommittedPosition()
	gap, err := store.ReadCheckpointReplayGap()
	position := checkpointJumpPosition{epoch: epoch, round: round, err: err}
	if gap != nil {
		position.jumps = gap.Gaps
	}
	return position
}

// logCheckpointJump runs only after a verified install publishes its store or
// epoch. The durable count ties the individual installs to an operator status
// sample even when several installs take place between two reads.
func (x *ConsensusManager) logCheckpointJump(ctx context.Context, before checkpointJumpPosition) {
	if before.epoch == 0 {
		return
	}
	after := x.checkpointJumpPosition()
	if err := errors.Join(before.err, after.err); err != nil {
		x.log.WarnContext(ctx, "reading the checkpoint jump count", logger.Error(err))
		return
	}
	if after.jumps > before.jumps {
		x.log.InfoContext(ctx, "installed verified checkpoint recovery jump", "jump", after.jumps,
			"fromEpoch", before.epoch, "fromRound", before.round, "toEpoch", after.epoch, "toRound", after.round)
	}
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

// A checkpoint follower, and any root that restores its lock at the start, must reopen its durable store after such a failure.
var errRecoveryWrite = errors.New("recovery failed after a write")
