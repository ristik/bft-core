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
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

const (
	checkpointStateInterval = 2 * time.Second
	checkpointEpochInterval = 10 * time.Second
)

// checkpointFollow is owned by the consensus loop. A root outside the
// committee may receive no proposals, so it asks for the certificate of the
// last commit, and for the state if it is behind.
// Any other root asks when its round stays open (askWhenStuck).
type checkpointFollow struct {
	activationPeers []peer.ID
	cursor          uint64
	requested       peer.ID // asked for its commit certificate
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
	x.askCommitCert(ctx, now, checkpointStateInterval)
}

// askWhenStuck runs at every local timeout. When all roots stop hard at once, the certificate of the last commit can survive on a root that
// signs nothing until the others have moved on. Nobody sends it to them, so a root whose round has been open for two deadlines asks one
// other root for it, and the next one at each further deadline of the round. A root that is not in the committee asks too: nobody sends it
// anything, and the answer is how it learns of a later epoch.
func (x *ConsensusManager) askWhenStuck(ctx context.Context, now time.Time) {
	if !x.pacemaker.overdue(now) || x.IsCheckpointFollower() {
		return
	}
	x.askCommitCert(ctx, now, maxRoundTimeout)
}

// askCommitCert asks the next root in turn, also while a recovery runs: once the other roots have left this epoch, no state they send
// completes it, and their answer here is what tells this root so. The turn starts after this root's own place in the committee, so that roots asking at the same
// time ask different ones.
func (x *ConsensusManager) askCommitCert(ctx context.Context, now time.Time, wait time.Duration) {
	peers := x.Validators()
	own := uint64(slices.Index(peers, x.id) + 1) /* #nosec G115 not negative */
	for range peers {
		p := peers[(own+x.follow.cursor)%uint64(len(peers))]
		x.follow.cursor++
		if p == x.id {
			continue
		}
		x.follow.requested, x.follow.until = p, now.Add(wait)
		if err := x.net.Send(ctx, &abdrc.CommitCertRequestMsg{NodeId: x.id.String()}, p); err != nil {
			x.log.DebugContext(ctx, "could not ask for the commit certificate", "peer", p, logger.Error(err))
		}
		return
	}
}

// onCommitCertReq answers with the certificate of the last commit. It needs no check: the certificate proves itself.
func (x *ConsensusManager) onCommitCertReq(ctx context.Context, req *abdrc.CommitCertRequestMsg) error {
	peerID, err := peer.Decode(req.NodeId)
	if err != nil {
		return fmt.Errorf("invalid receiver identifier %q: %w", req.NodeId, err)
	}
	state, err := x.blockStore().GetStatusState()
	if err != nil {
		return fmt.Errorf("reading the last commit: %w", err)
	}
	if err := x.net.Send(ctx, &abdrc.CommitCertMsg{CommitQc: state.CommittedHead.CommitQc}, peerID); err != nil {
		return fmt.Errorf("failed to send the commit certificate: %w", err)
	}
	return nil
}

// onCommitCert uses a newer commit certificate this root has asked for. If it kept the blocks up to it with its votes, it replays them as it
// does at the start. A checkpoint follower without them asks the same root for its state (beginPolledRecovery). An error that wraps
// errRecoveryWrite ends the process.
func (x *ConsensusManager) onCommitCert(ctx context.Context, rsp *abdrc.CommitCertMsg, origin messageOrigin, now time.Time) error {
	if !origin.known || origin.from != x.follow.requested || !now.Before(x.follow.until) {
		return nil
	}
	x.follow.requested = "" // one answer per request
	qc := rsp.CommitQc
	if qc == nil || qc.VoteInfo == nil {
		return nil
	}
	installed := x.InstalledRootEpoch()
	if qc.VoteInfo.Epoch > installed && x.acquirer() != nil && x.knownRoot(origin.from) {
		// The requested peer is ahead. Use its answer only to prompt the
		// normal activation fetch, never to replay across an epoch boundary.
		x.acq.note(qc.VoteInfo.Epoch, installed, origin.from, now)
	}
	// A recovery in progress takes its own answers: only the hint above is for it.
	if x.recovery.InRecovery() || qc.VoteInfo.Epoch != installed || !x.newerCommit(qc) {
		return nil
	}
	if err := qc.VerifyWith(x.trustBaseStore); err != nil {
		return fmt.Errorf("verify polled commit certificate: %w", err)
	}
	replayed, err := x.replayToPolled(ctx, qc)
	if errors.Is(err, errRecoveryWrite) {
		return err
	}
	if err != nil {
		x.log.DebugContext(ctx, "the kept blocks do not bring this root to the polled certificate", "certificate", qc.GetRound(), logger.Error(err))
	}
	if replayed || x.recovery.InRecovery() {
		return nil
	}
	if !x.IsCheckpointFollower() {
		if errors.Is(err, errRecoveryNeedsPeer) {
			return x.sendRecoveryRequests(ctx, qc)
		}
		return nil
	}
	return x.sendRecoveryBatch(ctx, []peer.ID{origin.from})
}

// newerCommit reports whether the certificate commits a block above this root's last commit and is not older than its highest certificate.
func (x *ConsensusManager) newerCommit(qc *drctypes.QuorumCert) bool {
	store := x.blockStore()
	return qc.GetCommitRound() > store.CommittedRound() && qc.GetRound() >= store.GetHighQc().GetRound()
}

// beginPolledRecovery uses the commit QC of a newer state a checkpoint follower
// has asked for as a recovery trigger: the normal response path verifies the
// entire head and stages execution of its pending ancestry before it writes
// state. It reports whether the answer began the recovery it is to complete.
func (x *ConsensusManager) beginPolledRecovery(rsp *abdrc.StateMsg, origin messageOrigin) (bool, error) {
	if !x.IsCheckpointFollower() || x.recovery.InRecovery() || !origin.known ||
		rsp == nil || rsp.CommittedHead == nil || rsp.CommittedHead.Block == nil {
		return false, nil
	}
	head, qc := rsp.CommittedHead, rsp.CommittedHead.CommitQc
	if head.Block.Epoch != x.InstalledRootEpoch() || qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != head.Block.Epoch ||
		qc.GetCommitRound() != head.GetRound() || !x.newerCommit(qc) {
		return false, nil
	}
	if err := qc.VerifyWith(x.trustBaseStore); err != nil {
		return false, fmt.Errorf("verify polled peer QC: %w", err)
	}
	if err := rsp.CanRecoverToRound(qc.GetRound()); err != nil {
		return false, err
	}
	return x.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc, poll: true}), nil
}

// replayToPolled brings this root to a verified certificate above its highest one with the blocks it kept with its votes.
func (x *ConsensusManager) replayToPolled(ctx context.Context, qc *drctypes.QuorumCert) (bool, error) {
	kept, ok := x.blockStore().GetDB().(storage.VoteBlockStore)
	if !ok || qc.GetRound() <= x.blockStore().GetHighQc().GetRound() {
		return false, nil
	}
	blocks, err := kept.VoteBlocks(qc.VoteInfo.Epoch)
	if err != nil {
		return false, fmt.Errorf("reading the blocks kept with the votes: %w", err)
	}
	if err := x.replayVotedBlocks(ctx, blocks, qc, true); err != nil {
		return false, err
	}
	x.log.InfoContext(ctx, "replayed the kept blocks to a certificate of another root", "certificate", qc.GetRound(), "committed", x.blockStore().CommittedRound())
	return true, nil
}

var errRecoveryNeedsPeer = errors.New("local replay needs a peer's state")

// A checkpoint follower, and any root that replays the blocks it kept with its votes, must reopen its durable store after such a failure.
var errRecoveryWrite = errors.New("recovery failed after a write")
