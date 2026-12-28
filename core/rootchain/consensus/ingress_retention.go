package consensus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// retainedRequest is the aggregated request of one shard an ingress root holds until the verifier says it is stale (#886 S3). A forward lost
// with a dying round is sent again at the next: T2 being a multiple of the leader cycle otherwise brings every shard retry to the same
// losing phase. It is separate from the proposal buffer, which a proposal clears: neither a transport acknowledgement nor inclusion in an
// uncommitted proposal is a reason to let go of it.
type retainedRequest struct {
	msg    *abdrc.IrChangeReqMsg // signed once: every send carries the shard's proof byte for byte
	sentAt uint64                // the last round it was sent or buffered in: one send per entry per round
	ctx    context.Context       // of all its sends
	stop   context.CancelFunc    // ends them: the request is stale

	mu     sync.Mutex
	active map[peer.ID]struct{} // the leaders a copy is under way to
}

func newRetainedRequest(ctx context.Context, msg *abdrc.IrChangeReqMsg) *retainedRequest {
	r := &retainedRequest{msg: msg, active: make(map[peer.ID]struct{})}
	r.ctx, r.stop = context.WithCancel(ctx)
	return r
}

// maxForwards is how many leaders a request is under way to at a time, one copy to each. A large one can take longer than a round, and more
// copies would slow each other down. With two, one slow or dead leader does not hold the request up.
const maxForwards = 2

// mayForward reports whether a copy may be sent to the leader now.
func (r *retainedRequest) mayForward(to peer.ID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, sending := r.active[to]
	return !sending && len(r.active) < maxForwards
}

// retainedForward is the copy of a request on its way to one leader (network.SendWatch).
type retainedForward struct {
	*retainedRequest
	to peer.ID
}

func (f retainedForward) SendStarted() func(cancelled bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active[f.to] = struct{}{}
	return func(bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.active, f.to)
	}
}

type retainedVerdict int

const (
	retainedValid retainedVerdict = iota
	// retainedUnknown is a request that cannot be judged right now, or one behind a change pending in the pipeline: kept.
	retainedUnknown
	// retainedRefused is a verifier's verdict on the request itself: stale, or never valid. It is not held, and it holds no slot.
	retainedRefused
)

// judgeRetained asks the verifier about a request against the current authenticated state. Every refusal is a verdict on the request (stale,
// or a bad signature, an unknown signer, too few signers, an invalid proof: all judged against the state in hand, none of them time-dependent)
// except these, which say nothing about it: a view that cannot be resolved, no committed state yet, a view not active yet and a change
// pending in the pipeline, its own included while it sits in an uncommitted proposal.
func (x *ConsensusManager) judgeRetained(req *drctypes.IRChangeReq) (retainedVerdict, error) {
	round := x.pacemaker.GetCurrentRound() + 1
	if err := x.refuseFrozenIR(req); err != nil {
		return frozenVerdict(err), err
	}
	resolver := x.resolver()
	if resolver == nil {
		_, err := x.irReqVerifier.VerifyRequest(round, req)
		switch {
		case err == nil:
			return retainedValid, nil
		case errors.Is(err, ErrRequestStateUnavailable):
			return retainedUnknown, err
		}
		return retainedRefused, err
	}
	view, err := resolver.ResolveView(req.Partition, req.Shard, round, storage.PurposeCertify)
	if err != nil {
		return retainedUnknown, err
	}
	_, err = x.irReqVerifier.VerifyIRChangeReqView(view, req)
	return viewVerdict(err), err
}

// frozenVerdict reads the handoff freeze check: only the freeze itself is a verdict on the request, a failed read of the frozen shard is not.
func frozenVerdict(err error) retainedVerdict {
	if errors.Is(err, storage.ErrHandoffFrozen) {
		return retainedRefused
	}
	return retainedUnknown
}

// viewVerdict reads the view-aware verifier. A change pending in the pipeline, its own among them while it sits in an uncommitted proposal,
// is why the copy exists; anything else it refuses cannot hold the shard's slot against a valid request.
func viewVerdict(err error) retainedVerdict {
	switch {
	case err == nil:
		return retainedValid
	case errors.Is(err, storage.ErrPendingChange), errors.Is(err, storage.ErrRequestNotActive):
		return retainedUnknown
	}
	return retainedRefused
}

// retainRequest takes a verified shard request into retention and sends it. The first valid request of a shard stays until it is stale: a
// different one is not a reason to replace it, as IrReqBuffer does not.
func (x *ConsensusManager) retainRequest(ctx context.Context, req *drctypes.IRChangeReq) error {
	verdict, err := x.judgeRetained(req)
	if verdict == retainedRefused {
		return fmt.Errorf("IR change request from partition %s: %w", req.Partition, err)
	}
	key := types.PartitionShardID{PartitionID: req.Partition, ShardID: req.Shard.Key()}
	if old, found := x.retained[key]; found {
		if v, _ := x.judgeRetained(old.msg.IrChangeReq); v != retainedRefused {
			if sameRequest(old.msg.IrChangeReq, req) {
				return nil // duplicates of the held request: the next round sends it anyway
			}
			return fmt.Errorf("%w for partition %s-%s: a valid request is held", ErrEquivocation, req.Partition, req.Shard)
		}
		old.stop()
	}
	msg := &abdrc.IrChangeReqMsg{Author: x.id.String(), IrChangeReq: req}
	if err := x.safety.signRetained(x.trustBase.Load().Epoch, msg, verdict); err != nil {
		return fmt.Errorf("failed to sign IR change request from partition %s: %w", req.Partition, err)
	}
	entry := newRetainedRequest(ctx, msg)
	if x.retained == nil {
		x.retained = make(map[types.PartitionShardID]*retainedRequest)
	}
	x.retained[key] = entry
	if x.log.Enabled(ctx, slog.LevelDebug) && len(req.Requests) > 0 {
		ir := req.Requests[0].InputRecord
		x.log.DebugContext(ctx, "shard request retained", logger.Shard(req.Partition, req.Shard),
			slog.Uint64("requestRound", ir.RoundNumber), slog.String("blockHash", fmt.Sprintf("%x", ir.BlockHash)))
	}
	x.sendRetained(ctx, key, entry)
	return nil
}

func sameRequest(a, b *drctypes.IRChangeReq) bool {
	if a.CertReason != b.CertReason || len(a.Requests) != len(b.Requests) {
		return false
	}
	for i := range a.Requests {
		if same, err := types.EqualIR(a.Requests[i].InputRecord, b.Requests[i].InputRecord); err != nil || !same {
			return false
		}
	}
	return true
}

// forwardRetained is the round-change half of retention: drop what the verifier says is stale, send the rest toward the known next leader.
func (x *ConsensusManager) forwardRetained(ctx context.Context) {
	for key, entry := range x.retained {
		verdict, err := x.judgeRetained(entry.msg.IrChangeReq)
		if verdict == retainedRefused {
			x.log.DebugContext(ctx, "retained IR change request refused by the verifier, dropped", logger.Shard(entry.msg.IrChangeReq.Partition, entry.msg.IrChangeReq.Shard), logger.Error(err))
			entry.stop()
			delete(x.retained, key)
			continue
		}
		x.sendRetained(ctx, key, entry)
	}
}

// sendRetained sends the entry to the next leader, or buffers it if that is this node. An unknown next leader leaves it for a later round.
func (x *ConsensusManager) sendRetained(ctx context.Context, key types.PartitionShardID, entry *retainedRequest) {
	round := x.pacemaker.GetCurrentRound()
	if entry.sentAt == round {
		return
	}
	next, err := x.leaderAfter(round)
	if err != nil {
		x.log.WarnContext(ctx, "no next leader for a retained IR change request", logger.Error(err))
		return
	}
	req := entry.msg.IrChangeReq
	if next != x.id && !entry.mayForward(next) {
		return // a leader it reaches too late keeps it for its next proposal
	}
	entry.sentAt = round
	if next == x.id {
		if err := x.bufferIRChange(req); err != nil {
			x.log.DebugContext(ctx, "retained IR change request not buffered", logger.Shard(req.Partition, req.Shard), logger.Error(err))
		}
		return
	}
	if err := x.net.Send(network.WithSendWatch(entry.ctx, retainedForward{entry, next}), entry.msg, next); err != nil {
		x.log.WarnContext(ctx, "failed to send a retained IR change request", logger.Shard(req.Partition, req.Shard), logger.Error(err))
		return
	}
	x.log.DebugContext(ctx, fmt.Sprintf("IR change request forwarded to %s", next.ShortString()), logger.Shard(req.Partition, req.Shard))
}
