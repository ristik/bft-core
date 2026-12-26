package consensus

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-go-base/types"
)

const proposalWindow = 32
const proposalBytes = 128 << 20

type queuedProposal struct {
	*abdrc.ProposalMsg
	size   int
	failed bool // did not execute, not tried again
}

// The loop owns the queue. An evicted proposal still in a fetch counts
// against its author's share until the worker returns.
func (r *recoveryState) buffer(p *abdrc.ProposalMsg, members int) error {
	author := p.Block.Author
	share := proposalBytes / max(1, members)
	var held *queuedProposal
	if r.active != nil {
		held = r.active.proposal
	}
	if held != nil && held.Block.Author == author && !slices.Contains(r.proposals, held) {
		if held.Block.Round == p.Block.Round {
			return nil
		}
		share -= held.size
	}
	for _, q := range r.proposals {
		if q.Block.Author == author && q.Block.Round == p.Block.Round {
			return nil
		}
	}
	raw, err := types.Cbor.Marshal(p)
	if err != nil {
		return err
	}
	if len(raw) > share {
		return nil // not kept; its certificate still sets the target
	}
	r.proposals = append(r.proposals, &queuedProposal{ProposalMsg: p, size: len(raw)})
	slices.SortStableFunc(r.proposals, func(a, b *queuedProposal) int {
		return cmp.Compare(a.Block.Round, b.Block.Round)
	})
	latest := r.proposals[len(r.proposals)-1].Block.Round
	for _, q := range r.proposals {
		if q.Block.Author == author {
			share -= q.size
		}
	}
	r.proposals = slices.DeleteFunc(r.proposals, func(q *queuedProposal) bool {
		if latest-q.Block.Round >= proposalWindow || share < 0 && q.Block.Author == author {
			if q != held && q.Block.Author == author {
				share += q.size
			}
			return true
		}
		return false
	})
	return nil
}

// A state answer can end at a certified block whose child was already
// received. Start from the executed parent, including a pending one.
func (x *ConsensusManager) nextProposal() (*queuedProposal, error) {
	r := x.recovery
	high := x.blockStore().GetHighQc().GetRound()
	r.proposals = slices.DeleteFunc(r.proposals, func(q *queuedProposal) bool {
		return q.Block.Round <= high
	})
	var refused error
	for _, q := range r.proposals {
		b := q.Block
		if q.failed || b.Epoch != x.trustBase.Load().Epoch || b.GetParentRound() < high || b.Qc != nil && x.checkRecoveryNeeded(b.Qc) != nil {
			continue
		}
		leader, err := x.proposalLeader(b.Round, b.Qc)
		if err == nil && leader.String() == b.Author {
			return q, nil
		}
		if b.Round > r.ToRound() && b.Round == r.proposals[len(r.proposals)-1].Block.Round {
			refused = fmt.Errorf("expected %s to be leader of the round %d", leader, b.Round)
			if err != nil {
				refused = fmt.Errorf("could not determine leader for round %d: %w", b.Round, err)
			}
		}
	}
	return nil, refused
}

// A missed proposal can supply the body a timeout or vote needed before
// the first reply arrives. Handle one ready block in this ingress turn.
// Without one, the timer, the requests and the target stay as they are.
func (x *ConsensusManager) tryJoin(ctx context.Context) error {
	r := x.recovery
	if r.active != nil || !r.joins() {
		return nil
	}
	if q, refused := x.nextProposal(); q == nil {
		return refused
	}
	return x.startJoin(ctx, &recoveryAnswer{done: make(chan error, 1)})
}

func (x *ConsensusManager) startJoin(ctx context.Context, answer *recoveryAnswer) error {
	r := x.recovery
	r.cached = witnessBatch{}
	r.m.Lock()
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	r.m.Unlock()
	a := &recoveryAnswer{rank: answer.rank, sender: answer.sender, done: answer.done}
	return x.join(ctx, a, nil)
}

// Use the answer worker for one proposal at a time. Even a ready block
// returns through the loop so other events can run between executions.
func (x *ConsensusManager) join(ctx context.Context, a *recoveryAnswer, err error) error {
	r := x.recovery
	var refused error
	for {
		var q *queuedProposal
		if q, refused = x.nextProposal(); q == nil {
			// With the target's block held there is nothing left to recover, whatever opened the recovery.
			if target := r.currentTarget(); x.checkRecoveryNeeded(target.qc) == nil {
				return errors.Join(refused, x.finishInstalled(ctx, target.trigger, nil))
			}
			break
		}
		if a.proposal != q {
			ingress := a.rank == 0 && a.proposal == nil
			a.proposal, a.batch, a.evidence = q, witnessBatch{store: x.blockStore()}, storage.StagedEvidence{}
			var pull func(context.Context) error
			pull, err = x.preparePull(a, nil)
			if err == nil && a.done != nil && (!ingress || pull != nil) {
				r.active = a
				if pull == nil {
					a.done <- nil
				} else {
					worker, cancel := context.WithCancel(ctx)
					a.cancel = cancel
					go func() { a.done <- pull(worker) }()
				}
				return nil
			}
			if err == nil && pull != nil {
				err = pull(ctx)
			}
		}
		b := q.Block
		historical := b.Round < x.CurrentRound() || b.Round <= r.ToRound() || b.Round < r.proposals[len(r.proposals)-1].Block.Round
		if err == nil {
			err = x.promoteRecoveryEvidence(x.checkedEvidence(ctx, a.evidence))
		}
		if !historical {
			if err == nil {
				return x.finishInstalled(ctx, q.ProposalMsg, a.batch.data)
			}
			r.Clear()
			x.replayVoteBuffer(ctx)
			return admissionRefused(err)
		}
		if err == nil {
			err = x.ensureBlockEvidence(ctx, x.blockStore(), b, 0)
		}
		if err == nil {
			err = x.processQC(ctx, b.Qc)
		}
		if err == nil {
			x.processTC(ctx, q.LastRoundTc)
			_, err = x.blockStore().AddTimed(b, x.irReqVerifier, nil, a.batch.data)
		}
		if err != nil {
			if errors.Is(err, storage.ErrPersistenceUncertain) {
				r.startTimer()
				return x.recoveryWriteError(err)
			}
			// A later proposal may not need this block. One that does finds its parent missing.
			x.log.WarnContext(ctx, "buffered proposal not executed", slog.Uint64("round", b.Round), logger.Error(err))
			q.failed = true
			continue
		}
		r.proposals = slices.DeleteFunc(r.proposals, func(p *queuedProposal) bool { return p.Block.Round == b.Round })
	}
	x.dropStaleBufferedVotes()
	r.startTimer()
	if x.states.arriving(time.Now()) { // the timer asks again after the pause
		return refused
	}
	return errors.Join(refused, x.sendRecoveryBatch(ctx, r.retry(r.tick())))
}
