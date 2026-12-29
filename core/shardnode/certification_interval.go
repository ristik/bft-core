package shardnode

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

// MinCertifiedBlockIntervalParam is a Go duration in the shard configuration's partition parameters.
const MinCertifiedBlockIntervalParam = certification.MinCertifiedBlockIntervalParam

// MinCertifiedBlockInterval reads the shard's signing policy. An absent parameter or zero is off.
func MinCertifiedBlockInterval(conf *types.PartitionDescriptionRecord) (time.Duration, error) {
	pace, err := certification.PaceOf(conf)
	if err != nil || pace.BlockInterval == 0 {
		return 0, err
	}
	if _, err := certificationWait(pace.BlockInterval, pace.T2); err != nil {
		return 0, err
	}
	return pace.BlockInterval, nil
}

func certificationWait(interval, t2 time.Duration) (time.Duration, error) {
	wait, err := certification.SigningWait(interval)
	if err != nil {
		return 0, err
	}
	if t2 > 0 && wait >= t2 {
		return 0, fmt.Errorf("%s with clock margin (%s) must be shorter than shard T2 (%s)", MinCertifiedBlockIntervalParam, wait, t2)
	}
	return wait, nil
}

// CheckCertifiedBlockInterval reserves time between the parent's root round and T2 for root
// commit/proposal rounds and for UC delivery, shard execution and request collection. The build
// pacer starts from the previous build, so its remaining wait overlaps the signing interval.
// CheckBlockInterval separately covers the follower's timeout when the leader is silent.
func CheckCertifiedBlockInterval(interval, buildInterval, t2, rootBlockRate time.Duration) error {
	if interval == 0 {
		return nil
	}
	wait, err := certificationWait(interval, t2)
	if err != nil {
		return err
	}
	need, err := certification.SigningT2(interval, buildInterval, rootBlockRate)
	if err != nil {
		return err
	}
	if t2 < need {
		return fmt.Errorf("%s: shard T2 %s cannot cover the signing wait %s and build pacing %s with %s reserved for root rounds, delivery and request collection",
			MinCertifiedBlockIntervalParam, t2, wait, buildInterval, need-max(wait, buildInterval))
	}
	return nil
}

// certifiedExecutionParent identifies an execution block independently of the UC, its root seal
// and its next-round assignment. Quiet and bootstrap input records carry no execution block
// hash, so use their certified shard round and state root. Each T2 repeat copies that input
// record exactly. A later quiet shard round can conservatively start a new wait.
type certifiedExecutionParent struct {
	hash       string
	quietRound uint64
	stateRoot  string
}

func executionParentOf(ir *types.InputRecord) certifiedExecutionParent {
	if len(ir.BlockHash) > 0 {
		return certifiedExecutionParent{hash: string(ir.BlockHash)}
	}
	return certifiedExecutionParent{quietRound: ir.RoundNumber, stateRoot: string(ir.Hash)}
}

// certificationInterval holds local monotonic readings. The receive loop keeps recent observations
// while the round retains the observation of the parent it is handling, even if the cache turns over.
// The first verification of the same execution parent counts across a handover. The role lease
// still gates every signature and send, but a new lease does not certify a new block.
type certificationInterval struct {
	wait time.Duration // zero: no wait. Only the round reads and replaces it, under Round.mu.
	mu   sync.Mutex
	seen map[certifiedExecutionParent]time.Time
	keys [16]certifiedExecutionParent
	next int

	// Only the round accesses the held observation, under Round.mu.
	held      certifiedExecutionParent
	heldSince time.Time
}

// hold keeps the observation of the parent that the round handles and returns the deadline under the wait of this moment.
func (i *certificationInterval) hold(parent certifiedExecutionParent, now time.Time) time.Time {
	if i.heldSince.IsZero() || i.held != parent {
		i.held, i.heldSince = parent, i.observe(parent, now)
	}
	return i.heldSince.Add(i.wait)
}

// observe records the parent and returns when it was first observed.
func (i *certificationInterval) observe(parent certifiedExecutionParent, now time.Time) time.Time {
	i.mu.Lock()
	defer i.mu.Unlock()
	if first, ok := i.seen[parent]; ok {
		return first
	}
	if i.seen == nil {
		i.seen = make(map[certifiedExecutionParent]time.Time, len(i.keys))
	}
	if len(i.seen) == len(i.keys) {
		delete(i.seen, i.keys[i.next])
	}
	i.keys[i.next] = parent
	i.next = (i.next + 1) % len(i.keys)
	i.seen[parent] = now
	return now
}

func (r *Round) observeCertification(parent certifiedExecutionParent) {
	if _, active := r.role.Load().current(); active {
		r.certificationInterval.observe(parent, time.Now())
	}
}

// waitToCertify defers the live signature until the authenticated authorization has matured.
// Cancel the speculative vote if a repeat UC replaces it during the wait.
func (r *Round) waitToCertify(ctx context.Context, uc *types.UnicityCertificate, deadline time.Time) error {
	waitCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	if watch := r.watchSupersession; watch != nil {
		defer watch(uc, func() { cancel(errAwaitSuperseded) })()
	}
	if remaining := time.Until(deadline); remaining > 0 {
		timer := time.NewTimer(remaining)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-waitCtx.Done():
		}
	}
	if context.Cause(waitCtx) == errAwaitSuperseded {
		return errAwaitSuperseded
	}
	return waitCtx.Err()
}
