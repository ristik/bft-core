package shardnode

import (
	"context"
	"fmt"
	"math"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-go-base/types"
)

// MinCertifiedBlockIntervalParam is a Go duration in the shard configuration's partition parameters.
const MinCertifiedBlockIntervalParam = "min_certified_block_interval"

// MinCertifiedBlockInterval reads the shard's signing policy. An absent parameter or zero is off.
func MinCertifiedBlockInterval(conf *types.PartitionDescriptionRecord) (time.Duration, error) {
	value, ok := conf.PartitionParams[MinCertifiedBlockIntervalParam]
	if !ok {
		return 0, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", MinCertifiedBlockIntervalParam, err)
	}
	if _, err := certificationWait(d, conf.T2Timeout); err != nil {
		return 0, err
	}
	return d, nil
}

func certificationWait(interval, t2 time.Duration) (time.Duration, error) {
	// Allow a fast monotonic clock by the same 100 ppm premise as the root VR residence rule.
	const rateDenominator = 10_000
	if interval < 0 {
		return 0, fmt.Errorf("%s must be nonnegative", MinCertifiedBlockIntervalParam)
	}
	margin := interval / rateDenominator
	if interval%rateDenominator != 0 {
		margin++
	}
	if interval > math.MaxInt64-margin {
		return 0, fmt.Errorf("%s is too large", MinCertifiedBlockIntervalParam)
	}
	wait := interval + margin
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
	const deliveryAndCollection = time.Second
	if rootBlockRate <= 0 || rootBlockRate > (math.MaxInt64-deliveryAndCollection)/2 {
		return fmt.Errorf("%s requires a valid root block rate, got %s", MinCertifiedBlockIntervalParam, rootBlockRate)
	}
	headroom := 2*rootBlockRate + deliveryAndCollection
	if t2 < headroom || max(wait, buildInterval) > t2-headroom {
		return fmt.Errorf("%s: shard T2 %s cannot cover the signing wait %s and build pacing %s with %s reserved for root rounds, delivery and request collection",
			MinCertifiedBlockIntervalParam, t2, wait, buildInterval, headroom)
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

type certificationObservation struct {
	parent    certifiedExecutionParent
	roleToken uint64
}

// certificationInterval holds local monotonic readings. The receive loop keeps recent observations
// while the round retains the deadline of the parent it is handling, even if the cache turns over.
type certificationInterval struct {
	wait time.Duration
	mu   sync.Mutex
	seen map[certificationObservation]time.Time
	keys [16]certificationObservation
	next int

	// Only the round accesses the held deadline, under Round.mu.
	held         certificationObservation
	heldDeadline time.Time
}

func (i *certificationInterval) hold(parent certifiedExecutionParent, token uint64, now time.Time) time.Time {
	key := certificationObservation{parent: parent, roleToken: token}
	if i.heldDeadline.IsZero() || i.held != key {
		i.held = key
		i.heldDeadline = i.deadline(parent, token, now)
	}
	return i.heldDeadline
}

func (i *certificationInterval) deadline(parent certifiedExecutionParent, token uint64, now time.Time) time.Time {
	key := certificationObservation{parent: parent, roleToken: token}
	i.mu.Lock()
	defer i.mu.Unlock()
	if first, ok := i.seen[key]; ok {
		return first.Add(i.wait)
	}
	if i.seen == nil {
		i.seen = make(map[certificationObservation]time.Time, len(i.keys))
	}
	if len(i.seen) == len(i.keys) {
		delete(i.seen, i.keys[i.next])
	}
	i.keys[i.next] = key
	i.next = (i.next + 1) % len(i.keys)
	i.seen[key] = now
	return now.Add(i.wait)
}

func (r *Round) observeCertification(parent certifiedExecutionParent) {
	if token, active := r.role.Load().current(); active {
		r.certificationInterval.deadline(parent, token, time.Now())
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
