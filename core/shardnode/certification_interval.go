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

type certificationObservation struct {
	authorization [32]byte
	roleToken     uint64
}

// certificationInterval holds only local monotonic readings. A duplicate keeps the first reading
// under its role lease. A restart, a new lease, or an evicted observation starts a fresh wait.
// The receive loop can authenticate the next UC while the round is still using the previous one.
type certificationInterval struct {
	wait time.Duration
	mu   sync.Mutex
	seen map[certificationObservation]time.Time
	keys [16]certificationObservation
	next int
}

func (i *certificationInterval) deadline(id [32]byte, token uint64, now time.Time) time.Time {
	key := certificationObservation{authorization: id, roleToken: token}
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

func (r *Round) observeCertification(id [32]byte) {
	if token, active := r.role.Load().current(); active {
		r.certificationInterval.deadline(id, token, time.Now())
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
