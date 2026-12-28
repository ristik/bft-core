package shardnode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// PaceSource reads the timing record in the state of a certified block. It holds for the child of that block. ok is false if the chain has no
// record. Such a chain never gets one, so the round does not ask again.
type PaceSource func(ctx context.Context, parent BlockRef) (pace certification.Pace, ok bool, err error)

func (r *Round) setPaceSource(source PaceSource, use func(certification.Pace)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.paceSource, r.onPace = source, use
}

// followPace takes the timing values for the child of parent from the record of the chain: the pace of the builds, the wait before a signature
// and the wait for a silent leader. The roots switch at another moment. The rule for a step of the record keeps both sides compatible meanwhile.
//
// The state root of parent is the certified one. A repeat certificate has the same parent and so the same values. An unreadable record fails
// the delivery of the certificate, like an unreadable head, and the delivery is tried again.
func (r *Round) followPace(ctx context.Context, parent BlockRef) error {
	recorded := r.pace != (certification.Pace{})
	if r.paceSource == nil || (recorded && bytes.Equal(r.paceParent, parent.Hash)) {
		return nil
	}
	readCtx, cancel := context.WithTimeout(ctx, r.awaitTimeout)
	defer cancel()
	pace, ok, err := r.paceSource(readCtx, parent)
	if err == nil && !ok && recorded {
		err = errors.New("it is gone")
	}
	if err == nil && ok {
		err = pace.Check()
	}
	if err != nil {
		return fmt.Errorf("reading the timing record in the state of block %d: %w", parent.Number, err)
	}
	if !ok {
		r.paceSource = nil
		return nil
	}
	r.paceParent = bytes.Clone(parent.Hash)
	if pace == r.pace {
		return nil
	}
	wait, err := certification.SigningWait(pace.BlockInterval)
	if err != nil {
		return err
	}
	r.pace = pace
	r.pacer.interval = pace.BlockInterval
	r.awaitTimeout = certification.FollowerWait(pace.T2)
	r.certificationInterval.wait = wait
	if r.onPace != nil {
		r.onPace(pace)
	}
	return nil
}

// signingBound ends a request to the signing authority after the T2 of the timing record: a later signature is of no use to the round.
func (r *Round) signingBound(ctx context.Context) (context.Context, context.CancelFunc) {
	if r.pace.T2 == 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, r.pace.T2)
}

// rootBlockRateOf is the time between two root blocks that the checks of T2 reserve: two rounds in which a shard request waits.
func rootBlockRateOf(p certification.Pace) time.Duration { return 2 * p.EarlyEnd }

// relayAfter is how long the relay waits for a certificate: its own delay and the interval of the blocks.
func (c *BFTClient) relayAfter() time.Duration {
	return c.relay.after + time.Duration(c.blockInterval.Load())
}

func (c *BFTClient) relayCheckEvery() time.Duration {
	return max(c.relayAfter()/4, 10*time.Millisecond)
}
