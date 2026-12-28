package shardnode

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// PaceSource reads the timing record in the state of a certified block. It holds for the child of that block. ok is false if the chain has no
// record. Such a chain never gets one, so the round does not ask again.
type PaceSource func(ctx context.Context, parent BlockRef) (pace certification.Pace, ok bool, err error)

const (
	// paceReadLimit ends a read of the record that gets no answer. The round holds its lock meanwhile.
	paceReadLimit = 5 * time.Second
	// recordRetryPause is the pause before the client hands over a certificate again whose record could not be read.
	recordRetryPause = 500 * time.Millisecond
)

// errRecordUnread ends the handling of a certificate before the node builds, votes or signs. The certificate counts as not applied, so it is
// handed over again: by the client's loop (recordRetry), or by the admission journal, which repeats every failed delivery itself.
var errRecordUnread = errors.New("the timing record could not be read")

// SetPaceSource makes the round take its waits from the record. use, if set, is told each new value. Call before the first certificate.
func (r *Round) SetPaceSource(source PaceSource, use func(certification.Pace)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.certificationInterval == nil {
		r.certificationInterval = &certificationInterval{}
	}
	r.paceSource, r.onPace = source, use
}

// followPace takes the timing values for the child of parent from the record of the chain: the pace of the builds, the wait before a signature
// and the wait for a silent leader. The roots switch at another moment. The rule for a step of the record keeps both sides compatible meanwhile.
//
// The state root of parent is the certified one. A repeat certificate has the same parent and so the same values. The node makes no block without
// a readable record: it returns errRecordUnread and does not wait here, where the round is locked and newer certificates could not get through.
func (r *Round) followPace(ctx context.Context, parent BlockRef) error {
	if r.paceSource == nil || (r.pace != (certification.Pace{}) && bytes.Equal(r.paceParent, parent.Hash)) {
		return nil
	}
	pace, ok, err := r.readPace(ctx, parent)
	if err != nil {
		r.health.updateVoting(false, err.Error())
		if r.log != nil && (r.paceUnread == nil || !bytes.Equal(r.paceUnread, parent.Hash)) {
			r.log.WarnContext(ctx, "no block or vote until the timing record can be read; trying again", slog.Uint64("block", parent.Number), slog.String("err", err.Error()))
		}
		r.paceUnread = append(Hash{}, parent.Hash...)
		return fmt.Errorf("%w: %w", errRecordUnread, err)
	}
	r.paceUnread = nil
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

func (r *Round) readPace(ctx context.Context, parent BlockRef) (certification.Pace, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, min(r.awaitTimeout, paceReadLimit))
	defer cancel()
	pace, ok, err := r.paceSource(ctx, parent)
	if err == nil && !ok && r.pace != (certification.Pace{}) {
		err = errors.New("it is gone")
	}
	if err == nil && ok {
		err = pace.Check()
	}
	if err != nil {
		return certification.Pace{}, false, fmt.Errorf("reading the timing record in the state of block %d: %w", parent.Number, err)
	}
	return pace, ok, nil
}

// signingBound ends the requests to the signing authority for one signature, the readiness check of a restored process included, after the T2 of
// the timing record: a later signature is of no use to the round.
func (r *Round) signingBound(ctx context.Context) (context.Context, context.CancelFunc) {
	if r.pace.T2 == 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, r.pace.T2)
}

// recordRetry is the certificate that the client's loop hands to the round again, because the timing record could not be read. Only Run uses it.
type recordRetry struct {
	due      <-chan time.Time
	response *certification.CertificationResponse
}

func (c *BFTClient) retryRecordLater(cr *certification.CertificationResponse) {
	c.recordRetry = recordRetry{due: time.After(recordRetryPause), response: cr}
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
