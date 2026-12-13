package signerjournal

import (
	"errors"
	"sync"
	"time"

	"go.etcd.io/bbolt"
)

const decisionBatchDelay = 2 * time.Millisecond

type decisionWrite struct {
	check func(Header) error
	apply func(*bbolt.Tx, *Header) error
	done  chan error
}

type decisionBatch struct {
	mu      sync.Mutex
	pending []decisionWrite
}

var errRetryDecisions = errors.New("retry decisions separately")

// writeDecision is called inside a signing section. Close and gate changes wait
// for every section, including requests waiting for their batch's fence commit.
func (j *Journal) writeDecision(check func(Header) error, apply func(*bbolt.Tx, *Header) error) error {
	batch := j.decisions
	if batch == nil {
		return j.write(check, apply)
	}
	write := decisionWrite{check: check, apply: apply, done: make(chan error, 1)}
	batch.mu.Lock()
	batch.pending = append(batch.pending, write)
	if len(batch.pending) == 1 {
		time.AfterFunc(decisionBatchDelay, j.flushDecisions)
	}
	batch.mu.Unlock()
	return <-write.done
}

func (j *Journal) flushDecisions() {
	batch := j.decisions
	batch.mu.Lock()
	defer batch.mu.Unlock()
	pending := batch.pending
	batch.pending = nil
	j.commitDecisions(pending)
}

func (j *Journal) commitDecisions(pending []decisionWrite) {
	if len(pending) == 1 {
		write := pending[0]
		write.done <- j.write(write.check, write.apply)
		return
	}
	err := j.write(nil, func(tx *bbolt.Tx, h *Header) error {
		for _, write := range pending {
			if err := write.check(*h); err != nil {
				return errRetryDecisions
			}
			if err := write.apply(tx, h); err != nil {
				return errRetryDecisions
			}
		}
		return nil
	})
	for _, write := range pending {
		result := err
		if err == errRetryDecisions {
			// The joint transaction rolled back before advancing the fence.
			result = j.write(write.check, write.apply)
		}
		write.done <- result
	}
}
