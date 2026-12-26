package consensus

import (
	"context"
	"log/slog"
	"time"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// beginStep traces a step of the consensus loop (core/steptrace): x.step is the trace its phases are entered in until done is called, and
// the time the message being handled waited in the queue is its queued time. A step begun inside another is a phase of that one and
// writes its own line. done writes the line of a slow step, unless report is false.
func (x *ConsensusManager) beginStep(name string) (_ *steptrace.Trace, done func(ctx context.Context, report bool, attrs ...slog.Attr)) {
	outer := x.step
	inOuter := outer.Phase(name)
	var arrived time.Time
	if x.waited > 0 {
		arrived = time.Now().Add(-x.waited)
	}
	trace := steptrace.Start(name, arrived)
	x.step, x.waited = trace, 0
	return trace, func(ctx context.Context, report bool, attrs ...slog.Attr) {
		x.step = outer
		if report {
			trace.Log(ctx, x.log, attrs...)
		}
		inOuter()
	}
}

// timedUTBRetention enters the write of a finalized trust-base entry as a phase of the manager's current step.
func timedUTBRetention(manager func() *ConsensusManager, retain storage.UTBRetention) storage.UTBRetention {
	return func(qc *drctypes.QuorumCert) error {
		var step *steptrace.Trace
		if x := manager(); x != nil {
			step = x.step
		}
		defer step.Phase("trustBaseEntryStore")()
		err := retain(qc)
		if x := manager(); x != nil && err == nil {
			x.noteEndorsementRetained()
		}
		return err
	}
}

// noteHandoffFinal notes when the committed handoff out of the installed epoch is first seen.
func (x *ConsensusManager) noteHandoffFinal() {
	if x.switcher == nil || !x.handover.final.IsZero() {
		return
	}
	if record, _, ok := x.blockStore().CommittedHandoff(); ok && record.Epoch == x.InstalledRootEpoch() {
		x.handover.final = time.Now()
		x.noteEndorsementRetained() // the certificate may be here already: a replayed state, or a restart
	}
}

// noteEndorsementRetained notes when the root first holds a usable certificate of the successor's entry, which not every certificate that
// carries signatures is.
func (x *ConsensusManager) noteEndorsementRetained() {
	if x.switcher == nil || x.handover.final.IsZero() || !x.handover.certified.IsZero() {
		return
	}
	if qc, err := x.blockStore().HandoffEndorsement(x.InstalledRootEpoch() + 1); err == nil && qc != nil {
		x.handover.certificate(x.handover.from)
	}
}
