package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"log/slog"

	"github.com/ainvaltin/httpsrv"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// ErrSigningFenced is what a signature meets while this root's durable record carries an uncleared conflict (#1611). It is a refusal, not a fault of
// the caller: the root stays up, signs nothing, and reports the conflict until an operator clears it.
var ErrSigningFenced = errors.New("this root is fenced by an uncleared signing conflict")

// refusal is the reading the consensus manager asks for before every signature it releases (consensus.WithSigningRefusal): an uncleared conflict
// refuses it, and so does a record it cannot read, because a root that cannot tell must not sign. It answers from the record's own memory of the
// last line it wrote or read, so a signature costs no file read.
func (l *signingFaultLog) Refusal(uint64) error {
	if l == nil {
		return errors.New("the signing conflict record is not open: this root cannot establish that it may sign")
	}
	active, err := l.Active()
	if err != nil {
		return fmt.Errorf("%w: %w: %v", ErrSigningFenced, consensus.ErrSigningUnavailable, err)
	}
	if active != nil {
		return fmt.Errorf("%w: %w: conflict %s found for epoch %d round %d (%s)", ErrSigningFenced, consensus.ErrSigningConflict,
			active.ID, active.Epoch, active.Round, active.Evidence)
	}
	return nil
}

// gateSigningAtStart is the start's unconditional signing gate (#1611). It asks the record and the retained state before this process is allowed to
// serve, vote or install anything, whatever it was started to do: a start with no --install-handoff-epoch, one whose target is already installed, and
// one whose journal was recovered earlier in this start are all behind it.
//
// While the gate holds, the restricted status is served, because the operator needs to see what fenced the root exactly when the root is fenced. It
// is not a clearance: only `root-node signing-fault clear` releases the record's conflict.
func gateSigningAtStart(ctx context.Context, log *slog.Logger, cm signingState, faults *signingFaultLog, rpcAddr string) error {
	signs, err := startMaySign(cm, faults)
	if err != nil {
		return err
	}
	if signs {
		return nil
	}
	// nothing is served behind the fence but the restricted status, and nothing is signed while it holds
	stop := serveFencedStatus(ctx, log, rpcAddr, faults)
	defer stop()
	return holdSigning(ctx, log, cm, faults, installRetry{first: time.Second, max: time.Minute})
}

// startMaySign is the start's own gate: a record that exists and is uncleared fences this process, an unreadable record or an unreadable retained
// state fences it too, and a retained state that contradicts itself fences it unless an operator has already cleared this very conflict.
func startMaySign(cm signingState, faults *signingFaultLog) (bool, error) {
	active, err := faults.Active()
	if err != nil {
		return false, nil // an unreadable record is not "no conflict": the root stays fenced
	}
	if active != nil {
		return false, nil
	}
	err = cm.CheckSigningContinuity()
	switch {
	case err == nil:
		return true, nil
	case !errors.Is(err, consensus.ErrSigningConflict):
		// The retained state cannot be read yet, which is no evidence of a conflict: a start that holds itself on it would hold a healthy node that
		// has nothing to install for ever. It is re-read where it decides something -- before every signature, and by every installation and resume
		// wait -- and those do wait for it.
		return true, nil
	}
	decided, derr := faults.Decided(faultFromState(cm, err))
	if derr != nil {
		return false, nil // the record cannot be read: the root stays fenced
	}
	return decided, nil
}

// refuseContradictingActivation keeps an activation whose certificate contradicts this root's retained signing state out of the switch: it is the
// check that runs before anything is staged, so a root cannot become a signer of an epoch its own state says it cannot sign in. A record that cannot
// be read fences the root as well; only an activation this root's state agrees with is admitted.
func refuseContradictingActivation(cm signingState, faults *signingFaultLog, b q3active.Bundle) error {
	if faults == nil {
		return fmt.Errorf("%w: the signing conflict record is not open, so this activation cannot be compared and is not installed", ErrSigningFenced)
	}
	if b.Snapshot == nil || b.Snapshot.CommitQc == nil {
		return nil
	}
	err := cm.SigningConflict(b.Snapshot.CommitQc)
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, consensus.ErrSigningConflict):
		return fmt.Errorf("%w: the activation's certificate cannot be compared with the retained signing state yet: %v", ErrSigningFenced, err)
	}
	activated := uint64(0)
	if b.Snapshot.CommitQc.VoteInfo != nil {
		activated = b.Snapshot.CommitQc.VoteInfo.Epoch + 1
	}
	candidate := faultFromCertificate(cm, activated, b.Snapshot.CommitQc, err)
	if decided, derr := faults.Decided(candidate); derr != nil {
		return fmt.Errorf("%w: the signing conflict record cannot be read: %v", ErrSigningFenced, derr)
	} else if decided {
		return nil // an operator has already judged this certificate against this state
	}
	f, rerr := faults.Record(candidate)
	if rerr != nil {
		return fmt.Errorf("recording the signing conflict: %w", rerr)
	}
	return fmt.Errorf("%w: %w: conflict %s (%s)", ErrSigningFenced, consensus.ErrSigningConflict, f.ID, err)
}

// fencedStatusResponse is what a root that signs nothing reports about itself: the conflict that fences it, or the state it could not read, and where
// the record is. It is the operator's view during the hold, and it changes nothing.
type fencedStatusResponse struct {
	Fenced       bool              `json:"fenced"`
	SigningFault *rootSigningFault `json:"signingFault,omitempty"`
	Error        string            `json:"error,omitempty"`
	Record       string            `json:"record"`
}

// fencedStatusHandler is the one answer a fenced root gives: the conflict that fences it, and where its record is.
func fencedStatusHandler(faults *signingFaultLog) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		resp := fencedStatusResponse{Fenced: true, Record: faults.Path()}
		if fault, err := faults.Active(); err != nil {
			resp.Error = err.Error()
		} else {
			resp.SigningFault = fault
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}
}

// serveFencedStatus serves the restricted status of a root the start gate is holding: what fences it, and nothing else. It returns the stop function
// of the server; with no RPC address configured it serves nothing and returns a no-op, so the hold still happens.
func serveFencedStatus(ctx context.Context, log *slog.Logger, addr string, faults *signingFaultLog) func() {
	if addr == "" || faults == nil {
		return func() {}
	}
	warnIfRPCExposed(log, "root", addr)
	mux := http.NewServeMux()
	handler := fencedStatusHandler(faults)
	mux.HandleFunc("GET /api/v1/signing-fault", handler)
	mux.HandleFunc("GET /api/v1/roundInfo", handler)
	fencedCtx, stop := context.WithCancel(ctx)
	go func() {
		_ = httpsrv.Run(fencedCtx, &http.Server{Addr: addr, Handler: mux, ReadTimeout: 3 * time.Second, ReadHeaderTimeout: time.Second,
			WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second})
	}()
	return stop
}
