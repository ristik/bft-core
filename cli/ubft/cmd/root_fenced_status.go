package cmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"sort"
	"sync"
	"time"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

var (
	// ErrSigningFenced is what a signature meets while this root's durable record carries an uncleared conflict, or cannot be read (#1611). It is a
	// refusal, not a fault of the caller: the root stays up, signs nothing, and reports the conflict until an operator clears it.
	ErrSigningFenced = errors.New("this root is fenced by an uncleared signing conflict")
	// ErrSigningHeld is what a signature meets while a temporary hold of the start stands: this root's retained state was not read yet, or a resume
	// has not been compared with a peer's certificate yet. It ends by itself when the hold's condition is met.
	ErrSigningHeld = errors.New("this root holds its signatures until its start has established that it may sign")
)

// The temporary holds of a start (#1611).
const (
	// holdRetainedState stands until this root's own retained signing state has been read and found coherent, or found contradictory and recorded
	holdRetainedState = "retained-state"
	// holdResume stands, from a start that installs or waits for a successor epoch, until one peer has served an authenticated certificate of the
	// epoch this root is installed in and it does not contradict the retained state (consensus.ConsensusManager.StartResumeCheck)
	holdResume = "resume"
)

// signingGate is the one fence every signature of this root's consensus key passes (#1611): the durable record of confirmed conflicts, and the
// temporary holds of the start. The consensus manager asks it before every signature it releases (consensus.WithSigningRefusal) and the signer every
// other component holds is wrapped in it (gatedSigner): the VR coordinator and member, the handoff and PoS operator paths and the frontier service
// sign through the same fence as a vote.
type signingGate struct {
	faults *signingFaultLog

	mu    sync.Mutex
	holds map[string]string
}

func newSigningGate(faults *signingFaultLog) *signingGate {
	return &signingGate{faults: faults, holds: map[string]string{}}
}

// Hold puts up a temporary hold with the reason the status reports.
func (g *signingGate) Hold(name, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.holds[name] = reason
}

// Release takes a temporary hold down.
func (g *signingGate) Release(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.holds, name)
}

// Holds are the temporary holds that stand now.
func (g *signingGate) Holds() map[string]string {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.holds) == 0 {
		return nil
	}
	return maps.Clone(g.holds)
}

// Refusal is the reading asked before every signature: an uncleared conflict refuses it, a record that cannot be read refuses it (a root that cannot
// tell must not sign), and so does every temporary hold. The record answers from its memory of the last read unless the file changed, so a signature
// costs a stat.
func (g *signingGate) Refusal(uint64) error {
	if g == nil || g.faults == nil {
		return fmt.Errorf("%w: %w: the signing conflict record is not open", ErrSigningFenced, consensus.ErrSigningUnavailable)
	}
	active, err := g.faults.Active()
	if err != nil {
		return fmt.Errorf("%w: %w: %v", ErrSigningFenced, consensus.ErrSigningUnavailable, err)
	}
	if active != nil {
		return fmt.Errorf("%w: %w: conflict %s found for epoch %d round %d (%s)", ErrSigningFenced, consensus.ErrSigningConflict,
			active.ID, active.Epoch, active.Round, active.Evidence)
	}
	if holds := g.Holds(); len(holds) > 0 {
		names := make([]string, 0, len(holds))
		for name := range holds {
			names = append(names, name)
		}
		sort.Strings(names)
		return fmt.Errorf("%w: %w: %v", ErrSigningHeld, consensus.ErrSigningUnavailable, names)
	}
	return nil
}

// awaitNoFault keeps the start where it is while a conflict is recorded or the record cannot be read: nothing after it -- the signer, the manager,
// an installation -- exists before an operator has cleared every conflict.
func (g *signingGate) awaitNoFault(ctx context.Context, log *slog.Logger, key string) error {
	if g == nil || g.faults == nil {
		return fmt.Errorf("%w: the signing conflict record is not open", ErrSigningFenced)
	}
	active, err := g.faults.ActiveAll()
	if err == nil && len(active) == 0 {
		return nil
	}
	return g.faults.awaitNoFault(ctx, log, key)
}

// signer wraps this root's consensus key in the gate; nil stays nil (a root that signs nothing).
func (g *signingGate) signer(s abcrypto.Signer) abcrypto.Signer {
	if s == nil {
		return nil
	}
	return gatedSigner{Signer: s, gate: g}
}

// gatedSigner is this root's consensus key behind the signing gate: every signature asks the gate first. The public key passes, so a verifier, an
// enrolment check or a node identity is derived as before.
type gatedSigner struct {
	abcrypto.Signer
	gate *signingGate
}

func (s gatedSigner) SignBytes(data []byte) ([]byte, error) {
	if err := s.gate.Refusal(0); err != nil {
		return nil, err
	}
	return s.Signer.SignBytes(data)
}

func (s gatedSigner) SignHash(data []byte) ([]byte, error) {
	if err := s.gate.Refusal(0); err != nil {
		return nil, err
	}
	return s.Signer.SignHash(data)
}

// checkRetainedAtStart reads this root's retained signing state once the manager exists (#1611). Readable and coherent: the retained-state hold is
// released. Contradictory: the conflict is recorded (unless an operator already cleared this very one) and the start waits for the operator. Not
// readable yet: the start goes on -- a healthy node with nothing to install needs no peer and no wait -- and the hold stands while the read is retried
// in the background, so nothing is signed before it succeeds.
func checkRetainedAtStart(ctx context.Context, log *slog.Logger, cm signingState, gate *signingGate) error {
	gate.Hold(holdRetainedState, "this root's retained signing state has not been read yet")
	settled, err := settleRetained(log, cm, gate)
	if err != nil {
		return err
	}
	if settled {
		return gate.awaitNoFault(ctx, log, cm.SigningKey())
	}
	go func() {
		for attempt := 1; ; attempt++ {
			if retryBackoff(ctx, installRetry{first: time.Second, max: time.Minute}, attempt) != nil {
				return
			}
			if settled, err := settleRetained(log, cm, gate); err != nil || settled {
				return
			}
		}
	}()
	return nil
}

// settleRetained is one read of the retained state: settled is true when the hold could be released (the state is coherent, or a conflict is
// recorded and fences instead).
func settleRetained(log *slog.Logger, cm signingState, gate *signingGate) (settled bool, err error) {
	switch cerr := cm.CheckSigningContinuity(); {
	case cerr == nil:
		gate.Release(holdRetainedState)
		return true, nil
	case !errors.Is(cerr, consensus.ErrSigningConflict):
		log.Warn("this root's retained signing state cannot be read yet: it signs nothing while that lasts", "error", cerr)
		return false, nil
	default:
		candidate := faultFromState(cm, cerr)
		decided, derr := gate.faults.Decided(candidate)
		if derr != nil {
			log.Error("the signing conflict record cannot be read: this root signs nothing", "error", derr)
			return false, nil
		}
		if !decided {
			f, rerr := gate.faults.Record(candidate)
			if rerr != nil {
				log.Error("recording the signing conflict failed: this root signs nothing", "error", rerr)
				return false, nil
			}
			log.Error("this root's retained signing state cannot be used: it signs nothing until an operator clears it", "error", cerr,
				"id", f.ID, "path", gate.faults.Path())
		} else {
			log.Info("this root's retained signing state still differs as recorded, and an operator has already cleared that conflict")
		}
		gate.Release(holdRetainedState) // the record fences from here, and only an operator ends it
		return true, nil
	}
}

// refuseContradictingActivation keeps an activation out of the in-process switch while this root is fenced, and keeps one whose certificate
// contradicts this root's retained signing state out of it altogether: it runs before anything is staged, so a root cannot become a signer of an
// epoch its own state says it cannot sign in. A record that cannot be read refuses as well.
func refuseContradictingActivation(cm signingState, gate *signingGate, b q3active.Bundle) error {
	if gate == nil || gate.faults == nil {
		return fmt.Errorf("%w: the signing conflict record is not open, so this activation cannot be compared and is not installed", ErrSigningFenced)
	}
	if active, err := gate.faults.Active(); err != nil {
		return fmt.Errorf("%w: the signing conflict record cannot be read: %v", ErrSigningFenced, err)
	} else if active != nil {
		return fmt.Errorf("%w: conflict %s is not cleared, so no activation is installed", ErrSigningFenced, active.ID)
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
	candidate := faultFromCertificate(cm, b.Snapshot.CommitQc, err)
	if decided, derr := gate.faults.Decided(candidate); derr != nil {
		return fmt.Errorf("%w: the signing conflict record cannot be read: %v", ErrSigningFenced, derr)
	} else if decided {
		return nil // an operator has already judged this certificate against this state
	}
	f, rerr := gate.faults.Record(candidate)
	if rerr != nil {
		return fmt.Errorf("%w: recording the signing conflict: %v", ErrSigningFenced, rerr)
	}
	return fmt.Errorf("%w: %w: conflict %s (%s)", ErrSigningFenced, consensus.ErrSigningConflict, f.ID, err)
}

// fencedStatusResponse is what a root reports about its signing fence while the start holds: every conflict that fences it, or the record it could
// not read, the temporary holds, and where the record is. It changes nothing.
type fencedStatusResponse struct {
	Fenced        bool               `json:"fenced"`
	SigningFault  *rootSigningFault  `json:"signingFault,omitempty"`
	SigningFaults []rootSigningFault `json:"signingFaults,omitempty"`
	Holds         map[string]string  `json:"holds,omitempty"`
	Error         string             `json:"error,omitempty"`
	Record        string             `json:"record"`
	Starting      bool               `json:"starting"`
}

func fencedStatusOf(gate *signingGate) fencedStatusResponse {
	resp := fencedStatusResponse{Record: gate.faults.Path(), Starting: true, Holds: gate.Holds()}
	faults, err := gate.faults.ActiveAll()
	if err != nil {
		resp.Error = err.Error()
	} else if len(faults) > 0 {
		resp.SigningFaults, resp.SigningFault = faults, &faults[0]
	}
	resp.Fenced = err != nil || len(faults) > 0 || len(resp.Holds) > 0
	return resp
}

// fencedStatusHandler is the restricted status of a starting root: its signing fence and nothing else. status is the HTTP status it answers with: a
// round-info poll is told that the root is not serving rounds yet (503), with the fence as the body.
func fencedStatusHandler(gate *signingGate, status ...int) http.HandlerFunc {
	code := http.StatusOK
	if len(status) > 0 {
		code = status[0]
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(fencedStatusOf(gate))
	}
}

// serveFencedStatus serves the restricted status from the moment the record is open until the start hands the address to the full RPC server: every
// hold of the start -- an uncleared conflict, an installation that waits for a peer, a comparison that waits -- is visible to the operator. The
// listener is bound before it returns, so a failure to bind is reported here and not lost. stop returns once the address is free again.
func serveFencedStatus(log *slog.Logger, addr string, gate *signingGate) (stop func()) {
	if addr == "" || gate == nil || gate.faults == nil {
		return func() {}
	}
	warnIfRPCExposed(log, "root", addr)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Error("the restricted status of the starting root cannot be served", "address", addr, "error", err)
		return func() {}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/signing-fault", fencedStatusHandler(gate))
	mux.HandleFunc("GET /api/v1/roundInfo", fencedStatusHandler(gate, http.StatusServiceUnavailable))
	srv := &http.Server{Handler: mux, ReadTimeout: 3 * time.Second, ReadHeaderTimeout: time.Second, WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("the restricted status of the starting root stopped", "address", addr, "error", err)
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil {
				_ = srv.Close()
			}
			<-done
		})
	}
}
