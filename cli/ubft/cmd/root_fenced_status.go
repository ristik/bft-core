package cmd

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/ainvaltin/httpsrv"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"

	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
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
	// latched are the conflicts this process confirmed and has not made durable yet (#1611): they fence from the moment they are confirmed, a
	// failed write keeps them and is retried, and nothing -- not a later clean comparison -- releases one before it is in the record
	latched  []rootSigningFault
	retrying bool
	// retry is the backoff of the latched writes
	retry installRetry
	// log is where a latched conflict is reported; nil discards
	log *slog.Logger
	// gen counts every change of the holds and latches. A reading of the gate takes the holds and latches at one generation, reads the record,
	// and is accepted only if the generation is unchanged: a hold that hands over to a confirmed conflict (latch, then release) is never seen as
	// the earlier clean record and the later empty holds together (#1611 round 4)
	gen uint64
	// afterRecordRead, when set, runs between a reading's record read and its generation check: a test drives a concurrent transition there
	afterRecordRead func()
}

func newSigningGate(faults *signingFaultLog) *signingGate {
	return &signingGate{faults: faults, holds: map[string]string{}, retry: installRetry{first: time.Second, max: time.Minute}}
}

// Hold puts up a temporary hold with the reason the status reports.
func (g *signingGate) Hold(name, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.holds[name] = reason
	g.gen++
}

// Release takes a temporary hold down.
func (g *signingGate) Release(name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.holds[name]; ok {
		delete(g.holds, name)
		g.gen++
	}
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

// Latched are the confirmed conflicts whose record is not written yet.
func (g *signingGate) Latched() []rootSigningFault {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.latched)
}

// confirm latches a confirmed conflict and then makes it durable (#1611). The latch fences before anything is read or written; an operator's clear of
// this very conflict (decided) takes it down again, and otherwise it stays until the conflict is in the record, which only an operator clears. A
// record that cannot be read or written keeps the latch, and the background retry goes on until it can. It returns the recorded conflict, or the
// latched one and the error that kept it latched.
func (g *signingGate) confirm(f rootSigningFault) (rec rootSigningFault, decided bool, err error) {
	log := g.logger()
	g.mu.Lock()
	latched := false
	for _, l := range g.latched {
		latched = latched || sameConflict(l, f)
	}
	if !latched {
		g.latched = append(g.latched, f)
		g.gen++
	}
	g.mu.Unlock()
	if rec, decided, err = g.persist(f); err == nil {
		return rec, decided, nil
	}
	log.Error("a confirmed signing conflict could not be written to the record: it fences this root in memory and the write is retried",
		"path", g.faults.Path(), "error", err)
	g.mu.Lock()
	start := !g.retrying
	g.retrying = true
	g.mu.Unlock()
	if start {
		go g.persistLatched(log)
	}
	return f, false, err
}

// persist is one attempt at a latched conflict: decided by an operator already, or recorded now; either takes the latch down.
func (g *signingGate) persist(f rootSigningFault) (rootSigningFault, bool, error) {
	decided, err := g.faults.Decided(f)
	if err != nil {
		return f, false, err
	}
	if decided {
		g.unlatch(f)
		return f, true, nil
	}
	rec, err := g.faults.Record(f)
	if err != nil {
		return f, false, err
	}
	g.unlatch(f)
	return rec, false, nil
}

func (g *signingGate) logger() *slog.Logger {
	if g.log == nil {
		return slog.New(slog.DiscardHandler)
	}
	return g.log
}

func (g *signingGate) unlatch(f rootSigningFault) {
	g.mu.Lock()
	defer g.mu.Unlock()
	before := len(g.latched)
	g.latched = slices.DeleteFunc(g.latched, func(l rootSigningFault) bool { return sameConflict(l, f) })
	if len(g.latched) != before {
		g.gen++
	}
}

// persistLatched retries the latched conflicts until every one is decided or in the record. It never gives up: a latched conflict fences this
// process for as long as it runs.
func (g *signingGate) persistLatched(log *slog.Logger) {
	for attempt := 1; ; attempt++ {
		_ = retryBackoff(context.Background(), g.retry, attempt)
		for _, f := range g.Latched() {
			if _, _, err := g.persist(f); err != nil && (attempt == 1 || attempt%10 == 0) {
				log.Error("the confirmed signing conflict still cannot be written to the record: this root stays fenced", "path", g.faults.Path(),
					"attempt", attempt, "error", err)
			}
		}
		g.mu.Lock()
		if len(g.latched) == 0 {
			g.retrying = false
			g.mu.Unlock()
			return
		}
		g.mu.Unlock()
	}
}

// gateView is one consistent reading of the gate: the holds and latches of one generation, and the record as it stood after them.
type gateView struct {
	holds   map[string]string
	latched []rootSigningFault
	active  *rootSigningFault
	err     error
}

// view reads the gate consistently. The holds and latches are taken under the gate's lock, the record is read, and the reading is accepted only if
// no hold or latch changed meanwhile; otherwise it is taken again. Every confirmed conflict is latched before the hold it ends is released and
// before it is written, so an accepted reading that shows no latch and no hold also read a record that holds every conflict confirmed by then.
func (g *signingGate) view() gateView {
	for {
		g.mu.Lock()
		gen := g.gen
		v := gateView{holds: maps.Clone(g.holds), latched: slices.Clone(g.latched)}
		g.mu.Unlock()
		if len(v.latched) > 0 {
			return v // fenced whatever the record says
		}
		v.active, v.err = g.faults.Active()
		if g.afterRecordRead != nil {
			g.afterRecordRead()
		}
		g.mu.Lock()
		same := g.gen == gen
		g.mu.Unlock()
		if same {
			return v
		}
	}
}

// fault is the durable part of a reading: a latched conflict, a recorded one, or a record that cannot be read.
func (v gateView) fault() error {
	if len(v.latched) > 0 {
		return fmt.Errorf("%w: %w: a confirmed conflict at epoch %d round %d is not written to the record yet (%s)", ErrSigningFenced,
			consensus.ErrSigningConflict, v.latched[0].Epoch, v.latched[0].Round, v.latched[0].Evidence)
	}
	if v.err != nil {
		return fmt.Errorf("%w: %w: %v", ErrSigningFenced, consensus.ErrSigningUnavailable, v.err)
	}
	if v.active != nil {
		return fmt.Errorf("%w: %w: conflict %s found for epoch %d round %d (%s)", ErrSigningFenced, consensus.ErrSigningConflict,
			v.active.ID, v.active.Epoch, v.active.Round, v.active.Evidence)
	}
	return nil
}

func (g *signingGate) open() error {
	if g == nil || g.faults == nil {
		return fmt.Errorf("%w: %w: the signing conflict record is not open", ErrSigningFenced, consensus.ErrSigningUnavailable)
	}
	return nil
}

// fault is what fences durably: a latched conflict, a recorded one, or a record that cannot be read.
func (g *signingGate) fault() error {
	if err := g.open(); err != nil {
		return err
	}
	return g.view().fault()
}

// Refusal is the reading asked before every signature: a confirmed conflict refuses it (latched or recorded), a record that cannot be read refuses
// it (a root that cannot tell must not sign), and so does every temporary hold -- all of one consistent reading (view). The record answers from its
// memory of the last read unless the file changed, so a signature costs a stat.
func (g *signingGate) Refusal(uint64) error {
	if err := g.open(); err != nil {
		return err
	}
	v := g.view()
	if err := v.fault(); err != nil {
		return err
	}
	if len(v.holds) > 0 {
		names := slices.Sorted(maps.Keys(v.holds))
		return fmt.Errorf("%w: %w: %v", ErrSigningHeld, consensus.ErrSigningUnavailable, names)
	}
	return nil
}

// settled is what an installation or a journal recovery needs before it replaces the state a comparison reads (#1611): no conflict (latched,
// recorded or unreadable), and this root's own retained state read, in one consistent reading. A pending peer comparison does not stop an
// installation: the resume check follows it to the installed epoch.
func (g *signingGate) settled() error {
	if err := g.open(); err != nil {
		return err
	}
	v := g.view()
	if err := v.fault(); err != nil {
		return err
	}
	if _, held := v.holds[holdRetainedState]; held {
		return fmt.Errorf("%w: %w: this root's retained signing state has not been read yet", ErrSigningHeld, consensus.ErrSigningUnavailable)
	}
	return nil
}

// awaitNoFault keeps the start where it is while a conflict is confirmed or recorded, or the record cannot be read: nothing after it -- the signer,
// the manager, an installation -- exists before an operator has cleared every conflict. It never resumes on its own: a record that is gone,
// replaced or unreadable is not a clearance.
func (g *signingGate) awaitNoFault(ctx context.Context, log *slog.Logger, key string) error {
	return g.await(ctx, log, key, g.fault)
}

// awaitSettled is awaitNoFault that also waits for this root's retained signing state to have been read.
func (g *signingGate) awaitSettled(ctx context.Context, log *slog.Logger, key string) error {
	return g.await(ctx, log, key, g.settled)
}

func (g *signingGate) await(ctx context.Context, log *slog.Logger, key string, ready func() error) error {
	if g == nil || g.faults == nil {
		return fmt.Errorf("%w: the signing conflict record is not open", ErrSigningFenced)
	}
	reported := time.Time{}
	ticker := time.NewTicker(signingFaultWait)
	defer ticker.Stop()
	for waited := false; ; waited = true {
		err := ready()
		if err == nil {
			if waited {
				log.Warn("this root may sign again: no signing conflict stands and its retained state is read", "path", g.faults.Path())
			}
			return nil
		}
		if time.Since(reported) >= faultReportEvery {
			reported = time.Now()
			active, aerr := g.faults.ActiveAll()
			switch {
			case aerr != nil:
				log.Error("the signing conflict record cannot be used: this root signs nothing. Restore the record or re-provision the root; "+
					"deleting it is not a clearance", "path", g.faults.Path(), "error", aerr)
			case len(active) > 0:
				for i := range active {
					reportSigningFault(log, g.faults, &active[i], key)
				}
			default:
				log.Warn("this root signs nothing and installs nothing yet", "reason", err)
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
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

// SigningAdmitted lets a component that re-offers a statement it saved earlier (the VR member's readiness) ask the same fence before it releases one
// without signing anew.
func (s gatedSigner) SigningAdmitted() error { return s.gate.Refusal(0) }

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

// armInstallHold is the provisional resume hold of a start asked to install up to want (#1611). It is put up with the retained-state hold, before
// anything that signs exists -- the VR member and coordinator, the bootstrap, the journal recovery -- so that a retained state found coherent early does
// not open a window before the installer has decided whether a peer comparison is needed. The installer releases it when there is nothing to
// install; otherwise the resume check's report does.
func armInstallHold(gate *signingGate, want uint64) {
	if want == 0 {
		return
	}
	gate.Hold(holdResume, fmt.Sprintf("a start that installs up to epoch %d: provisional until the installation has been decided", want))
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
		// latched before the record is read or written: a write that fails is retried, and the latch fences until the record does
		f, decided, werr := gate.confirm(faultFromState(cm, cerr))
		if !decided {
			log.Error("this root's retained signing state cannot be used: it signs nothing until an operator clears it", "error", cerr,
				"id", f.ID, "path", gate.faults.Path(), "recordError", werr)
		} else {
			log.Info("this root's retained signing state still differs as recorded, and an operator has already cleared that conflict")
		}
		gate.Release(holdRetainedState) // the latch and then the record fence from here, and only an operator ends it
		return true, nil
	}
}

const holdSigningScrub = "signing-scrub"

// scrubSigningHistory checks small read transactions after admission. The
// existing gate latches a confirmed fault before recording it. A failed read
// retains its cursor and holds signing until that same batch can be checked.
func scrubSigningHistory(ctx context.Context, log *slog.Logger, cm signingState, gate *signingGate,
	read func([]byte, int) ([]byte, error), interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var after []byte
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
		next, err := read(after, 256)
		switch {
		case err == nil:
			after = next
			gate.Release(holdSigningScrub)
		case errors.Is(err, storage.ErrCorruptDecision):
			fault := rootSigningFault{Key: cm.SigningKey(), Kind: "retained decision scrub", Evidence: err.Error(), Action: signingFaultAction}
			if len(next) == 17 {
				fault.Epoch = binary.BigEndian.Uint64(next[1:9])
				fault.Round = binary.BigEndian.Uint64(next[9:17])
			}
			f, decided, werr := gate.confirm(fault)
			if !decided {
				log.Error("retained decision scrub found a signing conflict", "id", f.ID, "error", err, "recordError", werr)
			}
			after = next
			gate.Release(holdSigningScrub)
		default:
			gate.Hold(holdSigningScrub, err.Error())
			log.Warn("retained decision scrub cannot read its next batch", "error", err)
		}
	}
}

// refuseContradictingActivation keeps an activation out of the in-process switch while this root is fenced, and keeps one whose certificate
// contradicts this root's retained signing state out of it altogether: it runs before anything is staged, so a root cannot become a signer of an
// epoch its own state says it cannot sign in. A record that cannot be read refuses as well.
func refuseContradictingActivation(cm signingState, gate *signingGate, b q3active.Bundle) error {
	if gate == nil || gate.faults == nil {
		return fmt.Errorf("%w: the signing conflict record is not open, so this activation cannot be compared and is not installed", ErrSigningFenced)
	}
	// a confirmed conflict, a record that cannot be read, or a retained state not read yet: installing would replace the evidence they need
	if err := gate.settled(); err != nil {
		return fmt.Errorf("no activation is installed: %w", err)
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
	f, decided, rerr := gate.confirm(faultFromCertificate(cm, b.Snapshot.CommitQc, err))
	if decided {
		return nil // an operator has already judged this certificate against this state
	}
	if rerr != nil {
		return fmt.Errorf("%w: %w: a conflict not written to the record yet (%s): %v", ErrSigningFenced, consensus.ErrSigningConflict, err, rerr)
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
	if latched := gate.Latched(); len(latched) > 0 {
		resp.SigningFaults = append(latched, resp.SigningFaults...)
		resp.SigningFault = &resp.SigningFaults[0]
	}
	resp.Fenced = err != nil || len(resp.SigningFaults) > 0 || len(resp.Holds) > 0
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

// rootRPC keeps one listener through startup. Each request, including one on
// an existing connection, picks up the handler published when it starts.
type rootRPC struct {
	mu      sync.RWMutex
	handler http.Handler
	server  *http.Server
	closing sync.Once
	done    chan struct{}
	err     error
}

func (rpc *rootRPC) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rpc.mu.RLock()
	handler := rpc.handler
	rpc.mu.RUnlock()
	handler.ServeHTTP(w, r)
}

func serveFencedStatus(log *slog.Logger, addr string, gate *signingGate) *rootRPC {
	if addr == "" || gate == nil || gate.faults == nil {
		return nil
	}
	warnIfRPCExposed(log, "root", addr)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Error("the restricted status of the starting root cannot be served", "address", addr, "error", err)
		return nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/signing-fault", fencedStatusHandler(gate))
	mux.HandleFunc("GET /api/v1/roundInfo", fencedStatusHandler(gate, http.StatusServiceUnavailable))
	rpc := &rootRPC{handler: mux, done: make(chan struct{})}
	rpc.server = rootHTTPServer(addr, rpc)
	go func() {
		defer close(rpc.done)
		if err := rpc.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			rpc.err = err
			log.Error("the restricted status of the starting root stopped", "address", addr, "error", err)
		}
	}()
	return rpc
}

func rootHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadTimeout:       3 * time.Second,
		ReadHeaderTimeout: time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
	}
}

func (rpc *rootRPC) run(ctx context.Context, addr string, full http.Handler) error {
	if rpc == nil {
		// Startup status was disabled or failed to bind. Report any bind
		// failure at full startup through the usual server path.
		return httpsrv.Run(ctx, rootHTTPServer(addr, full))
	}
	rpc.mu.Lock()
	rpc.handler = full
	rpc.mu.Unlock()
	select {
	case <-rpc.done:
		return rpc.err
	case <-ctx.Done():
		rpc.stop()
		return ctx.Err()
	}
}

func (rpc *rootRPC) stop() {
	if rpc == nil {
		return
	}
	rpc.closing.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := rpc.server.Shutdown(ctx); err != nil {
			_ = rpc.server.Close()
		}
		<-rpc.done
	})
}
