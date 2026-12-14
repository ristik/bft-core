package service

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	vrregistration "github.com/unicitynetwork/bft-core/core/signingauthority/registration"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Endpoint says which side of the boundary a listener serves. The client and operator endpoints share no operation. The possession-proof
// endpoint serves one operation, opSignHandoffPoP, which the operator endpoint serves too, under its own credential; it serves nothing else.
type Endpoint int

const (
	// ClientEndpoint serves the shard node: reserve, sign, retain, release.
	ClientEndpoint Endpoint = iota
	// OperatorEndpoint serves the operator: session replacement, status, enrollment.
	OperatorEndpoint
	// PoPEndpoint serves the automated root member the one operation its handoff duty needs, the possession proof of the authority's own
	// key (opSignHandoffPoP), under its own credential. It serves nothing else: not session replacement, not epoch administration, not
	// registration signing, not a status or an enrollment.
	PoPEndpoint
)

func (e Endpoint) String() string {
	switch e {
	case OperatorEndpoint:
		return "operator"
	case PoPEndpoint:
		return "pop"
	}
	return "client"
}

// ManagedSession binds publication to one operator-configured file. The target is
// relative to the operator socket so a caller can address it through a bind mount.
type ManagedSession struct {
	Target  string
	Publish func([]byte) error
	Matches func([]byte) (bool, error)
}

// Config is what an operator provides when starting an authority process.
type Config struct {
	ManagedSession ManagedSession

	// OperatorCredential admits the operator endpoint. It is provisioned here, by whoever starts
	// the process, and the server neither generates nor stores it anywhere else. At least
	// CredentialBytes of entropy.
	OperatorCredential []byte

	// PoPCredential admits the possession-proof endpoint (PoPEndpoint), the automated member's narrow channel. Optional: empty serves
	// nothing there. At least CredentialBytes of entropy and not the operator credential.
	PoPCredential []byte

	// MaxConnections bounds concurrent connections per endpoint. Bounding the queue is the
	// transport's job, not the authority's, which serialises behind one mutex.
	MaxConnections int

	// IdleTimeout is how long a connection has to produce its next complete message. It is an
	// absolute deadline on the read rather than a gap between bytes, so it bounds a connection that
	// dribbles a message as well as one that says nothing. WriteTimeout bounds one answer.
	IdleTimeout  time.Duration
	WriteTimeout time.Duration

	// OperationTimeout bounds the work one request does inside the authority, such as the trust
	// lookup behind a reserve. It is separate from the socket deadlines because those bound reading
	// and writing, and cannot reach work that is waiting on something other than the connection.
	OperationTimeout time.Duration
	// PinTimeout bounds one P85 pin install (its wait for another verification and its own read of the execution client), below the
	// operator client's default deadline, so the caller gets the authority's answer (verified, pending or busy) rather than its own timeout.
	PinTimeout time.Duration

	Log *slog.Logger
}

// DefaultConfig fills in the bounds. The credential is left empty on purpose: there is no default
// for a secret.
func DefaultConfig() Config {
	return Config{
		MaxConnections:   8,
		IdleTimeout:      5 * time.Minute,
		WriteTimeout:     30 * time.Second,
		OperationTimeout: 30 * time.Second,
		PinTimeout:       8 * time.Second,
	}
}

/*
Server answers for one authority, on its client and operator endpoints and, when a member credential is configured, a possession-proof endpoint.

It holds the session. A client is admitted by a credential the server issued when the operator
replaced the session, and the server maps that credential to the session it is holding; the client
never sees a signingauthority.Session and cannot name one. Replacing the session invalidates the old
credential in the same step that fences the old generation inside the authority, so the two cannot
drift apart.
*/
type Server struct {
	authority *signingauthority.Authority
	cfg       Config
	log       *slog.Logger

	mu            sync.Mutex
	session       signingauthority.Session
	hasSession    bool
	credential    []byte
	sessionTarget string      // destination of the admitted generation
	provisioned   atomic.Bool // a managed credential was explicitly provisioned in this authority lifetime

	// advance is the authority's AdvanceWithProof; a test of the publication-versus-cleanup interleaving replaces it (it is never set
	// outside this package's tests)
	advance func(context.Context, []byte) (signingauthority.AdvanceResult, error)

	closeOnce sync.Once
	closed    chan struct{}
	// lifetime is the parent of every dispatched operation, and Close cancels it. Closing a
	// connection wakes a handler blocked on the socket, but not one waiting inside the authority, so
	// shutdown has to reach that work through its context.
	lifetime context.Context
	end      context.CancelFunc
	// draining is set under mu before the wait below begins. A connection accepted after that point
	// is not tracked and not served: adding to a WaitGroup that is already being waited on is a race
	// whether or not it is ever observed, and "the listener is about to close anyway" is not a
	// reason to leave one in.
	draining bool
	wg       sync.WaitGroup
}

// NewServer wraps an authority. It does not listen: the caller provides listeners, so that a
// deployment chooses where each endpoint lives and a test can use a socket pair.
func NewServer(authority *signingauthority.Authority, cfg Config) (*Server, error) {
	if authority == nil {
		return nil, errors.New("service: no authority")
	}
	if cfg.ManagedSession.Target != "" && (cfg.ManagedSession.Publish == nil || cfg.ManagedSession.Matches == nil) {
		return nil, errors.New("service: managed session requires publication and credential comparison")
	}
	if len(cfg.OperatorCredential) < CredentialBytes {
		return nil, fmt.Errorf("service: the operator credential must be at least %d bytes", CredentialBytes)
	}
	if len(cfg.PoPCredential) != 0 {
		if len(cfg.PoPCredential) < CredentialBytes {
			return nil, fmt.Errorf("service: the possession-proof credential must be at least %d bytes", CredentialBytes)
		}
		if subtle.ConstantTimeCompare(cfg.PoPCredential, cfg.OperatorCredential) == 1 {
			return nil, errors.New("service: the possession-proof credential must not be the operator credential")
		}
	}
	defaults := DefaultConfig()
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaults.MaxConnections
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaults.IdleTimeout
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaults.WriteTimeout
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = defaults.OperationTimeout
	}
	if cfg.PinTimeout <= 0 {
		cfg.PinTimeout = defaults.PinTimeout
	}
	log := cfg.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	cfg.OperatorCredential = append([]byte(nil), cfg.OperatorCredential...)
	cfg.PoPCredential = append([]byte(nil), cfg.PoPCredential...)
	lifetime, end := context.WithCancel(context.Background())
	return &Server{
		authority: authority, cfg: cfg, log: log, closed: make(chan struct{}),
		lifetime: lifetime, end: end,
	}, nil
}

// NewCredential draws a bearer credential from the system random source.
func NewCredential() ([]byte, error) {
	credential := make([]byte, CredentialBytes)
	if _, err := rand.Read(credential); err != nil {
		return nil, fmt.Errorf("drawing a credential: %w", err)
	}
	return credential, nil
}

/*
Serve accepts connections on one endpoint until the listener is closed.

Each connection is served sequentially: one request, one response, then the next. There is no
pipelining and no correlation identifier, because a client that could have two operations in flight
on one connection could not tell which answer belongs to which, and the operations here are a
sequence over one reservation rather than independent calls.
*/
func (s *Server) Serve(l net.Listener, endpoint Endpoint) error {
	slots := make(chan struct{}, s.cfg.MaxConnections)
	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-s.closed:
				return nil
			default:
			}
			return fmt.Errorf("accepting on the %s endpoint: %w", endpoint, err)
		}
		select {
		case slots <- struct{}{}:
		default:
			// Over the bound: refused now rather than queued indefinitely, so an authority cannot
			// be made unavailable to its shard node by connections nobody is using.
			s.log.Warn("refusing a connection over the configured bound",
				slog.String("endpoint", endpoint.String()), slog.Int("maxConnections", s.cfg.MaxConnections))
			_ = conn.Close()
			continue
		}
		if !s.track() {
			_ = conn.Close()
			<-slots
			return nil
		}
		go func() {
			defer s.wg.Done()
			defer func() { <-slots }()
			s.serveConn(conn, endpoint)
		}()
	}
}

/*
Close stops serving. It does NOT close the authority: the key's lifetime is the authority's, and
deciding it ends belongs to whoever created it.

Operations still running are cancelled rather than waited for, so a trust lookup that never returns
cannot hold shutdown open. Cancelling one stops its waiting and nothing else: a reservation the
authority has already admitted stays admitted (§6).
*/
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.draining = true
		s.mu.Unlock()
		close(s.closed)
		s.end()
	})
	s.wg.Wait()
}

// track registers one connection, or reports that this server is draining and will serve no more.
func (s *Server) track() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.draining {
		return false
	}
	s.wg.Add(1)
	return true
}

func (s *Server) serveConn(conn net.Conn, endpoint Endpoint) {
	defer func() { _ = conn.Close() }()
	// A connection blocked in a read does not notice the server closing, so closing it is how this
	// one is woken. The watcher ends with the connection rather than with the server, or a process
	// serving many short connections would accumulate one goroutine each.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-s.closed:
			_ = conn.Close()
		case <-done:
		}
	}()
	for {
		_ = conn.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		var req wireRequest
		if err := readFrame(conn, &req); err != nil {
			if errors.Is(err, errFrameTooLarge) || errors.Is(err, errMalformed) {
				// The connection cannot be trusted to be at a frame boundary any more, so the
				// refusal is the last thing said on it.
				s.log.Warn("closing a connection after a frame this endpoint will not read",
					slog.String("endpoint", endpoint.String()), slog.String("err", err.Error()))
				s.respond(conn, refusalName(err), nil)
			}
			return
		}
		payload, err := s.operate(endpoint, req)
		if err != nil {
			s.log.Debug("refusing an operation",
				slog.String("endpoint", endpoint.String()), slog.String("op", op(req.Op).String()),
				slog.String("refusal", refusalName(err)), slog.String("err", err.Error()))
			if !s.respond(conn, refusalName(err), nil) {
				return
			}
			continue
		}
		if !s.respond(conn, "", payload) {
			return
		}
	}
}

/*
operate runs one dispatched request under the server's own context: bounded by OperationTimeout and
cancelled by Close.

It is deliberately not tied to the connection. A client that goes away mid-request has not withdrawn
anything, and the authority decides for itself what an admitted reservation means; what the server
bounds is how long it will work, and whether it is still running at all.
*/
func (s *Server) operate(endpoint Endpoint, req wireRequest) ([]byte, error) {
	ctx, cancel := context.WithTimeout(s.lifetime, s.cfg.OperationTimeout)
	defer cancel()
	return s.dispatch(ctx, endpoint, req)
}

func (s *Server) respond(conn net.Conn, refusal string, payload []byte) bool {
	_ = conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
	if err := writeFrame(conn, wireResponse{Version: protocolVersion, Refusal: refusal, Payload: payload}); err != nil {
		s.log.Debug("a response could not be written", slog.String("err", err.Error()))
		return false
	}
	return true
}

// dispatch decides, in this order: the protocol version, whether this endpoint serves the operation
// at all, and only then the credential. Answering "wrong endpoint" before looking at a credential is
// deliberate: it tells a misconfigured operator what is wrong without either credential being
// involved in the answer.
func (s *Server) dispatch(ctx context.Context, endpoint Endpoint, req wireRequest) ([]byte, error) {
	if req.Version != protocolVersion {
		return nil, fmt.Errorf("%w: this authority speaks version %d", signingauthority.ErrUnsupportedVersion, protocolVersion)
	}
	operation := op(req.Op)
	switch endpoint {
	case OperatorEndpoint:
		if !operation.servedToOperator() {
			return nil, fmt.Errorf("%w: %s is not an operator operation", errWrongEndpoint, operation)
		}
		if subtle.ConstantTimeCompare(req.Credential, s.cfg.OperatorCredential) != 1 {
			return nil, errOperatorUnauthenticated
		}
		return s.operatorOp(ctx, operation, req.Payload)
	case PoPEndpoint:
		if !operation.servedToPoP() {
			return nil, fmt.Errorf("%w: %s is not served on the possession-proof endpoint", errWrongEndpoint, operation)
		}
		if len(s.cfg.PoPCredential) == 0 || subtle.ConstantTimeCompare(req.Credential, s.cfg.PoPCredential) != 1 {
			return nil, errOperatorUnauthenticated
		}
		return s.operatorOp(ctx, operation, req.Payload)
	case ClientEndpoint:
		if !operation.servedToClient() {
			return nil, fmt.Errorf("%w: %s is not a client operation", errWrongEndpoint, operation)
		}
		session, err := s.sessionFor(req.Credential)
		if err != nil {
			return nil, err
		}
		return s.clientOp(ctx, session, operation, req.Payload)
	}
	return nil, fmt.Errorf("%w: unknown endpoint", errMalformed)
}

/*
sessionFor maps a presented credential to the session this server holds.

A credential that is not the current one is signing-session-fenced, which is what the authority
itself answers an old generation. That includes the case where no session has been issued yet: a
client holding a credential for a session that does not exist is in the same position as one holding
a credential for a session that has been replaced, and neither is admitted.
*/
func (s *Server) sessionFor(credential []byte) (signingauthority.Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasSession {
		return signingauthority.Session{}, fmt.Errorf("%w: no session has been issued", signingauthority.ErrFenced)
	}
	if subtle.ConstantTimeCompare(credential, s.credential) != 1 {
		return signingauthority.Session{}, fmt.Errorf("%w: this credential is not the current one", signingauthority.ErrFenced)
	}
	return s.session, nil
}

func (s *Server) clientOp(ctx context.Context, session signingauthority.Session, operation op, payload []byte) ([]byte, error) {
	switch operation {
	case opReserve:
		var wire reservePayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: %v", errMalformed, err)
		}
		req, err := decodeRequest(wire)
		if err != nil {
			return nil, err
		}
		authorization, err := s.authority.Reserve(ctx, session, req)
		if err != nil {
			// the wire carries only the refusal's class; the operator's log carries its cause (a refusal reveals no key or record)
			s.log.Warn("refusing reservation", slog.String("err", err.Error()))
			return nil, err
		}
		return types.Cbor.Marshal(authorizationPayload{
			AssignedRound:  authorization.AssignedRound,
			AssignedEpoch:  authorization.AssignedEpoch,
			ID:             authorization.ID,
			Unsigned:       authorization.Unsigned,
			UnsignedDigest: authorization.UnsignedDigest[:],
		})
	case opSign:
		return nil, s.authority.Sign(session)
	case opRetainResponse:
		return nil, s.authority.RetainResponse(session)
	case opRelease:
		var wire releasePayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: %v", errMalformed, err)
		}
		if len(wire.Digest) != 32 {
			return nil, fmt.Errorf("%w: a release names a 32-byte digest", errMalformed)
		}
		var digest [32]byte
		copy(digest[:], wire.Digest)
		return s.authority.Release(session, wire.Round, digest)
	case opRestoreStatus:
		status, err := s.authority.RestoreStatus(session)
		if err != nil {
			return nil, err
		}
		return types.Cbor.Marshal(statusPayloadOf(status))
	}
	return nil, fmt.Errorf("%w: %s", errWrongEndpoint, operation)
}

func (s *Server) operatorOp(ctx context.Context, operation op, payload []byte) ([]byte, error) {
	switch operation {
	case opAdvanceEpoch:
		var wire advanceEpochPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: successor context: %v", errMalformed, err)
		}
		var conf types.PartitionDescriptionRecord
		var trust types.RootTrustBaseV1
		if err := types.Cbor.Unmarshal(wire.Configuration, &conf); err != nil {
			return nil, fmt.Errorf("%w: successor configuration: %v", errMalformed, err)
		}
		if err := types.Cbor.Unmarshal(wire.TrustBase, &trust); err != nil {
			return nil, fmt.Errorf("%w: successor trust: %v", errMalformed, err)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if err := s.authority.AdvanceEpoch(ctx, &conf, &trust); err != nil {
			s.log.Warn("refusing epoch advance", slog.String("err", err.Error()))
			return nil, err
		}
		// a successful advance leaves a line too: the kept logs then show the scope an authority holds (P85 run 30 diagnosis)
		enrolled := s.authority.Enrollment()
		s.log.Info("epoch advanced", slog.Uint64("shardEpoch", enrolled.ShardEpoch), slog.Uint64("rootEpoch", uint64(derefEpoch(enrolled.RootEpoch))),
			slog.String("shardConfHash", hex.EncodeToString(enrolled.ShardConfHash)))
		s.clearSessionLocked()
		return nil, nil
	case opAdvanceWithProof:
		// The proof is the payload's bytes and nothing else: the authority verifies it against its own lineage (#1085). The server's lock
		// is NOT held meanwhile: client credential lookups (every Reserve, Sign, Retain, Release) go on during a verification, and a second
		// proof reaches the authority's own serialisation and is refused at once (ErrAdvanceBusy) instead of queueing here. The authority
		// is the signing guard: its publication bumps the generation, which fences every session up to it whatever the server holds. The
		// server then drops the credential it admits only if that session is one the publication fenced (a generation at or below the
		// result's); a session a concurrent replacement issued after the publication is newer and is kept.
		advance := s.authority.AdvanceWithProof
		if s.advance != nil {
			advance = s.advance
		}
		res, err := advance(ctx, payload)
		if err != nil {
			s.log.Warn("refusing an activation proof", slog.String("err", err.Error()))
			return nil, err
		}
		if res.Advanced || res.Retired {
			s.mu.Lock()
			if s.hasSession && s.session.Generation() <= res.Generation {
				s.clearSessionLocked()
			}
			s.mu.Unlock()
		}
		s.log.Info("activation proof accepted", slog.Uint64("epoch", res.Epoch), slog.Bool("replay", res.Replay), slog.Bool("advanced", res.Advanced),
			slog.Bool("retired", res.Retired), slog.Uint64("rootEpoch", res.RootEpoch), slog.Uint64("shardEpoch", res.ShardEpoch), slog.Uint64("lineageEpoch", res.LineageEpoch))
		return types.Cbor.Marshal(advanceResultPayload{Epoch: res.Epoch, Replay: res.Replay, Advanced: res.Advanced, Retired: res.Retired,
			RootEpoch: res.RootEpoch, ShardEpoch: res.ShardEpoch, LineageEpoch: res.LineageEpoch})
	case opSignHandoffPoP:
		var wire handoffPoPPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: handoff possession proof request: %v", errMalformed, err)
		}
		if len(wire.Predecessor) != 32 || len(wire.Identities) != 32 {
			return nil, fmt.Errorf("%w: the context names 32-byte hashes", errMalformed)
		}
		var succ types.PartitionDescriptionRecord
		if err := types.Cbor.Unmarshal(wire.Successor, &succ); err != nil {
			return nil, fmt.Errorf("%w: successor binding: %v", errMalformed, err)
		}
		request := signingauthority.HandoffPoPRequest{Domain: wire.Domain, Successor: &succ, NodeID: wire.NodeID,
			Context: assignment.PoPContext{Network: wire.Network, Attempt: wire.Attempt}}
		copy(request.Context.Predecessor[:], wire.Predecessor)
		copy(request.Context.Identities[:], wire.Identities)
		pop, err := s.authority.SignHandoffPoP(request)
		if err != nil {
			s.log.Warn("refusing a handoff possession proof", slog.String("err", err.Error()))
			return nil, err
		}
		// The authority's only signature outside certification: audit every one, not only the refusals.
		s.log.Info("signed a handoff possession proof",
			slog.String("node", wire.NodeID), slog.Uint64("successorEpoch", succ.Epoch), slog.Uint64("attempt", wire.Attempt),
			slog.String("predecessor", fmt.Sprintf("%x", wire.Predecessor)), slog.String("identities", fmt.Sprintf("%x", wire.Identities)))
		return types.Cbor.Marshal(pop)
	case opSignElectionPoP:
		var wire electionPoPPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: election possession proof request: %v", errMalformed, err)
		}
		if len(wire.NetworkWord) != 32 || len(wire.ChainID) != 32 || len(wire.Custody) != 20 || len(wire.Election) != 20 {
			return nil, fmt.Errorf("%w: the deployment names a 32-byte network word and chain id and 20-byte addresses", errMalformed)
		}
		cand, err := assignment.DecodeCandidate(wire.Candidate)
		if err != nil {
			return nil, fmt.Errorf("%w: candidate: %v", errMalformed, err)
		}
		request := signingauthority.ElectionPoPRequest{Candidate: cand, Attempt: wire.Attempt}
		copy(request.Deployment.NetworkWord[:], wire.NetworkWord)
		copy(request.Deployment.ChainID[:], wire.ChainID)
		copy(request.Deployment.Custody[:], wire.Custody)
		copy(request.Deployment.Election[:], wire.Election)
		pop, err := s.authority.SignElectionPoP(request)
		if err != nil {
			s.log.Warn("refusing an election possession proof", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("signed an election possession proof", slog.Uint64("id", pop.ID), slog.Uint64("attempt", wire.Attempt),
			slog.String("election", fmt.Sprintf("%x", wire.Election)))
		return types.Cbor.Marshal(pop)
	case opSignDelegationPossession:
		var wire delegationPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: delegation possession request: %v", errMalformed, err)
		}
		if len(wire.Network) != 32 || len(wire.Chain) != 32 || len(wire.Election) != 20 || len(wire.RootNodeID) != 32 ||
			len(wire.EvmNodeID) != 32 || len(wire.OperatorPayee) != 20 {
			return nil, fmt.Errorf("%w: malformed delegation request", errMalformed)
		}
		var request signingauthority.DelegationPossessionRequest
		copy(request.Network[:], wire.Network)
		copy(request.Chain[:], wire.Chain)
		copy(request.Election[:], wire.Election)
		r := &request.Request
		r.Id, r.Generation, r.RoleNonce, r.DelegationNonce, r.Expiry = wire.Id, wire.Generation, wire.RoleNonce, wire.DelegationNonce, wire.Expiry
		copy(r.Binding.RootNodeID[:], wire.RootNodeID)
		copy(r.Binding.EvmNodeID[:], wire.EvmNodeID)
		copy(r.Binding.OperatorPayee[:], wire.OperatorPayee)
		r.Binding.RootKey, r.Binding.EvmKey = wire.RootKey, wire.EvmKey
		sig, err := s.authority.SignDelegationPossession(request)
		if err != nil {
			s.log.Warn("refusing a delegation possession signature", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("signed a delegation possession", slog.Uint64("id", wire.Id), slog.Uint64("generation", wire.Generation),
			slog.Uint64("delegationNonce", wire.DelegationNonce), slog.String("election", fmt.Sprintf("%x", wire.Election)))
		return sig, nil
	case opSignPosPoP:
		var wire posPoPPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: P85 possession request: %v", errMalformed, err)
		}
		if len(wire.ResultID) != 32 || len(wire.AssignmentID) != 32 || len(wire.Snapshot) != 32 {
			return nil, fmt.Errorf("%w: the result, assignment and snapshot are 32-byte words", errMalformed)
		}
		request := signingauthority.PosPoPRequest{Attempt: wire.Attempt, ID: wire.ID, Generation: wire.Generation}
		copy(request.ResultID[:], wire.ResultID)
		copy(request.AssignmentID[:], wire.AssignmentID)
		copy(request.Snapshot[:], wire.Snapshot)
		pop, err := s.authority.SignPosPoP(request)
		if err != nil {
			s.log.Warn("refusing a P85 possession proof", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("signed a P85 possession proof", slog.Uint64("id", wire.ID), slog.Uint64("generation", wire.Generation),
			slog.Uint64("attempt", wire.Attempt), slog.String("result", fmt.Sprintf("%x", wire.ResultID)))
		return types.Cbor.Marshal(pop)
	case opSetPosPolicy:
		var wire posPolicyPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: P85 pin: %v", errMalformed, err)
		}
		if len(wire.Network) != 32 || len(wire.ChainID) != 32 || len(wire.Election) != 20 {
			return nil, fmt.Errorf("%w: the pin names a 32-byte network word and chain id and a 20-byte election", errMalformed)
		}
		pin := signingauthority.PosPolicy{IDs: wire.IDs}
		copy(pin.Network[:], wire.Network)
		copy(pin.ChainID[:], wire.ChainID)
		copy(pin.Election[:], wire.Election)
		pctx, cancel := context.WithTimeout(ctx, s.cfg.PinTimeout)
		defer cancel()
		if err := s.authority.SetPosPolicy(pctx, pin); err != nil {
			s.log.Warn("refusing a P85 pin", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("P85 election pinned and verified against the execution client", slog.Any("ids", wire.IDs))
		return nil, nil
	case opSignRegistration:
		var wire registrationPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: registration request: %v", errMalformed, err)
		}
		if len(wire.Owner) != 20 || len(wire.Payee) != 20 {
			return nil, fmt.Errorf("%w: the owner and the payee are 20-byte addresses", errMalformed)
		}
		request := signingauthority.RegistrationRequest{Domain: wire.Domain, ID: wire.ID, Registration: vrregistration.Registration{RootNodeID: wire.RootNodeID,
			RootKey: wire.RootKey, EVMNodeID: wire.EVMNodeID, EVMKey: wire.EVMKey, Nonce: wire.Nonce}}
		copy(request.Owner[:], wire.Owner)
		copy(request.Registration.Payee[:], wire.Payee)
		sig, err := s.authority.SignRegistration(request)
		if err != nil {
			s.log.Warn("refusing a registration signature", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("signed a registration", slog.String("domain", wire.Domain), slog.Uint64("id", wire.ID), slog.Uint64("nonce", wire.Nonce),
			slog.String("owner", fmt.Sprintf("%x", wire.Owner)), slog.String("rootNode", wire.RootNodeID))
		return sig, nil
	case opReloadRegistrationPolicy:
		var wire registrationPolicyPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: registration policy: %v", errMalformed, err)
		}
		if len(wire.Network) != 32 || len(wire.ChainID) != 32 || len(wire.Registry) != 20 {
			return nil, fmt.Errorf("%w: the policy names its deployment: a 32-byte network word and chain id and a 20-byte registry", errMalformed)
		}
		var expect signingauthority.RegistrationDeployment
		copy(expect.Network[:], wire.Network)
		copy(expect.ChainID[:], wire.ChainID)
		copy(expect.Registry[:], wire.Registry)
		var list []signingauthority.RegistrationAuthorization
		for _, x := range wire.Authorized {
			if len(x.Owner) != 20 || len(x.Payee) != 20 {
				return nil, fmt.Errorf("%w: the owner and the payee are 20-byte addresses", errMalformed)
			}
			a := signingauthority.RegistrationAuthorization{Domain: x.Domain, ID: x.ID, RootNodeID: x.RootNodeID, RootKey: x.RootKey}
			copy(a.Owner[:], x.Owner)
			copy(a.Payee[:], x.Payee)
			list = append(list, a)
		}
		if err := s.authority.ReloadRegistrationAuthorizations(expect, list); err != nil {
			s.log.Warn("refusing a registration policy reload", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("registration policy reloaded", slog.Int("authorized", len(list)))
		return nil, nil
	case opStandingReady:
		var wire standingReadyPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: standing readiness request: %v", errMalformed, err)
		}
		expect, err := standingDeploymentFromWire(wire.RootNetwork, wire.RootGenesis, wire.Network, wire.ChainID, wire.Registry, wire.Custody, wire.Election)
		if err != nil {
			return nil, err
		}
		request, err := standingRequestFromWire(wire.Offer)
		if err != nil {
			return nil, err
		}
		if err := s.authority.StandingReady(expect, request.Offer, request.Registration); err != nil {
			return nil, err
		}
		return nil, nil
	case opSignStanding:
		var wire standingPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: standing request: %v", errMalformed, err)
		}
		request, err := standingRequestFromWire(wire)
		if err != nil {
			return nil, err
		}
		sig, err := s.authority.SignStanding(request)
		if err != nil {
			s.log.Warn("refusing a standing-consent signature", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("signed a standing-consent statement", slog.Uint64("id", wire.ID), slog.Uint64("version", wire.Version),
			slog.Uint64("nonce", wire.Nonce), slog.String("owner", fmt.Sprintf("%x", wire.Owner)), slog.String("rootNode", wire.RootNodeID))
		return sig, nil
	case opReloadStandingPolicy:
		var wire standingPolicyPayload
		if err := types.Cbor.Unmarshal(payload, &wire); err != nil {
			return nil, fmt.Errorf("%w: standing policy: %v", errMalformed, err)
		}
		expect, err := standingDeploymentFromWire(wire.RootNetwork, wire.RootGenesis, wire.Network, wire.ChainID, wire.Registry, wire.Custody, wire.Election)
		if err != nil {
			return nil, err
		}
		var list []signingauthority.StandingAuthorization
		for _, x := range wire.Authorized {
			if len(x.Owner) != 20 || len(x.Payee) != 20 {
				return nil, fmt.Errorf("%w: the owner and the payee are 20-byte addresses", errMalformed)
			}
			a := signingauthority.StandingAuthorization{ID: x.ID, CustodyGeneration: x.CustodyGeneration, Version: x.Version, Nonce: x.Nonce,
				Action: vrregistration.StandingAction(x.Action), RootNodeID: x.RootNodeID, RootKey: x.RootKey}
			copy(a.Owner[:], x.Owner)
			copy(a.Payee[:], x.Payee)
			list = append(list, a)
		}
		if err := s.authority.ReloadStandingAuthorizations(expect, list); err != nil {
			s.log.Warn("refusing a standing policy reload", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("standing policy reloaded", slog.Int("authorized", len(list)))
		return nil, nil
	case opCompleteEnrollment:
		var conf types.PartitionDescriptionRecord
		if err := types.Cbor.Unmarshal(payload, &conf); err != nil {
			return nil, fmt.Errorf("%w: shard configuration: %v", errMalformed, err)
		}
		if err := s.authority.CompleteEnrollment(&conf); err != nil {
			// The operator's client receives only the refusal's name, so the reason is logged here,
			// where whoever runs this process can read which check the configuration failed.
			s.log.Warn("refusing to complete the enrollment", slog.String("err", err.Error()))
			return nil, err
		}
		s.log.Info("enrollment complete",
			slog.String("shardConfHash", fmt.Sprintf("%x", s.authority.Enrollment().ShardConfHash)))
		return nil, nil
	case opReplaceSession:
		var target string
		if managed := s.cfg.ManagedSession.Target; managed != "" {
			if err := types.Cbor.Unmarshal(payload, &target); err != nil || target == "" || filepath.IsAbs(target) || filepath.Clean(target) == managed {
				return nil, ErrManagedSession
			}
			target = filepath.Clean(target)
		}
		return s.replaceSession(target)
	case opPublishSession:
		var request publishSessionRequest
		if err := types.Cbor.Unmarshal(payload, &request); err != nil {
			return nil, fmt.Errorf("%w: publication request: %v", errMalformed, err)
		}
		var result publishSessionResult
		if request.Target != "" && filepath.Clean(request.Target) == s.cfg.ManagedSession.Target {
			publication, err := s.publishSession(request.Replace, false)
			if err != nil {
				return nil, err
			}
			result = publishSessionResult{Managed: publication.Managed, Issued: publication.Issued, ActiveAlternate: publication.ActiveAlternate}
		}
		return types.Cbor.Marshal(result)
	case opStatus, opRestoreStatus:
		return types.Cbor.Marshal(statusPayloadOf(s.authority.Status()))
	case opPosPolicyStatus:
		return types.Cbor.Marshal(s.authority.PosPolicyStatus())
	case opEnrollment:
		enrollment, err := types.Cbor.Marshal(s.authority.Enrollment())
		if err != nil {
			return nil, fmt.Errorf("encoding the enrollment: %w", err)
		}
		// A missing key is reported as a refusal rather than as an enrollment without one: an
		// operator asking what this authority is must not receive a half-answer.
		key, err := s.authority.SigningPublicKey()
		if err != nil {
			return nil, err
		}
		return types.Cbor.Marshal(enrollmentPayload{Enrollment: enrollment, PublicKey: key})
	}
	return nil, fmt.Errorf("%w: %s", errWrongEndpoint, operation)
}

/*
replaceSession fences the current client and issues the credential for the new one.

The whole replacement is one critical section, and this is the reason: the authority decides the
order of two concurrent replacements, and the server must store them in that same order. Advancing
the generation outside the lock lets an earlier issuance overwrite a later credential. Managed
publication uses the same lock through the file write so its writers follow the issuance order.

Within the section the authority advances its generation first. If that fails there is no new
credential and the old one keeps working, because the old generation is still the current one inside
the authority: the two must not disagree about who is admitted. If it succeeds, the old credential
stops being accepted in the same step, and the new credential is returned exactly once. The server
keeps only what it needs to compare against, and cannot produce it again for anyone who missed it.
*/
func (s *Server) replaceSession(target string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.replaceSessionLocked(target, nil)
}

// SessionProvisioned reports whether the operator has installed the first managed
// credential. Scope changes can fence that session without losing this fact.
func (s *Server) SessionProvisioned() bool {
	return s.provisioned.Load()
}

// FollowSession repairs an incumbent's session after a verified scope change.
// An explicit replacement to another destination fences the managed credential
// for the rest of that scope, so a live session takes precedence over the file.
func (s *Server) FollowSession() error {
	if !s.SessionProvisioned() {
		return nil
	}
	_, err := s.publishSession(false, true)
	return err
}

func (s *Server) publishSession(replace, follow bool) (SessionPublication, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	result := SessionPublication{Managed: true}
	status := s.authority.Status()
	if status.Retired && !replace {
		return result, nil
	}
	if !replace && s.hasSession && s.session.Generation() == status.Generation {
		if s.sessionTarget != s.cfg.ManagedSession.Target {
			result.ActiveAlternate = s.sessionTarget
			return result, nil
		}
		if follow {
			return result, nil
		}
		matches, err := s.cfg.ManagedSession.Matches(s.credential)
		if err != nil {
			s.log.Error("checking the managed client credential", "error", err)
			return result, ErrCredentialPublication
		}
		if matches && s.session.Generation() == s.authority.Status().Generation {
			s.provisioned.Store(true)
			return result, nil
		}
	}
	_, err := s.replaceSessionLocked(s.cfg.ManagedSession.Target, s.cfg.ManagedSession.Publish)
	result.Issued = err == nil
	return result, err
}

func (s *Server) clearSessionLocked() {
	s.hasSession = false
	s.credential = nil
	s.sessionTarget = ""
}

// replaceSessionLocked orders both issuance and managed publication with every
// operator replacement. A failed publication leaves no admitted credential.
func (s *Server) replaceSessionLocked(target string, publish func([]byte) error) ([]byte, error) {
	credential, err := NewCredential()
	if err != nil {
		return nil, err
	}
	session, err := s.authority.ReplaceSession()
	if err != nil {
		return nil, err
	}
	if publish != nil {
		s.clearSessionLocked()
		if err := publish(credential); err != nil {
			s.log.Error("publishing the managed client credential", "error", err)
			return nil, ErrCredentialPublication
		}
		s.provisioned.Store(true)
		if session.Generation() != s.authority.Status().Generation {
			return nil, signingauthority.ErrFenced
		}
	}
	s.session = session
	s.sessionTarget = target
	s.hasSession = true
	s.credential = append([]byte(nil), credential...)
	return credential, nil
}

func decodeRequest(wire reservePayload) (signingauthority.Request, error) {
	var (
		uc        types.UnicityCertificate
		technical certification.TechnicalRecord
		proposed  certification.BlockCertificationRequest
	)
	if err := types.Cbor.Unmarshal(wire.UC, &uc); err != nil {
		return signingauthority.Request{}, fmt.Errorf("%w: certificate: %v", errMalformed, err)
	}
	if err := types.Cbor.Unmarshal(wire.Technical, &technical); err != nil {
		return signingauthority.Request{}, fmt.Errorf("%w: technical record: %v", errMalformed, err)
	}
	if err := types.Cbor.Unmarshal(wire.Proposed, &proposed); err != nil {
		return signingauthority.Request{}, fmt.Errorf("%w: proposed request: %v", errMalformed, err)
	}
	return signingauthority.Request{UC: &uc, Technical: &technical, Proposed: &proposed}, nil
}

// ErrPathHeld is a socket path an authority process is already serving. It is reported rather than
// taken over: see ListenUnix.
var ErrPathHeld = errors.New("service: the socket path is held by a running authority")

// lockSuffix names the file whose lock is a claim on one socket path. It sits next to the socket
// rather than inside it, because the socket is removed and recreated and the claim must outlive that.
const lockSuffix = ".lock"

/*
ListenUnix creates a Unix domain socket for one endpoint, in a directory only its owner may enter.

The socket file itself is created with the process umask applied, so the directory is what carries
the access decision: 0700, owned by the user running the authority. Credentials admit operations;
the file mode is what keeps a stranger from reaching the endpoint to present one.

Claiming the path comes first, and it is an exclusive lock on a file beside it, held for as long as
the listener is open. Without it, a second authority started on the same path would remove the socket
and listen on it, and the shard node dialling that path would then be reaching a different authority
with a different key while the first one was still running and still holding its reservation. There
is nothing in the exchange that would notice: the operations are the same and the refusals are the
same. Two authorities for one enrolled node is the condition §3 exists to prevent, so this is refused
as ErrPathHeld rather than resolved in favour of whoever started last.

The lock is what tells a socket left by a process that is gone from one a process is still serving:
the kernel releases it when that process dies, and only then is removing the socket file correct.
*/
func ListenUnix(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating the socket directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("restricting the socket directory: %w", err)
	}
	lock, err := os.OpenFile(path+lockSuffix, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("opening the socket claim: %w", err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("%w: %s (%v)", ErrPathHeld, path, err)
	}
	// Past the claim, an existing socket is one nobody is serving.
	if info, err := os.Stat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			_ = lock.Close()
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			_ = lock.Close()
			return nil, fmt.Errorf("removing a stale socket: %w", err)
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		_ = lock.Close()
		return nil, fmt.Errorf("listening on %s: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		_ = lock.Close()
		return nil, fmt.Errorf("restricting the socket: %w", err)
	}
	return &claimedListener{Listener: l, lock: lock}, nil
}

// claimedListener holds the claim on its path for as long as it is open. The lock file is left in
// place on close: what matters is the lock, and the next authority on this path locks the same file.
type claimedListener struct {
	net.Listener
	lock *os.File
}

func (l *claimedListener) Close() error {
	err := l.Listener.Close()
	if lockErr := l.lock.Close(); err == nil {
		err = lockErr
	}
	return err
}

func derefEpoch(e *uint64) uint64 {
	if e == nil {
		return 0
	}
	return *e
}

func standingDeploymentFromWire(rootNetwork uint64, rootGenesis, network, chainID, registry, custody, election []byte) (vrregistration.StandingDeployment, error) {
	d := vrregistration.StandingDeployment{RootNetwork: rootNetwork}
	if len(rootGenesis) != 32 || len(network) != 32 || len(chainID) != 32 || len(registry) != 20 || len(custody) != 20 || len(election) != 20 {
		return d, fmt.Errorf("%w: a standing deployment is a 32-byte root genesis, network word and chain id and 20-byte addresses", errMalformed)
	}
	copy(d.RootGenesis[:], rootGenesis)
	copy(d.Network[:], network)
	copy(d.ChainID[:], chainID)
	copy(d.Registry[:], registry)
	copy(d.Custody[:], custody)
	copy(d.Election[:], election)
	return d, nil
}

func standingRequestFromWire(wire standingPayload) (signingauthority.StandingRequest, error) {
	if len(wire.Owner) != 20 || len(wire.Payee) != 20 {
		return signingauthority.StandingRequest{}, fmt.Errorf("%w: the owner and the payee are 20-byte addresses", errMalformed)
	}
	request := signingauthority.StandingRequest{
		Offer: vrregistration.StandingOffer{ID: wire.ID, CustodyGeneration: wire.CustodyGeneration, Version: wire.Version, Nonce: wire.Nonce,
			Action: vrregistration.StandingAction(wire.Action)},
		Registration: vrregistration.Registration{RootNodeID: wire.RootNodeID, RootKey: wire.RootKey, EVMNodeID: wire.EVMNodeID, EVMKey: wire.EVMKey},
	}
	copy(request.Offer.Owner[:], wire.Owner)
	copy(request.Registration.Payee[:], wire.Payee)
	return request, nil
}
