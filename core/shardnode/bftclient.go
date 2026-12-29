package shardnode

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/epoch/install"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/network/protocol/handshake"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/steptrace"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/monitoring"
)

/*
RootNetwork is the part of the shard network BFTClient uses: send to root nodes, and read what they
send back. Narrow on purpose — the concrete network.ShardNetwork satisfies it, and depending on the
interface is what lets the subscription-renewal path below be tested against a real BFTClient rather
than only read.
*/
type RootNetwork interface {
	Send(ctx context.Context, msg any, receivers ...peer.ID) error
	ReceivedChannel() <-chan any
	// Delivered tells the network that a message from ReceivedChannel has been taken over: until then it uses one of its sender's places.
	Delivered(msg any)
}

// RoundDriver is what BFTClient hands every accepted certificate to. Round
// implements it; BFTClient depends only on this interface so the root-chain
// protocol (handshake, UC feed, classification, non-equivocation) stays
// separated from the round logic that consumes it — see
// docs/adr/0001-executor-boundary.md.
type RoundDriver interface {
	HandleCertificate(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error
}

// BFTClientOptions are ported from aggregator-go/internal/bft's
// NetworkOptions and heartbeat/inactivity constants.
type BFTClientOptions struct {
	HandshakeNodes    int           // how many root nodes to handshake with
	CertNodes         int           // how many root nodes to submit certification requests to
	HeartbeatInterval time.Duration // how often to check for inactivity
	InactivityTimeout time.Duration // re-handshake if no UC received for this long
	// T2Timeout is the configured shard T2. An outstanding submission with no forward certificate delivery triggers a handshake
	// after this interval (zero disables the submission watchdog).
	T2Timeout time.Duration
	// MinCertifiedBlockInterval is the shard configuration's minimum interval, enforced by Node's signing round.
	MinCertifiedBlockInterval time.Duration
	// RootBlockRate is the root cadence used to size T2 when the signing interval is enabled.
	RootBlockRate time.Duration
	// ResubmitMinInterval is the least time between two sends of the same pending certification request (zero: DefaultResubmitMinInterval).
	ResubmitMinInterval time.Duration
	// MaxResubmits bounds the re-sends of one pending request (zero: DefaultMaxResubmits; negative disables re-sending).
	MaxResubmits int
	// ResendInterval is the base of the timed exact re-send of a pending request (resend.go): the same signed bytes are sent again once
	// ResendInterval plus a random jitter of up to half of it has passed since their last send without progress (zero: DefaultResendInterval;
	// negative disables the timed re-send, the duplicate-triggered one stays). The re-sends count toward MaxResubmits.
	ResendInterval time.Duration
	// PendingWarnAfter is how long a certification request may be pending, or the shard may go without a non-repeat certificate while work remains,
	// before a warning is logged (zero: DefaultPendingWarnAfter; negative disables the warning, not the gauges). An operational threshold, not a
	// delivery deadline: it says nothing about T2 (#976).
	PendingWarnAfter time.Duration
	// RepeatWarnAfter is the number of consecutive repeat certificates that raises the same warning (zero: DefaultRepeatWarnAfter; negative: the
	// repeat count alone never warns).
	RepeatWarnAfter int
	// PendingWarnEvery is the least time between two such warnings (zero or negative: DefaultPendingWarnEvery).
	PendingWarnEvery time.Duration
	// StartupHandshakeInterval is how often the handshake is re-sent until the first certificate arrives (zero
	// disables the early retry). A root that has not yet loaded the shard drops the handshake without an answer; waiting
	// a full InactivityTimeout for the next one let a validator fall far behind the cluster (H3 lane run3).
	StartupHandshakeInterval time.Duration
	// InstalledShardConfs seeds the shard configuration set with entries (shard epoch -> hash) the caller has ALREADY verified from
	// committed assignment steps (the followed bundles replayed before the node is built). Genesis is always present; an entry that
	// contradicts it is refused. Anything a persisted certificate, a peer or the execution client claims does not belong here.
	InstalledShardConfs map[uint64][]byte

	// UTBStore, when set, receives the signed trust-base entries a version 2 certification response carries: each is authenticated from the predecessor
	// the store already holds (strictly, by the old committee's quorum) and appended; an invalid or conflicting entry is dropped and never installed. A
	// client without a store ignores the entries and answers its certificates exactly as before.
	UTBStore *utbstore.Store
	// QualityVerifier selects the governed response route and checks the pair
	// against independently authenticated historical assignments.
	QualityVerifier certification.QualityVerifier
	QualityLookup   func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) ([]byte, error)
	// OnTrustBaseGap is called when an attached entry does not directly follow the store's tip (epochs were missed, or the store is behind): the
	// consumer fetches the missing range from a root (GetTrustBase). have is the store's tip epoch, got the offered entry's epoch.
	OnTrustBaseGap func(have, got uint64)
	// OnTrustBaseEntry is called for each entry newly appended, in epoch order, so a consumer can derive the committee it names (utb.Projection).
	OnTrustBaseEntry func(entry *types.RootTrustBaseV2)
}

// startupHandshakeDelay is the wait before startup handshake attempt n (0-based): the base interval for the first
// startupFixedAttempts, then doubling, never longer than ceiling (the InactivityTimeout the steady state uses).
func startupHandshakeDelay(base, ceiling time.Duration, n int) time.Duration {
	d := base
	for i := startupFixedAttempts; i <= n && d < ceiling; i++ {
		d *= 2
	}
	if ceiling > 0 && d > ceiling {
		d = ceiling
	}
	return d
}

const startupFixedAttempts = 5

// Defaults of the re-send of a pending certification request (see resubmitPending).
const (
	DefaultResubmitMinInterval = 5 * time.Second
	DefaultMaxResubmits        = 10
	// The pending-work diagnostics (#976): operational defaults, not deadlines.
	DefaultPendingWarnAfter = 60 * time.Second
	DefaultRepeatWarnAfter  = 3
	DefaultPendingWarnEvery = 60 * time.Second
)

var DefaultBFTClientOptions = BFTClientOptions{
	HandshakeNodes:    defaultHandshakeNodes,
	CertNodes:         defaultNofRootNodes,
	HeartbeatInterval: 5 * time.Second,
	InactivityTimeout: 30 * time.Second,

	StartupHandshakeInterval: 2 * time.Second,
}

// BFTClient is the shard-node framework's root-chain protocol client: it
// owns the libp2p connection to the root chain, subscribes to the UC feed,
// verifies and classifies every certificate received, and hands accepted
// ones to a RoundDriver. Ported from aggregator-go/internal/bft/client.go
// with its durable-proposal machinery dropped — see
// docs/adr/0001-executor-boundary.md §"What changed in the port": an
// Executor that only ever commits a UC-certified block has nothing to
// abandon on restart, so the recovery path that machinery existed for does
// not apply here.
type BFTClient struct {
	activationGate *RootActivationGate
	partitionID    types.PartitionID
	shardID        types.ShardID
	// shardConfHash is the hash of the GENESIS shard configuration THIS NODE was started with: the deployment identity pin. It is
	// owned by this client — cloned on the way in — so a caller that later mutates its own slice cannot change what this node
	// enforces, and it is never derived from a certificate, a checkpoint, a peer or the execution client: those are the claims under
	// test. The identity handed to the admission factory is this hash, always: assignments never replace it (see confs).
	shardConfHash []byte
	// confs is what every certificate must commit to (#134): the shard configuration hash of the shard epoch the certificate itself
	// claims (its technical record's epoch, which the unicity certificate binds). It starts with the genesis entry (epoch 0) and gains
	// an entry only from a verified committed assignment step (InstallShardConf), so an old-epoch certificate keeps verifying under its
	// own hash, a new one under its own, and a certificate of epoch N carrying epoch N-1's hash is refused.
	confs   *ShardConfSet
	confsMu sync.Mutex
	nodeID  string

	peer           *network.Peer
	net            RootNetwork
	signer         abcrypto.Signer
	trustBaseStore TrustBaseStore
	driver         RoundDriver
	log            *slog.Logger
	superseded     supersession // see WatchSupersession
	opts           BFTClientOptions
	metrics        *Metrics // optional; nil-safe, see metrics.go
	health         *Health  // optional; nil-safe, see health.go

	observeCertification func(certifiedExecutionParent) // set by Node when the signing interval is enabled

	// recordedT2 is the T2 of the chain's timing record, zero without one. blockInterval is the interval of this node's blocks, which the
	// relay adds to its delay. Both are durations, and the round replaces them while the client runs.
	recordedT2, blockInterval atomic.Int64

	// arrived is when the response now being delivered was queued, for the slow step's log line; Run alone touches it
	arrived time.Time
	retry   heldRetry // see bftclient_retry.go

	admissionFactory     CertificateAdmissionFactory
	admissionGate        FinalityBoundary
	admissionSink        RoundDriver
	admission            CertificateAdmission
	admissionWake        chan struct{}
	feedPending          *types.UnicityCertificate
	feedPendingCount     uint8
	feedHeld             *types.UnicityCertificate
	feedHeldIdentity     [32]byte
	configuredApplied    [32]byte
	configuredFailed     [32]byte
	hasConfiguredApplied bool
	hasConfiguredFailed  bool
	running              bool
	seeded               bool
	configuredStarted    bool
	admissionEpoch       uint64
	admissionEpochSet    bool

	mu  sync.Mutex
	luc *types.UnicityCertificate
	// submittedSinceHandshake tracks whether this node has given the root chain a reason to renew
	// its subscription since the last time it asked for one. See renewSubscriptionIfIdle.
	submittedSinceHandshake bool
	// lastRenewedFor coalesces renewal per CERTIFICATE: several deliveries about the same one — a
	// retransmission, a retry of a failed application — ask for a subscription at most once.
	lastRenewedFor deliveryAttempt
	// nextRenewalAllowed and renewalBackoff bound retrying a handshake that is failing.
	nextRenewalAllowed time.Time
	renewalBackoff     time.Duration
	// unapplied names the certificate whose delivery to the driver FAILED, and is cleared as soon
	// as one succeeds. It is the applied cursor kept separate from the observation cursor `luc`
	// (design §5): a driver error leaves `luc` ahead of what was actually applied, and without
	// this the retransmission that would retry it is classified UCDuplicate and dropped, so the
	// failure is never retried by any route. It is not a queue — only the latest failure is worth
	// retrying, since a later certificate supersedes an earlier one.
	unapplied *deliveryAttempt

	// attemptGen is the generation of the pending attempt (resend.go): it advances on a new attempt, on every adopted certificate and on an
	// installed shard configuration, and an attempt of an older generation is never sent again.
	attemptGen uint64
	// attempts counts the attempts made, whatever their generation: outstandingRequest.order.
	attempts uint64
	// activation is Run's catch-up with a root epoch installed beyond the held certificate (activation.go). Run alone touches it.
	activation activationCatchUp
	// lastWatchdogAttempt records the start of the watchdog's trust-base lookup, even if the lookup fails. Run alone touches it.
	lastWatchdogAttempt time.Time
	// outstanding is the request this client last submitted and the certificate it was submitted on: the request is still
	// pending exactly while that certificate is the held one (a certificate that advances the round replaces the held one, and
	// the next Submit replaces this).
	outstanding *outstandingRequest
	// consecutiveRepeats counts the repeat certificates adopted since the last non-repeat one (#976); the time of that last non-repeat is
	// the progress clock's Advanced. Both are updated by noteAdoptedLocked on BOTH adoption paths and are in memory: a restart resets them,
	// and the diagnostics built on them say so.
	consecutiveRepeats int
	// requestBytes is the size of the latest certification request.
	requestBytes    int
	lastPendingWarn time.Time
	// resubmitWanted is set by the configured-mode feed observer, which performs no network I/O, to ask Run to re-send.
	resubmitWanted bool

	// progress is the common progress clock: it moves only on an adopted certificate (see UsefulProgress). Use clock().
	progress     *progressClock
	progressInit sync.Once
	// lastHandshake is when a handshake was last sent (UnixNano): the inactivity re-handshake is paced at one per InactivityTimeout, so a
	// stalled node asks again on that cadence, not once per heartbeat. It is pacing only, never evidence of progress.
	lastHandshake atomic.Int64
	// firstResponse is set once a certificate has been adopted; it ends the early startup handshake retry. An invalid, stale or duplicate
	// response does not end it.
	firstResponse atomic.Bool
	profile2      *Profile2Consumer

	// follower, when set and true, makes this client a non-active follower: it sends nothing to the roots (no handshake, no request) and
	// takes certificates only from FollowCertificate. Read on every use, so a promotion takes effect at the next one.
	role atomic.Pointer[roleHolder]
	// followOnly: no role installed here is ever active (Node.SetFollowOnly).
	followOnly atomic.Bool
	// followed carries certificates from a non-root follow source into Run, where they are handled exactly as a root's response.
	followed chan *certification.CertificationResponse
	// wasFollower is Run's memory of the last role it saw: a promotion handshakes at once (RoleChanged, else the next heartbeat).
	wasFollower bool
	roleWake    chan struct{}
	// heldTR is the technical record of the held certificate luc (set with it), for the UC relay.
	heldTR *certification.TechnicalRecord
	// relay asks active peers for a newer verified pair when the roots have given no useful progress (see SetRelay).
	relay *ucRelayClient
}

// RoleChanged tells Run that the follower predicate may have changed (a verified activation installed or retired this node), so that a
// promotion subscribes to the roots now instead of at the next heartbeat. It never blocks.
func (c *BFTClient) RoleChanged() {
	select {
	case c.roleWake <- struct{}{}:
	default:
	}
}

// checkRole handshakes with the roots when the node has just stopped being a follower.
func (c *BFTClient) checkRole(ctx context.Context) {
	follower := c.isFollower()
	if follower == c.wasFollower {
		return
	}
	c.wasFollower = follower
	if follower {
		c.relayCancel() // the role ended: a relay batch still asking stops
		return
	}
	if c.log != nil {
		c.log.InfoContext(ctx, "promoted from follower: subscribing to the roots")
	}
	if err := c.sendHandshake(ctx); err != nil && c.log != nil {
		c.log.ErrorContext(ctx, "handshake after promotion failed", slog.String("err", err.Error()))
	}
}

// ErrFollower refuses root traffic while this client is a non-active follower.
var ErrFollower = errors.New("shardnode: non-active follower: no root traffic")

// SetFollowerRole installs the non-active predicate (see BFTClient.follower). Call before Run.
func (c *BFTClient) SetFollowerRole(nonActive func() bool) { c.SetRole(funcRole{nonActive}) }

// SetRole installs the published role lease. Call before Run.
func (c *BFTClient) SetRole(l RoleLease) { c.role.Store(followOnlyRole(c.followOnly.Load(), l)) }

func (c *BFTClient) isFollower() bool {
	_, active := c.role.Load().current()
	return !active
}

// Holds reports whether this client's held certificate (adopted after durable admission) is at or past uc: the acknowledgement a follow
// source uses to stop re-offering a certificate.
func (c *BFTClient) Holds(uc *types.UnicityCertificate) bool {
	c.mu.Lock()
	luc := c.luc
	c.mu.Unlock()
	if luc == nil || uc == nil {
		return false
	}
	if luc.GetRootEpoch() != uc.GetRootEpoch() {
		return luc.GetRootEpoch() > uc.GetRootEpoch()
	}
	return luc.GetRootRoundNumber() >= uc.GetRootRoundNumber()
}

// FollowCertificate hands Run a certificate obtained from a non-root source (an archive record's resulting pair). It is untrusted until Run
// verifies it through the same admission as a root's response. It never blocks: with the queue full the newest offer is dropped, and the
// follow source offers again. It reports whether the offer was queued.
func (c *BFTClient) FollowCertificate(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) bool {
	if uc == nil || tr == nil {
		return false
	}
	// Archive decoding attaches the preimage to the technical record. The
	// same verifier used for root responses reads it from the envelope.
	cr := &certification.CertificationResponse{Partition: c.partitionID, Shard: c.shardID, UC: *uc, Technical: *tr, QualityPair: bytes.Clone(tr.QualityPair)}
	cr.Technical.QualityPair = nil
	select {
	case c.followed <- cr:
		return true
	default:
		return false
	}
}

// SetProfile2Consumer enables the proof-gated epoch boundary before Run.
// The configured journal admission path needs its own proof-aware durability
// boundary; until i-b/H4 supplies it, combining the two modes fails closed.
func (c *BFTClient) SetProfile2Consumer(consumer *Profile2Consumer) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return ErrClientRunning
	}
	if consumer == nil {
		return ErrProfile2Unready
	}
	if c.admissionFactory != nil {
		return fmt.Errorf("%w: profile 2 requires proof-aware journal admission", ErrAdmissionMode)
	}
	c.profile2 = consumer
	return nil
}

func (c *BFTClient) classifyUC(prev, next *types.UnicityCertificate) (UCClass, error) {
	if c.profile2 != nil {
		return c.profile2.Classify(prev, next)
	}
	if next != nil && c.admission != nil {
		if gate, ok := c.admission.(interface{ Profile2Ready(uint64) bool }); ok && gate.Profile2Ready(next.GetRootEpoch()) {
			return ClassifyUCEpoch(prev, next)
		}
	}
	return ClassifyUC(prev, next)
}

// classifyDurable classifies a certificate the configured journal has already admitted durably as its tip (deliverConfigured). It is
// classifyUC, except across installed epochs this node adopted no certificate of: a root-free follower's head follower offers only the
// newest certificate, so its in-memory LUC can be several root epochs behind the journal's tip (bft-core#1067). The journal authenticated
// the certificate against the node's verified epoch history and checked that it extends its durable chain, and every epoch up to the
// certificate's is installed (the epoch classifier is selected only then), so the comparison is the boundary one, the previous
// certificate taken as of the epoch before: partition-round order, repeat and equivocation are checked exactly as at a single handoff. A
// restart reaches the same state, seeding the LUC from the journal's tip. Everything else keeps classifyUC's verdict.
func (c *BFTClient) classifyDurable(prev, next *types.UnicityCertificate) (UCClass, error) {
	class, err := c.classifyUC(prev, next)
	if !errors.Is(err, ErrImpossibleUCOrder) || c.profile2 != nil || prev == nil || next == nil || prev.UnicitySeal == nil || next.UnicitySeal == nil {
		return class, err
	}
	gate, ok := c.admission.(interface{ Profile2Ready(uint64) bool })
	if !ok || !gate.Profile2Ready(next.GetRootEpoch()) || next.GetRootEpoch() <= prev.GetRootEpoch()+1 {
		return class, err
	}
	shifted := *prev
	seal := *prev.UnicitySeal
	seal.Epoch = next.GetRootEpoch() - 1
	shifted.UnicitySeal = &seal
	return ClassifyUCEpoch(&shifted, next)
}

// outstandingRequest is a submitted certification request awaiting the certificate of its round. The signed request is kept
// as submitted: a re-send puts the same bytes on the wire, it never re-signs or rebuilds.
type outstandingRequest struct {
	req         *certification.BlockCertificationRequest
	on          deliveryAttempt // the held certificate the request was submitted on
	firstSent   time.Time       // the first submission of this logical attempt: a re-send never changes it (lastSent does)
	submittedAt time.Time       // the first transport-successful send, which arms the subscription watchdog
	lastSent    time.Time
	resent      int // re-sends that put a copy on the way or failed
	// gen is the generation the attempt was made in (resend.go). It never changes; wire, req, on and rootEpoch never change either.
	gen uint64
	// order is the attempt's place among all of this client: a root is sent no request of an earlier attempt after one of a later.
	order uint64
	// wire is the request's canonical encoding, frozen when the attempt is made: every send puts exactly these bytes on the wire, and req is
	// a private decoded copy of them (never the caller's request).
	wire []byte
	// jitter is the random part of the next timed re-send's delay, drawn once per send.
	jitter time.Duration
	// token is the role token the request was produced under (bound), so that a re-send is admitted only under that same role.
	token uint64
	bound bool
	// rootEpoch is the root epoch of the certificate the request was built on. Once a later root epoch is installed the request is one of
	// the closed epoch (it lacks the transition the first block of the new one carries): it is cancelled, never sent again (#1036).
	rootEpoch uint64
}

// ErrRequestAcrossActivation refuses a certification request built on a certificate of a root epoch before the installed one (#1036).
var ErrRequestAcrossActivation = errors.New("shardnode: certification request built before the installed root activation")

// installedRootEpoch is the root epoch this client's admission or trust store has installed, if it knows one.
func (c *BFTClient) installedRootEpoch() (uint64, bool) {
	c.mu.Lock()
	admission := c.admission
	c.mu.Unlock()
	if admission != nil {
		return admission.RootEpoch(), true
	}
	if store, ok := c.trustBaseStore.(interface{ CurrentRootEpoch() (uint64, bool) }); ok {
		return store.CurrentRootEpoch()
	}
	return 0, false
}

// crossesActivation reports whether a request built on a certificate of root epoch built is now one of a closed epoch.
func (c *BFTClient) crossesActivation(built uint64) bool {
	installed, ok := c.installedRootEpoch()
	return ok && installed > built
}

// In-flight policy for a certification request (#1036), the follower stack's (role.go): the request is bound to the root epoch of the
// certificate that authorised it (withRequestOrigin, set by the round that built it on that certificate), and that origin is checked against
// the installed root epoch immediately before EACH network send (sendRequest): the first one, a retry of the round and a duplicate-triggered
// re-send alike. No lock is held across the trust-base lookup, the root selection or the send; a send admitted before an activation is
// installed completes, none starts after it. The roots refuse such a request too (storage.ErrRequestBeforeActivation): this is not the
// security boundary, it keeps an honest shard from sending what they must refuse.
type requestOriginKey struct{}

// withRequestOrigin binds the requests sent under ctx to the root epoch of the certificate that authorised them.
func withRequestOrigin(ctx context.Context, rootEpoch uint64) context.Context {
	return context.WithValue(ctx, requestOriginKey{}, rootEpoch)
}

// requestOriginOf is the root epoch withRequestOrigin bound, if any.
func requestOriginOf(ctx context.Context) (uint64, bool) {
	e, ok := ctx.Value(requestOriginKey{}).(uint64)
	return e, ok
}

// deliveryAttempt identifies one certificate for retry purposes. Rounds are enough: a UCDuplicate
// has, by classification, the same partition round, the same root round and a byte-identical input
// record as the certificate held, so a duplicate matching these is the same certified statement.
type deliveryAttempt struct {
	partitionRound uint64
	rootRound      uint64
}

func NewBFTClient(
	peer *network.Peer,
	net RootNetwork,
	signer abcrypto.Signer,
	partitionID types.PartitionID,
	shardID types.ShardID,
	shardConfHash []byte,
	trustBaseStore TrustBaseStore,
	driver RoundDriver,
	log *slog.Logger,
	opts BFTClientOptions,
) (*BFTClient, error) {
	if len(shardConfHash) == 0 {
		return nil, errors.New("no shard configuration hash: a certificate would then be accepted whatever configuration it was issued under")
	}
	if err := validateShardConfHashWidth(shardConfHash); err != nil {
		return nil, err
	}
	if peer == nil {
		return nil, errors.New("peer is nil")
	}
	if net == nil {
		return nil, errors.New("network is nil")
	}
	if trustBaseStore == nil {
		return nil, errors.New("trust base store is nil")
	}
	// driver may be nil here and supplied later via SetDriver — see that
	// method's comment for why (Round needs a Submitter, which BFTClient
	// implements, so one of the two must be constructible before the other
	// is complete). Run refuses to start without one.
	confSet, err := NewShardConfSet(shardConfHash)
	if err != nil {
		return nil, err
	}
	c := &BFTClient{
		partitionID:    partitionID,
		shardID:        shardID,
		shardConfHash:  bytes.Clone(shardConfHash),
		confs:          confSet,
		nodeID:         peer.ID().String(),
		peer:           peer,
		net:            net,
		signer:         signer,
		trustBaseStore: trustBaseStore,
		driver:         driver,
		log:            log,
		opts:           opts,
		followed:       make(chan *certification.CertificationResponse, 4),
		roleWake:       make(chan struct{}, 1),
	}
	c.clock() // the clock starts at construction: a node that starts into silence has an age
	return c, nil
}

// SeedLUC installs a previously-persisted last UC (see store.go) so a
// restarted node's non-equivocation check and root-node selection have
// somewhere to start from other than scratch. Call before Run.
func (c *BFTClient) SeedLUC(uc *types.UnicityCertificate) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return ErrClientRunning
	}
	if c.admissionFactory != nil {
		return fmt.Errorf("%w: legacy LUC seed after configured admission attachment", ErrAdmissionMode)
	}
	c.luc = uc
	c.seeded = uc != nil
	return nil
}

// SetDriver supplies the RoundDriver that processes accepted certificates.
// Exists as a separate step from the constructor because a Round (the
// framework's usual RoundDriver) needs a Submitter — which BFTClient itself
// implements — so building "Round, then BFTClient" and "BFTClient, then
// Round" are both partially circular; this breaks the cycle by letting
// BFTClient exist (and be usable as a Submitter) before its driver is
// finalized. See node.go for the wiring order this enables.
func (c *BFTClient) SetDriver(driver RoundDriver) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return ErrClientRunning
	}
	if c.admissionFactory != nil {
		return fmt.Errorf("%w: driver is frozen after configured admission attachment", ErrAdmissionMode)
	}
	c.driver = driver
	return nil
}

// SetCertificateAdmission installs an optional pre-LUC admission boundary. It is intentionally
// BFTClient-only: no production Node or CLI path selects it yet. The explicit sink is not the
// legacy persisting driver and is invoked only for a durably admitted owned pair.
func (c *BFTClient) SetCertificateAdmission(factory CertificateAdmissionFactory, gate FinalityBoundary, sink RoundDriver) error {
	if factory == nil || gate == nil || sink == nil {
		return fmt.Errorf("%w: factory, gate and sink are required", ErrAdmissionMode)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return ErrClientRunning
	}
	if c.seeded || c.luc != nil {
		return fmt.Errorf("%w: legacy LUC was already seeded", ErrAdmissionMode)
	}
	if c.admissionFactory != nil {
		return fmt.Errorf("%w: admission already attached", ErrAdmissionMode)
	}
	if c.profile2 != nil {
		return fmt.Errorf("%w: configured admission cannot bypass profile 2 proof gate", ErrAdmissionMode)
	}
	c.admissionFactory, c.admissionGate, c.admissionSink = factory, gate, sink
	c.admissionWake = make(chan struct{}, 1)
	return nil
}

// SetMetrics attaches an optional Metrics recorder.
func (c *BFTClient) SetMetrics(m *Metrics) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.metrics = m
}

// SetHealth attaches an optional Health snapshot.
func (c *BFTClient) SetHealth(h *Health) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.health = h
}

// Run subscribes to the root chain's UC feed and processes certificates
// until ctx is done. It is the client's entire lifecycle — there is no
// separate Stop; cancel ctx.
func (c *BFTClient) Run(ctx context.Context) error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return ErrClientRunning
	}
	hasDriver := c.driver != nil
	factory, gate := c.admissionFactory, c.admissionGate
	if factory != nil && c.configuredStarted {
		c.mu.Unlock()
		return fmt.Errorf("%w: configured client Run is single-use", ErrAdmissionMode)
	}
	if factory != nil {
		c.configuredStarted = true
	}
	c.running = true
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.running = false
		c.mu.Unlock()
	}()
	if factory == nil && !hasDriver {
		return errors.New("shardnode: no round driver configured — call SetDriver before Run")
	}
	if factory != nil {
		identity, err := ownAdmissionIdentity(c.partitionID, c.shardID, c.shardConfHash, c.trustBaseStore, c.installedConfForEpoch)
		if err != nil {
			return err
		}
		admission, err := factory.Start(ctx, identity, gate, AdmissionCallbacks{AuthenticatedFeed: c.observeConfiguredFeed, DeliverDurable: c.deliverConfigured})
		if err != nil {
			return fmt.Errorf("starting configured certificate admission: %w", err)
		}
		if admission == nil {
			return fmt.Errorf("starting configured certificate admission: nil admission")
		}
		c.mu.Lock()
		c.admission = admission
		c.admissionEpoch = admission.RootEpoch()
		c.admissionEpochSet = true
		c.mu.Unlock()
		defer func() {
			_ = admission.Close()
			c.mu.Lock()
			c.admission = nil
			c.mu.Unlock()
		}()
	}

	if times, ok := c.net.(originTimes); ok {
		times.TrackOrigins()
	}
	c.wasFollower = c.isFollower()
	if err := c.initialHandshake(ctx); err != nil {
		return fmt.Errorf("initial handshake: %w", err)
	}

	resend := time.NewTicker(resendCheckEvery)
	defer resend.Stop()
	heartbeat := time.NewTicker(c.opts.HeartbeatInterval)
	defer heartbeat.Stop()
	var relayC <-chan time.Time
	var relay *time.Ticker
	var relayEvery time.Duration
	if c.relay != nil {
		relayEvery = c.relayCheckEvery()
		relay = time.NewTicker(relayEvery)
		defer relay.Stop()
		relayC = relay.C
	}

	// Until the first certificate arrives, re-send the handshake early (see StartupHandshakeInterval).
	var startupC <-chan time.Time
	startupAttempt := 0
	var startup *time.Timer
	if c.opts.StartupHandshakeInterval > 0 && !c.firstResponse.Load() {
		startup = time.NewTimer(startupHandshakeDelay(c.opts.StartupHandshakeInterval, c.opts.InactivityTimeout, 0))
		defer startup.Stop()
		startupC = startup.C
	}

	queue := &receiveQueue{ch: c.net.ReceivedChannel(), delivered: c.net.Delivered}
	defer queue.release()
	busyEnd := time.Now() // when this loop last finished a delivery; see logLoopTiming
	// deliver coalesces what is queued behind first and hands it to the driver one message at a time. While it does, receiveDuring keeps reading the network.
	deliver := func(first any) (closed bool) {
		pickedUp := time.Now()
		backlog := queue.len()
		batch, closed := c.coalesceFrom(ctx, first, queue)
		coalesced := time.Since(pickedUp)
		stopReader := c.receiveDuring(ctx, queue)
		for _, queued := range batch {
			handleStart := time.Now()
			c.arrived = queued.arrived
			c.handleMessage(ctx, queued.message)
			c.arrived = time.Time{}
			c.logLoopTiming(ctx, queued.message, loopTiming{idle: pickedUp.Sub(busyEnd), backlog: backlog, batch: len(batch), coalesce: coalesced, handle: time.Since(handleStart)})
		}
		stopReader()
		busyEnd = time.Now()
		return closed
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		if first, ok, _ := queue.pop(); ok { // read by receiveDuring during the last delivery: ahead of the channel
			if deliver(first) {
				return errors.New("shardnode: network received channel closed")
			}
			continue
		}
		if queue.closed {
			return errors.New("shardnode: network received channel closed")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case now := <-resend.C:
			c.resendStale(ctx, now)
			c.catchUpActivation(ctx, now) // a root activation: ask the new epoch's roots for its certificate at once (activation.go)
			c.watchSubscription(ctx, now)
		case <-c.admissionWake:
			c.mu.Lock()
			uc := c.feedPending
			count := c.feedPendingCount
			c.feedPending = nil
			c.feedPendingCount = 0
			resubmit, held := c.resubmitWanted, c.feedHeld
			c.resubmitWanted = false
			c.mu.Unlock()
			if resubmit {
				c.resubmitPending(ctx, held)
			}
			if uc != nil {
				c.renewSubscriptionIfIdle(ctx, uc, true, count)
			}
		case msg, ok := <-queue.ch:
			if !ok {
				return errors.New("shardnode: network received channel closed")
			}
			queue.took(msg)
			if deliver(msg) {
				return errors.New("shardnode: network received channel closed")
			}
		case <-c.retry.due:
			c.retry.due = nil
			closed := deliver(c.retry.response)
			if c.retry.response != nil && c.retry.due == nil {
				c.retry.arm() // nothing decided it
			}
			if closed {
				return errors.New("shardnode: network received channel closed")
			}
		case cr := <-c.followed:
			// a follow source's certificate: the same verification, admission and driver as a root's response
			if err := c.handleCertificationResponse(ctx, cr); err != nil && c.log != nil {
				c.log.DebugContext(ctx, "followed certificate not admitted", slog.String("err", err.Error()))
			}
		case <-startupC:
			if c.firstResponse.Load() {
				startupC = nil
				break
			}
			if c.log != nil && !c.isFollower() { // a follower sends no handshake (sendHandshake is a no-op): nothing to report
				c.log.WarnContext(ctx, "no certificate yet, re-sending handshake", slog.Int("attempt", startupAttempt+1))
			}
			if err := c.sendHandshake(ctx); err != nil && c.log != nil {
				c.log.ErrorContext(ctx, "startup re-handshake failed", slog.String("err", err.Error()))
			}
			startupAttempt++
			startup.Reset(startupHandshakeDelay(c.opts.StartupHandshakeInterval, c.opts.InactivityTimeout, startupAttempt))
		case <-c.roleWake:
			c.checkRole(ctx)
			c.catchUpActivation(ctx, time.Now())
		case now := <-relayC:
			if c.relayDue(now) {
				c.relayStart(ctx) // in the background: the loop never waits on a relay peer
			}
			if every := c.relayCheckEvery(); every != relayEvery {
				relayEvery = every
				relay.Reset(every)
			}
		case p := <-c.relayResults():
			// a relayed pair: admitted only under the role and batch it was asked under, then through the same verification,
			// admission and driver as a root's response, serialized here
			if !c.relayAdmissible(p) {
				break
			}
			if err := c.handleCertificationResponse(ctx, p.cr); err != nil && c.log != nil {
				c.log.DebugContext(ctx, "relayed certificate not admitted", slog.String("err", err.Error()))
			}
		case <-heartbeat.C:
			c.checkRole(ctx)
			c.reportPending(ctx)
			// measured from the last ADOPTED certificate (an invalid, stale or duplicate response does not postpone it), and paced at one
			// re-handshake per timeout
			if time.Since(c.clock().Delivered()) > c.opts.InactivityTimeout &&
				time.Since(time.Unix(0, c.lastHandshake.Load())) >= c.opts.InactivityTimeout {
				if c.log != nil && !c.isFollower() {
					c.log.WarnContext(ctx, "inactivity timeout exceeded, re-sending handshake")
				}
				if c.log != nil {
					c.log.DebugContext(ctx, "renewing the certificate subscription: this node submitted nothing for the last certificate")
				}
				if err := c.sendHandshake(ctx); err != nil && c.log != nil {
					c.log.ErrorContext(ctx, "re-handshake failed", slog.String("err", err.Error()))
				}
			}
		}
	}
}

/*
renewSubscriptionIfIdle keeps a node that is not submitting from silently falling off the root
chain's certificate feed.

A subscription carries a bounded quota (rootchain: responsesPerSubscription), refilled only by
Subscribe — which the root chain calls from exactly two places: the handshake handler, and the block
certification request handler. A validator that submits every round therefore renews itself as a side
effect of voting. One that does not submit renews only when it handshakes, which until now happened
at startup and then only after InactivityTimeout, 30 seconds by default.

That case is now reachable in production: a node resumed from a persisted certificate is non-voting
until #105 supplies the monotonic signing record. Traced on a real devnet (#109): such a node
received three certificates after restarting, then nothing for 34 seconds, then a certificate six
partition rounds later — and the assignments lost in that window invalidated its continuity state,
leaving it unable to recover at all.

So renewal is decoupled from voting: after a certificate this node did not submit for, it asks for a
subscription again. It reuses the existing handshake, so the root chain's membership check and the
existing expiry both still apply; nothing is refilled on delivery, and no vote is fabricated to
provoke a refill. The cost is one handshake per certified round for a node that is not voting, which
is the same order as the certification request a voting node sends anyway — and a node that stops
entirely still stops renewing, so it still expires.
*/
// renewalBackoffStart and renewalBackoffMax bound retrying a handshake that is FAILING. A failed
// renewal is a network or trust-base problem and retrying it per certificate helps nothing; the
// inactivity timer remains the long stop.
const (
	renewalBackoffStart = 1 * time.Second
	renewalBackoffMax   = 30 * time.Second
)

// renewSubscriptionIfIdle asks the root chain for a subscription again when this node has given it
// no other reason to renew one.
//
// newEvidence says whether this delivery carried something this node had not already observed. It
// is the difference between renewal and a feedback loop, and the loop is not hypothetical: a
// duplicate of a certificate whose APPLICATION failed is deliberately re-delivered to the driver
// (that is how a transient executor failure recovers), the root chain answers a handshake
// immediately with its current certificate and outside the subscription quota, and that answer is
// the very certificate being retried. Renewing on it closed the circle — failed application,
// handshake, the same certificate back, failed application — with no new certificate and no timer
// needed to keep it spinning.
//
// So an already-observed certificate may retry application as often as it likes and never renews.
// Renewal tracks certified PROGRESS, which is what consumes the subscription's quota in the first
// place; a node whose executor is failing still renews on every new certificate, so it does not
// need to succeed at anything to keep its feed.
func (c *BFTClient) renewSubscriptionIfIdle(ctx context.Context, uc *types.UnicityCertificate, newEvidence bool, delivered uint8) {
	if !newEvidence {
		return
	}
	this := deliveryAttempt{partitionRound: uc.GetRoundNumber(), rootRound: uc.GetRootRoundNumber()}
	// The credit is CONSUMED, not merely read. One submitted request refills the quota once and
	// one delivered certificate spends one response, so a single submission covers exactly one
	// round — the same accounting the root chain does.
	// Credit, coalescing and backoff are decided under one lock, so two deliveries about the same
	// certificate cannot both conclude they should renew.
	c.mu.Lock()
	submitted := c.submittedSinceHandshake
	c.submittedSinceHandshake = false
	// One submission credit covers one response. A coalesced wake represents several distinct
	// authenticated responses, so it must renew even if one credit was pending.
	if delivered > 1 {
		submitted = false
	}
	alreadyRenewed := c.lastRenewedFor == this
	backedOff := time.Now().Before(c.nextRenewalAllowed)
	if !submitted && !alreadyRenewed && !backedOff {
		c.lastRenewedFor = this
	}
	c.mu.Unlock()
	if submitted || alreadyRenewed || backedOff {
		return
	}
	if err := c.sendHandshake(ctx); err != nil {
		c.mu.Lock()
		if c.renewalBackoff == 0 {
			c.renewalBackoff = renewalBackoffStart
		} else if c.renewalBackoff < renewalBackoffMax {
			c.renewalBackoff *= 2
		}
		backoff := c.renewalBackoff
		c.nextRenewalAllowed = time.Now().Add(backoff)
		c.mu.Unlock()
		if c.log != nil {
			c.log.WarnContext(ctx, "could not renew the certificate subscription; this node may stop receiving certificates until the inactivity timer fires",
				slog.String("err", err.Error()), slog.Duration("backoff", backoff))
		}
		return
	}
	c.mu.Lock()
	c.renewalBackoff = 0
	c.mu.Unlock()
}

// trustBaseLoadError marks a handshake that could not start because the trust base of its epoch is not served (yet).
type trustBaseLoadError struct {
	epoch uint64
	err   error
}

func (e *trustBaseLoadError) Error() string {
	return fmt.Sprintf("loading trust base for epoch %d: %v", e.epoch, e.err)
}
func (e *trustBaseLoadError) Unwrap() error { return e.err }

// How long the initial handshake waits for the trust base of its epoch, and how often it asks. A restarted node can learn of the
// installed epoch (the handoff floor) a moment before its own installation of that epoch completes; the trust store serves the epoch
// once it does. Without the wait the node exits on that window (#748: validator 1 died restarting into root epoch 3 and the shard,
// down to the three validators the lane kept online, stopped at one round). Variables so a test can shorten them.
var (
	initialHandshakeTrustBaseWait  = 30 * time.Second
	initialHandshakeTrustBaseRetry = 100 * time.Millisecond
)

// initialHandshake is sendHandshake, retried while the trust base of its epoch is missing because its installation is incomplete
// (q3install.ErrIncomplete, which q3active.ErrNotActive wraps). Any other failure (the network refusing the send, no usable root node,
// a trust store that cannot read or does not know the epoch) is returned at once.
func (c *BFTClient) initialHandshake(ctx context.Context) error {
	deadline := time.Now().Add(initialHandshakeTrustBaseWait)
	logged := false
	for {
		err := c.sendHandshake(ctx)
		var load *trustBaseLoadError
		if err == nil || !errors.As(err, &load) || !errors.Is(load.err, q3install.ErrIncomplete) || !time.Now().Before(deadline) {
			return err
		}
		if c.log != nil && !logged {
			logged = true
			c.log.WarnContext(ctx, "initial handshake waits for the trust base of its epoch", slog.Uint64("epoch", load.epoch), slog.String("err", load.err.Error()))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(initialHandshakeTrustBaseRetry):
		}
	}
}

func (c *BFTClient) sendHandshake(ctx context.Context) error {
	return c.sendHandshakeIf(ctx, nil, nil)
}

// sendHandshakeIf uses the normal handshake route. The watchdog records its attempt via
// onLookupStart and rechecks its pending request, role and epoch via admit just before sending.
func (c *BFTClient) sendHandshakeIf(ctx context.Context, onLookupStart func(), admit func(epoch uint64) bool) error {
	if c.isFollower() {
		return nil // a non-active follower does not subscribe to the roots; its certificates come from FollowCertificate
	}
	c.mu.Lock()
	luc := c.luc
	c.mu.Unlock()

	epoch := uint64(1)
	c.mu.Lock()
	configuredEpoch := c.admissionEpoch
	configuredEpochSet := c.admissionEpochSet
	admission := c.admission
	c.mu.Unlock()
	if admission != nil {
		configuredEpoch = admission.RootEpoch()
	}
	if configuredEpochSet {
		epoch = configuredEpoch
		if admission != nil {
			epoch = admission.RootEpoch()
		}
	}
	if luc != nil && !configuredEpochSet {
		epoch = luc.GetRootEpoch()
	}
	if c.profile2 != nil {
		if floor, installed := c.profile2.EpochFloor(); installed {
			if floor > epoch {
				epoch = floor
			}
		}
	}
	if onLookupStart != nil {
		onLookupStart()
	}
	tb, err := c.trustBaseStore.GetByEpoch(ctx, epoch)
	if err != nil {
		return &trustBaseLoadError{epoch: epoch, err: err}
	}
	rootIDs, err := randomNodeSelector(tb, c.opts.HandshakeNodes)
	if err != nil {
		return fmt.Errorf("selecting root nodes for handshake: %w", err)
	}
	if admit != nil && !admit(epoch) {
		return nil
	}
	msg := handshake.Handshake{PartitionID: c.partitionID, ShardID: c.shardID, NodeID: c.nodeID}
	c.lastHandshake.Store(time.Now().UnixNano())
	if err := c.net.Send(ctx, msg, rootIDs...); err != nil {
		return fmt.Errorf("sending handshake: %w", err)
	}
	return nil
}

// loopTiming is what the Run loop measured around one delivered message. The loop is single
// threaded: a handle that blocks (a follower waiting for the leader's block, a round driver call)
// delays every certificate queued behind it, so a slow shard round can be attributed either to the
// time the loop spent busy (handle, and the idle gap that is its absence) or to something outside
// it, such as the admission retry timer.
type loopTiming struct {
	idle     time.Duration // the loop waited this long in select before this batch arrived
	backlog  int           // messages still queued on the network channel when the batch was taken
	batch    int           // messages the coalescer kept from the buffered ones
	coalesce time.Duration // verification and coalescing of the buffered messages
	handle   time.Duration // this message's handleMessage call
}

// logLoopTiming logs one delivered certification response's timing at debug level. Handles above
// a second are logged at info: they are the stalls to look for.
func (c *BFTClient) logLoopTiming(ctx context.Context, msg any, t loopTiming) {
	if c.log == nil {
		return
	}
	cr, ok := msg.(*certification.CertificationResponse)
	if !ok || cr == nil || cr.UC.UnicitySeal == nil {
		return
	}
	level := slog.LevelDebug
	if t.handle >= time.Second {
		level = slog.LevelInfo
	}
	c.log.Log(ctx, level, "bft client loop: delivered a certification response",
		slog.Uint64("rootRound", cr.UC.UnicitySeal.RootChainRoundNumber),
		slog.Uint64("shardRound", cr.UC.GetRoundNumber()),
		slog.Duration("idle", t.idle),
		slog.Int("backlog", t.backlog),
		slog.Int("batch", t.batch),
		slog.Duration("coalesce", t.coalesce),
		slog.Duration("handle", t.handle))
}

func (c *BFTClient) handleMessage(ctx context.Context, msg any) {
	cr, ok := msg.(*certification.CertificationResponse)
	if !ok {
		if c.log != nil {
			c.log.WarnContext(ctx, "received unexpected message type", slog.String("type", fmt.Sprintf("%T", msg)))
		}
		return
	}
	repeated := cr != nil && c.retry.response == cr
	err := c.handleCertificationResponse(ctx, cr)
	c.retry.returned(cr, err)
	if err != nil && c.log != nil {
		level := slog.LevelError
		if errors.Is(err, errRecordUnread) || repeated && isTransient(err) {
			level = slog.LevelDebug // told before: by the round, or with the first delivery
		}
		c.log.Log(ctx, level, "processing certification response", slog.String("err", err.Error()))
	}
}

// certificationAuthorization is populated only after the wrapped UC has been verified against
// this client's configured shard and a locally trusted root epoch. Its round fields are therefore
// safe to use when deciding which queued response carries the newest authorization.
type certificationAuthorization struct {
	rootEpoch    uint64
	rootRound    uint64
	inputRecord  string
	pairIdentity [32]byte
}

type queuedCertificationMessage struct {
	message       any
	authorization *certificationAuthorization
	arrived       time.Time // when the network queued the message; zero when it does not tell
}

// verifyCertificationAuthorization authenticates the response before any round number from it is
// trusted by the queue coalescer. handleCertificationResponse repeats these checks on delivery: the
// queue check is an ordering guard, not an alternate certificate acceptance path.
func (c *BFTClient) verifyCertificationAuthorization(ctx context.Context, cr *certification.CertificationResponse) (*certificationAuthorization, error) {
	a, err := c.verifyNativeCertificationAuthorization(ctx, cr)
	if err != nil {
		return nil, err
	}
	if c.opts.QualityVerifier != nil {
		if err := c.opts.QualityVerifier(ctx, &cr.UC, &cr.Technical, cr.QualityPair); err != nil {
			return nil, fmt.Errorf("checking governed certification evidence: %w", err)
		}
	}
	return a, nil
}

func (c *BFTClient) verifyNativeCertificationAuthorization(ctx context.Context, cr *certification.CertificationResponse) (*certificationAuthorization, error) {
	if err := cr.IsValid(); err != nil {
		return nil, fmt.Errorf("invalid certification response: %w", err)
	}
	if cr.Partition != c.partitionID || !cr.Shard.Equal(c.shardID) {
		return nil, fmt.Errorf("certification response for wrong shard %s-%s", cr.Partition, cr.Shard)
	}
	if len(c.shardConfHash) == 0 {
		return nil, errors.New("this client has no configured shard configuration hash, so a certificate's configuration cannot be checked")
	}
	if cr.UC.InputRecord == nil || cr.UC.UnicitySeal == nil {
		return nil, errors.New("invalid certification response: unicity certificate is incomplete")
	}
	conf, err := c.expectedShardConf(cr.Technical.Epoch)
	if err != nil {
		return nil, err
	}
	epoch := cr.UC.GetRootEpoch()
	tb, err := c.trustBaseStore.GetByEpoch(ctx, epoch)
	if err != nil {
		return nil, &trustBaseLoadError{epoch: epoch, err: err}
	}
	if tb == nil {
		return nil, fmt.Errorf("loading trust base for epoch %d: trust base is nil", epoch)
	}
	if err = quorumweight.VerifyUC(&cr.UC, tb, crypto.SHA256, c.partitionID, c.shardID, conf); err != nil {
		return nil, fmt.Errorf("verifying unicity certificate: %w", err)
	}
	c.mu.Lock()
	profile2, admission, previous := c.profile2, c.admission, c.luc
	c.mu.Unlock()
	if profile2 != nil {
		if floor, installed := profile2.EpochFloor(); installed && epoch < floor {
			return nil, ErrProfile2Epoch
		}
		if _, err = profile2.Classify(previous, &cr.UC); err != nil {
			return nil, err
		}
	} else if history, ok := c.trustBaseStore.(interface{ IsV2Epoch(uint64) bool }); ok && history.IsV2Epoch(epoch) {
		ready := false
		if gate, ok := admission.(interface{ Profile2Ready(uint64) bool }); ok {
			ready = gate.Profile2Ready(epoch)
		}
		if !ready {
			return nil, ErrProfile2Unready
		}
	}
	input, err := cr.UC.InputRecord.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encoding certified input record: %w", err)
	}
	pairIdentity, err := configuredPairIdentity(&cr.UC, &cr.Technical)
	if err != nil {
		return nil, fmt.Errorf("identifying certified response: %w", err)
	}
	return &certificationAuthorization{
		rootEpoch: epoch, rootRound: cr.UC.GetRootRoundNumber(), inputRecord: string(input), pairIdentity: pairIdentity,
	}, nil
}

func compareCertificationAuthorization(a, b *certificationAuthorization) int {
	if a.rootEpoch < b.rootEpoch {
		return -1
	}
	if a.rootEpoch > b.rootEpoch {
		return 1
	}
	if a.rootRound < b.rootRound {
		return -1
	}
	if a.rootRound > b.rootRound {
		return 1
	}
	return 0
}

// coalesceBufferedCertificationResponses drains only the messages queued at entry before handing
// anything to the synchronous round driver. Repeats for one exact InputRecord are one authorization
// stream: once a newer, authenticated root round is present, earlier responses in that stream
// cannot authorize useful work and are collapsed. Distinct InputRecords stay in arrival order
// because each certified block may need to be applied. Equal-round conflicting statements are
// preserved so the normal non-equivocation check still sees them. Identical copies are retained at
// most twice, preserving one retry opportunity without allowing duplicate traffic to grow the batch.
func (c *BFTClient) coalesceBufferedCertificationResponses(ctx context.Context, first any, received <-chan any) ([]any, bool) {
	batch, closed := c.coalesceFrom(ctx, first, &receiveQueue{ch: received})
	messages := make([]any, len(batch))
	for i, entry := range batch {
		messages[i] = entry.message
	}
	return messages, closed
}

// coalesceFrom is coalesceBufferedCertificationResponses over the loop's queue (messages carried over from the last delivery, then the network channel).
func (c *BFTClient) coalesceFrom(ctx context.Context, first any, received *receiveQueue) ([]queuedCertificationMessage, bool) {
	drainLimit := received.len()
	queued := make([]queuedCertificationMessage, 0, 1)
	activeInput := ""
	activeAuth := (*certificationAuthorization)(nil)
	activeIndices := make([]int, 0, 1)
	activeAmbiguous := false
	activePairCopies := make(map[[32]byte]int)
	appendActive := func(entry queuedCertificationMessage) {
		identity := entry.authorization.pairIdentity
		if activePairCopies[identity] >= 2 {
			return
		}
		activePairCopies[identity]++
		activeIndices = append(activeIndices, len(queued))
		queued = append(queued, entry)
	}
	appendMessage := func(message any) {
		arrived := c.takeArrival(message)
		message = c.ingestTrustBaseUpdates(ctx, message) // the authority update first, then the certificate under it
		entry := queuedCertificationMessage{message: message, arrived: arrived}
		cr, ok := message.(*certification.CertificationResponse)
		if ok && cr != nil {
			if authorization, err := c.verifyCertificationAuthorization(ctx, cr); err == nil {
				entry.authorization = authorization
				c.noteAuthenticated(ctx, cr, authorization, "coalescer") // a wait running on another worker (the admission journal's retry) is superseded by this too
			}
		}

		// Invalid or unrelated messages are retained for ordinary handling and do not break the
		// active group; a distinct authenticated input record does.
		if entry.authorization == nil {
			queued = append(queued, entry)
			return
		}
		if activeAuth == nil || activeInput != entry.authorization.inputRecord {
			activeInput = entry.authorization.inputRecord
			activeAuth = entry.authorization
			activeIndices = []int{len(queued)}
			activeAmbiguous = false
			activePairCopies = map[[32]byte]int{entry.authorization.pairIdentity: 1}
			queued = append(queued, entry)
			return
		}
		if activeAmbiguous {
			appendActive(entry)
			return
		}

		order := compareCertificationAuthorization(activeAuth, entry.authorization)
		if order > 0 {
			if c.log != nil {
				c.log.DebugContext(ctx, "dropping verified older certification response",
					slog.Uint64("rootEpoch", entry.authorization.rootEpoch),
					slog.Uint64("rootRound", entry.authorization.rootRound),
					slog.Uint64("newerRootEpoch", activeAuth.rootEpoch),
					slog.Uint64("newerRootRound", activeAuth.rootRound))
			}
			return
		}
		if order == 0 {
			// A repeated byte-identical authorization may be the retry that recovers a failed
			// driver delivery, so preserve it. If the UC or TechnicalRecord differs, keep both
			// for classification rather than hiding a same-round conflict.
			if activeAuth.pairIdentity != entry.authorization.pairIdentity {
				activeAmbiguous = true
			}
			appendActive(entry)
			return
		}

		// A higher root authorization for the same exact input record supersedes every queued
		// occurrence of its earlier authorizations. Keep the newest response in the first slot so
		// it remains before any later distinct InputRecord that must be applied after it.
		firstIndex := activeIndices[0]
		queued[firstIndex] = entry
		for _, index := range activeIndices[1:] {
			queued[index] = queuedCertificationMessage{}
		}
		activeAuth = entry.authorization
		activeIndices = []int{firstIndex}
		activePairCopies = map[[32]byte]int{entry.authorization.pairIdentity: 1}
	}

	appendMessage(first)
	closed := false
	for drained := 0; drained < drainLimit; drained++ {
		message, ok, isClosed := received.pop()
		if isClosed {
			closed = true
			break
		}
		if !ok {
			break
		}
		appendMessage(message)
	}

	batch := make([]queuedCertificationMessage, 0, len(queued))
	for _, entry := range queued {
		if entry.message != nil {
			batch = append(batch, entry)
		}
	}
	return batch, closed
}

func configuredPairIdentity(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) ([32]byte, error) {
	var zero [32]byte
	if uc == nil || uc.InputRecord == nil || uc.UnicitySeal == nil || tr == nil {
		return zero, errors.New("configured delivery pair is incomplete")
	}
	ir, err := uc.InputRecord.Bytes()
	if err != nil {
		return zero, err
	}
	seal, err := uc.UnicitySeal.SigBytes()
	if err != nil {
		return zero, err
	}
	tb, err := types.Cbor.Marshal(tr)
	if err != nil {
		return zero, err
	}
	h := sha256.New()
	var n [8]byte
	for _, part := range [][]byte{ir, seal, tb} {
		binary.BigEndian.PutUint64(n[:], uint64(len(part)))
		_, _ = h.Write(n[:])
		_, _ = h.Write(part)
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

func ownConfiguredPair(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (*types.UnicityCertificate, *certification.TechnicalRecord, error) {
	ub, err := types.Cbor.Marshal(uc)
	if err != nil {
		return nil, nil, err
	}
	tb, err := types.Cbor.Marshal(tr)
	if err != nil {
		return nil, nil, err
	}
	var u types.UnicityCertificate
	var t certification.TechnicalRecord
	if err = types.Cbor.Unmarshal(ub, &u); err != nil {
		return nil, nil, err
	}
	if err = types.Cbor.Unmarshal(tb, &t); err != nil {
		return nil, nil, err
	}
	t.QualityPair = bytes.Clone(tr.QualityPair)
	return &u, &t, nil
}

// observeConfiguredFeed is called only by the admission factory after bounded authentication.
// It owns and coalesces progress, then wakes Run; it performs no network I/O in the callback.
func (c *BFTClient) observeConfiguredFeed(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) {
	u, _, err := ownConfiguredPair(uc, tr)
	if err != nil {
		return
	}
	id, err := configuredPairIdentity(uc, tr)
	if err != nil {
		return
	}
	c.mu.Lock()
	progress := c.feedHeld == nil
	if c.feedHeld != nil {
		class, classErr := c.classifyUC(c.feedHeld, u)
		progress = classErr == nil && (class == UCValid || class == UCRepeat)
		if class == UCDuplicate && id != c.feedHeldIdentity {
			progress = false
		}
		if classErr == nil && class == UCDuplicate && id == c.feedHeldIdentity {
			// the root answered with the certificate already held: if a request is pending on it, Run re-sends it (no I/O here)
			c.resubmitWanted = true
			select {
			case c.admissionWake <- struct{}{}:
			default:
			}
		}
	}
	if progress {
		c.feedHeld, c.feedHeldIdentity = u, id
		c.feedPending = u
		if c.feedPendingCount < ^uint8(0) {
			c.feedPendingCount++
		}
		select {
		case c.admissionWake <- struct{}{}:
		default:
		}
	}
	c.mu.Unlock()
}

func (c *BFTClient) logAcceptedCertificate(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, class UCClass, retry bool) {
	if c.log == nil {
		return
	}
	c.log.InfoContext(ctx, "accepted certificate",
		slog.String("class", class.String()),
		slog.Bool("retryOfFailedApply", retry),
		slog.Uint64("partitionRound", uc.GetRoundNumber()),
		slog.Uint64("rootEpoch", uc.GetRootEpoch()),
		slog.Uint64("rootRound", uc.GetRootRoundNumber()),
		slog.String("blockHash", fmt.Sprintf("%x", uc.InputRecord.BlockHash)),
		slog.Uint64("nextRound", tr.Round),
		slog.String("nextLeader", tr.Leader))
}

// deliverConfigured is the sole configured-mode LUC adoption path. The coordinator calls it
// only after durable commit and after releasing the finality gate.
func (c *BFTClient) deliverConfigured(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	id, err := configuredPairIdentity(uc, tr)
	if err != nil {
		return err
	}
	cursor, cursorTR, err := ownConfiguredPair(uc, tr)
	if err != nil {
		return err
	}
	driverUC, driverTR, err := ownConfiguredPair(uc, tr)
	if err != nil {
		return err
	}
	c.mu.Lock()
	if err := ctx.Err(); err != nil {
		c.mu.Unlock()
		return err
	}
	if c.hasConfiguredApplied && c.configuredApplied == id {
		c.mu.Unlock()
		return nil
	}
	retry := c.hasConfiguredFailed && c.configuredFailed == id
	class, err := c.classifyDurable(c.luc, cursor)
	if err != nil {
		c.mu.Unlock()
		return fmt.Errorf("classifying durably admitted certificate: %w", err)
	}
	if class == UCDuplicate && !retry {
		c.mu.Unlock()
		return fmt.Errorf("%w: duplicate LUC has another full statement or technical record", ErrAdmissionMode)
	}
	if class == UCStale {
		c.mu.Unlock()
		return fmt.Errorf("%w: durable delivery regressed configured LUC", ErrAdmissionMode)
	}
	if class != UCDuplicate {
		c.luc, c.heldTR = cursor, cursorTR
		c.noteAdoptedLocked(class) // a retry of a failed apply is a duplicate: it adopts nothing and counts nothing
	}
	sink := c.admissionSink
	metrics, health := c.metrics, c.health
	c.mu.Unlock()

	health.updateCertificate(cursor.GetRoundNumber(), cursor.GetRootRoundNumber(), driverTR.Leader, c.nodeID)
	if class != UCDuplicate {
		c.logAcceptedCertificate(ctx, cursor, cursorTR, class, retry)
	}
	steptrace.From(ctx).Worked()
	err = sink.HandleCertificate(ctx, driverUC, driverTR)
	c.mu.Lock()
	switch {
	case err == nil:
		c.configuredApplied, c.hasConfiguredApplied = id, true
		c.hasConfiguredFailed = false
	case errors.Is(err, ErrSubmissionFailed):
		c.configuredApplied, c.hasConfiguredApplied = id, true
		c.hasConfiguredFailed = false
		metrics.recordIRDivergence(ctx, "delivery_send_failed")
	default:
		c.configuredFailed, c.hasConfiguredFailed = id, true
	}
	c.mu.Unlock()
	if errors.Is(err, ErrSubmissionFailed) {
		if c.log != nil {
			c.log.ErrorContext(ctx, "configured certificate applied but next request submission failed", slog.String("err", err.Error()))
		}
		return nil
	}
	return err
}

func (c *BFTClient) admissionPending() (PendingAdmission, bool) {
	c.mu.Lock()
	a := c.admission
	c.mu.Unlock()
	if p, ok := a.(interface {
		PendingAdmission() (PendingAdmission, bool)
	}); ok {
		return p.PendingAdmission()
	}
	return PendingAdmission{}, false
}

func (c *BFTClient) handleCertificationResponse(ctx context.Context, cr *certification.CertificationResponse) error {
	if cr == nil {
		return errors.New("nil certification response")
	}
	ctx, logStep := beginCertificateStep(ctx, c.log, c.arrived, func() []slog.Attr { return c.certificateStepAttrs(cr) })
	trace := steptrace.From(ctx)
	// The copies of a certificate from the other subscribed roots wait while the first one's round waits for its block interval: that
	// wait is not their slowness, so queued time counts only for a certificate that is handed to the round, here or by the admission.
	defer func() {
		trace.ExcuseQueued()
		logStep()
	}()
	endVerify := trace.Phase("verifyCertificate")
	defer endVerify() // for the returns before the phase is left below
	c.mu.Lock()
	admission := c.admission
	profile2 := c.profile2
	c.mu.Unlock()
	// A configured profile-2 admission session is keyed to the installed epoch.
	// Authenticate late certificates from retired v2 epochs before discarding
	// them, so they cannot be mistaken for an unready certificate in the active
	// epoch by the readiness gate below.
	if profile2 == nil && cr.UC.UnicitySeal != nil {
		if history, ok := c.trustBaseStore.(interface {
			IsV2Epoch(uint64) bool
			CurrentRootEpoch() (uint64, bool)
		}); ok {
			certificateEpoch := cr.UC.GetRootEpoch()
			if currentEpoch, active := history.CurrentRootEpoch(); active && history.IsV2Epoch(certificateEpoch) && certificateEpoch < currentEpoch {
				if err := cr.IsValid(); err != nil {
					return fmt.Errorf("%w: %w", ErrStaleEpochCertificateInvalid, err)
				}
				if cr.Partition != c.partitionID || !cr.Shard.Equal(c.shardID) {
					return fmt.Errorf("%w: certification response for %s-%s", ErrStaleEpochResponseWrongShard, cr.Partition, cr.Shard)
				}
				tb, err := c.trustBaseStore.GetByEpoch(ctx, certificateEpoch)
				if err != nil {
					return &trustBaseLoadError{epoch: certificateEpoch, err: err}
				}
				conf, err := c.expectedShardConf(cr.Technical.Epoch)
				if err != nil {
					return fmt.Errorf("%w: %w", ErrStaleEpochCertificateInvalid, err)
				}
				if err := quorumweight.VerifyUC(&cr.UC, tb, crypto.SHA256, c.partitionID, c.shardID, conf); err != nil {
					return fmt.Errorf("%w: %w", ErrStaleEpochCertificateInvalid, err)
				}
				if c.log != nil {
					c.log.DebugContext(ctx, "dropping verified certificate from retired root epoch",
						slog.Uint64("certificateEpoch", certificateEpoch), slog.Uint64("currentRootEpoch", currentEpoch))
				}
				return nil
			}
		}
	}
	// A committed handoff retires the old epoch before shard execution resumes.
	// Delayed old-committee responses are neither current admission nor driver
	// input; historical recovery authenticates them through its separate path.
	if profile2 != nil {
		if floor, installed := profile2.EpochFloor(); installed && cr.UC.GetRootEpoch() < floor {
			return nil
		}
	}
	// Configured admission verifies the installed lineage and persists the
	// certificate before delivery. Require its active epoch gate before the
	// legacy consumer can accept a profile-2 response.
	if history, ok := c.trustBaseStore.(interface{ IsV2Epoch(uint64) bool }); ok && history.IsV2Epoch(cr.UC.GetRootEpoch()) && profile2 == nil {
		ready := false
		if gate, ok := admission.(interface{ Profile2Ready(uint64) bool }); ok {
			ready = gate.Profile2Ready(cr.UC.GetRootEpoch())
		}
		if !ready {
			if c.log != nil {
				c.log.DebugContext(ctx, "certificate blocked by profile-2 readiness gate",
					slog.Uint64("certificateEpoch", cr.UC.GetRootEpoch()))
			}
			return ErrProfile2Unready
		}
	}
	if c.opts.QualityVerifier != nil {
		if _, err := c.verifyCertificationAuthorization(ctx, cr); err != nil {
			return err
		}
		// The admission boundary retains the immutable sidecar with the native
		// authorization. Never propagate a pair from a refused response.
		cr.Technical.QualityPair = bytes.Clone(cr.QualityPair)
	}
	if admission != nil {
		if cr.Partition != c.partitionID || !cr.Shard.Equal(c.shardID) {
			return fmt.Errorf("certification response for wrong shard %s-%s", cr.Partition, cr.Shard)
		}
		endVerify()
		defer trace.Phase("admission")()
		return admission.Submit(ctx, &cr.UC, &cr.Technical)
	}

	if err := cr.IsValid(); err != nil {
		return fmt.Errorf("invalid certification response: %w", err)
	}
	if cr.Partition != c.partitionID || !cr.Shard.Equal(c.shardID) {
		return fmt.Errorf("certification response for wrong shard %s-%s", cr.Partition, cr.Shard)
	}

	tb, err := c.trustBaseStore.GetByEpoch(ctx, cr.UC.GetRootEpoch())
	if err != nil {
		return &trustBaseLoadError{epoch: cr.UC.GetRootEpoch(), err: err}
	}
	// The configured shard configuration is part of what is verified: a certificate correctly signed
	// by the trusted root quorum, for this partition and shard, but issued under another shard
	// configuration is a certificate about a different chain (#134). Refused here, before
	// classification, so it never becomes the cursor `luc`, never reaches the driver and never
	// advances the applied cursor. The expected value is this node's own; the certificate's claim
	// about its configuration is exactly what is being checked.
	if len(c.shardConfHash) == 0 {
		return errors.New("this client has no configured shard configuration hash, so a certificate's configuration cannot be checked")
	}
	conf, err := c.expectedShardConf(cr.Technical.Epoch)
	if err != nil {
		return err
	}
	if err := quorumweight.VerifyUC(&cr.UC, tb, crypto.SHA256, c.partitionID, c.shardID, conf); err != nil {
		return fmt.Errorf("verifying unicity certificate: %w", err)
	}

	endVerify()
	defer trace.Phase("classify")()
	c.mu.Lock()
	prevLUC := c.luc
	class, err := c.classifyUC(prevLUC, &cr.UC)
	if err != nil {
		c.mu.Unlock()
		if errors.Is(err, ErrProfile2TerminalRepeat) || errors.Is(err, ErrProfile2Unready) || errors.Is(err, ErrProfile2Epoch) {
			return nil
		}
		// Log the two certificates that were compared before returning. The error string alone
		// says a conflict happened but not which field differs or which root rounds the seals
		// came from, and this node will now reject every subsequent certificate the same way
		// (c.luc is deliberately left unchanged), so without this the first rejection — the only
		// one that carries information — is unrecoverable after the fact. See F1 #9 review
		// 5132493933. Diagnostic only; the classification decision is unchanged.
		if c.log != nil {
			c.log.ErrorContext(ctx, "certificate rejected by classification",
				slog.String("err", err.Error()),
				slog.Uint64("nextRound", cr.Technical.Round),
				slog.String("nextLeader", cr.Technical.Leader),
				slog.String("comparison", DescribeUCConflict(prevLUC, &cr.UC)))
		}
		return fmt.Errorf("classifying certificate: %w", err)
	}
	// A duplicate of a certificate this node OBSERVED but failed to APPLY is a retry opportunity,
	// not a no-op (design §5 point 5). The round driver's steps are all idempotent — Commit on an
	// already-canonical hash returns VALID, observation of an already-observed certificate is a
	// no-op — so re-running the delivery is safe, and it is the only route by which a transient
	// executor failure recovers on its own. A duplicate arriving after a SUCCESSFUL delivery is
	// still dropped: `unapplied` is cleared the moment one succeeds, so a completed round is never
	// driven, or signed, twice.
	retryOfFailedApply := class == UCDuplicate && c.unapplied != nil &&
		c.unapplied.partitionRound == cr.UC.GetRoundNumber() && c.unapplied.rootRound == cr.UC.GetRootRoundNumber()

	if (class == UCDuplicate || class == UCStale) && !retryOfFailedApply {
		// Neither advances nor reverts anything: c.luc stays where it is, the driver is not
		// called, and no error is returned. A stale certificate is an authentic statement about
		// a round this node has already moved past — see ClassifyUC on why that is routine
		// rather than a fault (#93). Kept observable: a counter, and DEBUG rather than ERROR.
		metrics := c.metrics
		c.mu.Unlock()
		if class == UCStale {
			metrics.recordStaleUC(ctx)
		}
		if class == UCDuplicate {
			c.resubmitPending(ctx, prevLUC)
		}
		if c.log != nil {
			c.log.DebugContext(ctx, class.String()+" UC, ignoring",
				slog.Uint64("rootRound", cr.UC.GetRootRoundNumber()),
				slog.Uint64("partitionRound", cr.UC.GetRoundNumber()),
				slog.Uint64("heldRootRound", prevLUC.GetRootRoundNumber()),
				slog.Uint64("heldPartitionRound", prevLUC.GetRoundNumber()))
		}
		return nil
	}
	c.luc = &cr.UC
	tr := cr.Technical
	c.heldTR = &tr
	if class != UCDuplicate {
		c.noteAdoptedLocked(class) // a retry of a failed apply is a duplicate: it adopts nothing and counts nothing (astra on #1054)
	}
	metrics := c.metrics
	health := c.health
	c.mu.Unlock()

	if class == UCRepeat {
		metrics.recordRepeatUC(ctx)
	}
	health.updateCertificate(cr.UC.GetRoundNumber(), cr.UC.GetRootRoundNumber(), cr.Technical.Leader, c.nodeID)

	c.logAcceptedCertificate(ctx, &cr.UC, &cr.Technical, class, retryOfFailedApply)

	c.mu.Lock()
	driver := c.driver
	c.mu.Unlock()

	trace.Worked()
	endRound := trace.Phase("round")
	err = driver.HandleCertificate(ctx, &cr.UC, &cr.Technical)
	endRound()
	c.retry.decided(cr, err)

	// Renew before returning. Only a certificate carrying something this node had not already
	// observed counts: a retry of one it has is not progress, and treating it as progress is what
	// let a failing application drive a handshake loop.
	endRenew := trace.Phase("subscriptionRenew")
	c.renewSubscriptionIfIdle(ctx, &cr.UC, !retryOfFailedApply, 1)
	endRenew()

	// Record whether this certificate was actually applied, separately from having been observed.
	// This is the whole of the applied-versus-observed split at this layer: on failure the
	// certificate stays marked unapplied so a retransmission retries it, and on success the mark
	// is cleared so later duplicates go back to being no-ops.
	// APPLIED is not the same as SENT, and only the first one decides whether to retry.
	//
	// A driver error that is ErrSubmissionFailed means the certificate WAS applied — observed,
	// committed, reconciled — and that the next round's certification request did not reach the
	// root chain. Retrying the delivery would not resend that request (it belongs to a round the
	// driver has already moved past); it would re-enter the round with a proposal the root chain
	// has certified nothing about. That is exactly the path that finalised an uncertified block,
	// so a send failure is reported and the certificate stays applied.
	c.mu.Lock()
	switch {
	case err == nil:
		c.unapplied = nil
	case errors.Is(err, ErrSubmissionFailed):
		c.unapplied = nil
		metrics.recordIRDivergence(ctx, "delivery_send_failed")
	default:
		c.unapplied = &deliveryAttempt{partitionRound: cr.UC.GetRoundNumber(), rootRound: cr.UC.GetRootRoundNumber()}
	}
	c.mu.Unlock()
	return err
}

// Submit implements shardnode.Submitter. It selects root nodes
// deterministically from the last accepted UC's hash — see rootnodes.go —
// so every honest validator submitting the same round spreads load across
// root nodes identically without coordinating.
func (c *BFTClient) Submit(ctx context.Context, req *certification.BlockCertificationRequest) error {
	// the origin is the authorising certificate's, as the round bound it; only a caller that binds none (a test, a tool) falls back to the
	// certificate held now
	origin, bound := requestOriginOf(ctx)
	c.mu.Lock()
	luc := c.luc
	if luc == nil {
		c.mu.Unlock()
		return errors.New("shardnode: no certificate received yet, cannot select root nodes to submit to")
	}
	if !bound {
		origin = luc.GetRootEpoch()
	}
	// the owned attempt is published before its first send, with the held certificate and the generation captured together (resend.go)
	o, err := c.submitAttemptLocked(ctx, req, luc, origin, time.Now())
	c.mu.Unlock()
	if err != nil {
		return err
	}
	return c.firstSend(ctx, o, luc)
}

// sendRequest puts req on the wire to the root nodes selected from luc.
// origin is the root epoch of the certificate that authorised req: the send is admitted only while no later root epoch is installed, checked
// last, immediately before the request leaves (the in-flight policy above), together with every admit the caller adds (resend.go).
func (c *BFTClient) sendRequest(ctx context.Context, req *certification.BlockCertificationRequest, luc *types.UnicityCertificate, origin uint64, admit ...func() error) error {
	if c.isFollower() {
		return ErrFollower
	}
	tb, err := c.trustBaseStore.GetByEpoch(ctx, luc.GetRootEpoch())
	if err != nil {
		return fmt.Errorf("loading trust base for epoch %d: %w", luc.GetRootEpoch(), err)
	}
	rootIDs, err := rootNodesSelector(luc, tb, c.opts.CertNodes)
	if err != nil {
		return fmt.Errorf("selecting root nodes for certification: %w", err)
	}
	// the final checks, immediately before the request leaves: the role must still be the one the request was produced under, and no
	// later root epoch than the one of the certificate that authorised it may be installed (#1036)
	if token, bound := roleTokenOf(ctx); bound {
		if !c.role.Load().admits(token) {
			return ErrFollower
		}
	} else if c.isFollower() {
		return ErrFollower
	}
	if c.crossesActivation(origin) {
		return fmt.Errorf("%w: built on a certificate of root epoch %d", ErrRequestAcrossActivation, origin)
	}
	for _, a := range admit {
		if err := a(); err != nil {
			return err
		}
	}
	if c.log != nil && c.log.Enabled(ctx, slog.LevelDebug) {
		c.log.DebugContext(ctx, "certification request route", "sender", req.NodeID, "receivers", rootIDs,
			"requestRound", req.IRRound(), "rootRound", luc.GetRootRoundNumber(), "rootEpoch", origin)
	}
	if c.activationGate != nil {
		err := c.activationGate.enqueue(ctx, origin, func(sendCtx context.Context) error { return c.net.Send(sendCtx, req, rootIDs...) })
		if errors.Is(err, ErrRootActivationSuperseded) {
			return ErrRequestAcrossActivation
		}
		return err
	}
	return c.net.Send(ctx, req, rootIDs...)
}

// noteAdoptedLocked counts a certificate the client has just ADOPTED as its held one, on either adoption path (the legacy one in
// handleCertificationResponse and the configured one in deliverConfigured): a repeat extends the run of repeats, anything else is progress. A
// duplicate is not adopted and never reaches here. c.mu must be held.
func (c *BFTClient) noteAdoptedLocked(class UCClass) {
	if class == UCDuplicate || class == UCStale {
		return // defensively: neither is an adoption, so neither moves the progress clock or the counters
	}
	c.attemptGen++                       // progress or a repeat: the pending attempt's generation is over (resend.go)
	c.clock().adopted(class == UCRepeat) // the progress clock, which the timed re-send and the relay read (deliveries)
	c.firstResponse.Store(true)
	c.relayCancel() // useful progress: a relay batch still asking is no longer needed
	if class == UCRepeat {
		c.consecutiveRepeats++
		return
	}
	c.consecutiveRepeats = 0
}

// PendingDiagnostics is what the shard knows about work that has not been certified yet (#976). It is built from this process's memory only: a
// restart resets every figure, and nothing here is evidence about the roots.
type PendingDiagnostics struct {
	// Pending is true while a request is outstanding on the certificate this node still holds. A certificate that advances the round, or a repeat,
	// retires it (the next Submit starts a new logical attempt).
	Pending bool
	// OutstandingAge is the time since the FIRST submission of the pending request (a re-send does not restart it), zero when nothing is pending.
	OutstandingAge time.Duration
	// ConsecutiveRepeats counts the repeat certificates accepted since the last non-repeat one.
	ConsecutiveRepeats int
	// RequestBytes is the size of the pending request, or of the latest one while the shard rebuilds after a repeat; zero when no work remains.
	RequestBytes int
	// NoProgressAge is the time since the last non-repeat certificate was accepted, while work remains (a request is pending, or the last certificate
	// was a repeat the shard is still rebuilding after); zero when no work remains. Rebuilt attempts do not reset it.
	NoProgressAge time.Duration
}

// pendingDiagnostics reads the figures at now.
func (c *BFTClient) pendingDiagnostics(now time.Time) PendingDiagnostics {
	c.mu.Lock()
	defer c.mu.Unlock()
	d := PendingDiagnostics{ConsecutiveRepeats: c.consecutiveRepeats}
	if o := c.outstanding; o != nil && c.luc != nil && o.on == (deliveryAttempt{partitionRound: c.luc.GetRoundNumber(), rootRound: c.luc.GetRootRoundNumber()}) {
		d.Pending, d.OutstandingAge = true, now.Sub(o.firstSent)
	}
	if d.Pending || c.consecutiveRepeats > 0 {
		d.NoProgressAge = now.Sub(c.clock().Advanced())
		d.RequestBytes = c.requestBytes
	}
	return d
}

// reportPending records the gauges and, past the operational thresholds, logs one warning per PendingWarnEvery. Called on the heartbeat.
func (c *BFTClient) reportPending(ctx context.Context) {
	now := time.Now()
	d := c.pendingDiagnostics(now)
	c.mu.Lock()
	metrics := c.metrics
	c.mu.Unlock()
	metrics.recordPending(ctx, d)
	warnAfter, repeats, every := c.opts.PendingWarnAfter, c.opts.RepeatWarnAfter, c.opts.PendingWarnEvery
	if warnAfter == 0 {
		warnAfter = DefaultPendingWarnAfter
	}
	switch {
	case repeats == 0:
		repeats = DefaultRepeatWarnAfter
	case repeats < 0:
		repeats = int(^uint(0) >> 1) // negative: the repeat count alone never warns
	}
	if every <= 0 {
		every = DefaultPendingWarnEvery // zero or negative: the default; the rate limit cannot be removed
	}
	if warnAfter < 0 || c.log == nil {
		return
	}
	if d.OutstandingAge < warnAfter && d.NoProgressAge < warnAfter && d.ConsecutiveRepeats < repeats {
		return
	}
	c.mu.Lock()
	due := now.Sub(c.lastPendingWarn) >= every
	if due {
		c.lastPendingWarn = now
	}
	c.mu.Unlock()
	if due {
		c.log.WarnContext(ctx, "certification work has not progressed: the roots have not certified what this shard submitted (in-memory figures, reset by a restart)",
			slog.Bool("pending", d.Pending), slog.Duration("outstandingAge", d.OutstandingAge.Round(time.Second)),
			slog.Int("consecutiveRepeats", d.ConsecutiveRepeats), slog.Int("requestBytes", d.RequestBytes), slog.Duration("noProgressAge", d.NoProgressAge.Round(time.Second)), monitoring.Event(monitoring.EvShardNoProgress))
	}
}

// resubmitPending re-sends the pending certification request when a root has just shown, by answering with the certificate this
// node already holds, that it is alive and still at the certificate the request was submitted on: the request was lost on the way,
// or the roots could not certify it (the closing epoch of a root handoff admits only empty blocks until the next epoch starts).
// Without this a lost request is recovered only by the root chain's T2 timeout and its repeat certificate (#665).
//
// The rule, shared with the aggregator's client so both behave alike:
//   - pending: a request was submitted on the held certificate and no certificate that advances the round has arrived since;
//   - trigger: only an authenticated UCDuplicate of the held certificate (same partition and root round), as a handshake answer is;
//     an older, newer or repeat certificate never triggers (those are ignored or restart the round);
//   - action: the same signed bytes, never re-signed or rebuilt, once per trigger;
//   - bounds: at least ResubmitMinInterval between sends of the request, at most MaxResubmits re-sends of it, counted with the timed re-send's;
//   - admission: the timed re-send's own (resend.go resendPending): the attempt's identity, generation, root-epoch origin and frozen bytes.
//
// The roots take a repeated byte-identical request as idempotent: a node's request is stored once, and one whose quorum is already
// decided re-issues the certification request to the current leader (rootchain.Node.countRequest).
func (c *BFTClient) resubmitPending(ctx context.Context, held *types.UnicityCertificate) {
	if held == nil {
		return
	}
	every := c.opts.ResubmitMinInterval
	if every == 0 {
		every = DefaultResubmitMinInterval
	}
	// one admission with the timed re-send (resend.go): the attempt's identity, generation, origin and budget, then this trigger's pacing
	c.resendPending(ctx, held, "duplicate certificate", time.Now(), func(o *outstandingRequest) bool { return time.Since(o.lastSent) >= every })
}

// cancelAcrossActivationLocked drops the pending request o, built before the installed root activation: it is never re-sent across it
// (#1036). c.mu must be held.
func (c *BFTClient) cancelAcrossActivationLocked(ctx context.Context, o *outstandingRequest) {
	c.outstanding = nil
	if c.log != nil {
		c.log.InfoContext(ctx, "pending certification request cancelled: built before the root activation", slog.Uint64("builtInRootEpoch", o.rootEpoch))
	}
}

// InstallShardConf records the shard configuration hash in effect from the given shard epoch. It is called only with what a verified
// committed assignment step names (handoffdelivery.AssignmentStepOf on a verified bundle): never with a value a certificate, a peer
// or the execution client supplied. See ShardConfSet.Install.
func (c *BFTClient) InstallShardConf(epoch uint64, hash []byte) error {
	set, err := c.shardConfSet()
	if err != nil {
		return err
	}
	// the configuration and the invalidation of the pending attempt are published together, under c.mu: no send is admitted between them
	c.mu.Lock()
	defer c.mu.Unlock()
	_, knownErr := set.ForEpoch(epoch)
	if err := set.Install(epoch, hash); err != nil {
		return err
	}
	if knownErr != nil { // a new shard epoch's configuration is an assignment change: the pending attempt is never re-sent under it (resend.go)
		c.attemptGen++
	}
	return nil
}

// shardConfSet is the client's set; a client assembled without the constructor (tests) gets its genesis-only set on first use.
func (c *BFTClient) shardConfSet() (*ShardConfSet, error) {
	c.confsMu.Lock()
	defer c.confsMu.Unlock()
	if c.confs == nil {
		set, err := NewShardConfSet(c.shardConfHash)
		if err != nil {
			return nil, err
		}
		c.confs = set
	}
	return c.confs, nil
}

// expectedShardConf is the hash a certificate claiming the given shard epoch must commit to.
func (c *BFTClient) expectedShardConf(epoch uint64) ([]byte, error) {
	set, err := c.shardConfSet()
	if err != nil {
		return nil, err
	}
	return set.ForEpoch(epoch)
}

// installedConfForEpoch is the client's installed shard configuration for a shard epoch, as the admission identity exposes it.
func (c *BFTClient) installedConfForEpoch(epoch uint64) ([]byte, bool) {
	conf, err := c.expectedShardConf(epoch)
	return conf, err == nil
}
