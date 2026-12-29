package shardnode

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// Submitter sends a signed BlockCertificationRequest toward the root chain.
// Implemented by BFTClient, which owns the network connection and root-node
// selection; round.go depends only on this narrow interface so it can be
// unit-tested without libp2p.
type Submitter interface {
	Submit(ctx context.Context, req *certification.BlockCertificationRequest) error
}

// Round drives one shard validator's Executor through the round protocol
// described in docs/shard-protocol.md: on every Unicity Certificate, commit
// what was just certified, then build or verify the next round's candidate
// and submit it for certification. It has no network code and no root-chain
// protocol knowledge beyond the certification/types packages — those live
// in BFTClient.
type Round struct {
	activation     *RootActivationGate
	lastActivation RootActivation
	role           atomic.Pointer[roleHolder] // see SetRole
	followOnly     atomic.Bool                // see Node.SetFollowOnly
	// leaseToken is the role lease the current certificate's handling started under (HandleCertificate holds r.mu).
	leaseToken  uint64
	nodeID      string
	partitionID types.PartitionID
	shardID     types.ShardID

	executor     Executor
	disseminator Disseminator
	signer       abcrypto.Signer
	// certSigner is the single funnel every certification request goes through (#105 step 3).
	// It starts as the local key, which is what deployments do today; SetCertificationSigner
	// replaces it with a signing authority, and that is an explicit deployment decision.
	certSigner CertificationSigner
	submitter  Submitter
	log        *slog.Logger
	metrics    *Metrics // optional; every use is nil-safe, see metrics.go
	health     *Health  // optional; every use is nil-safe, see health.go

	// awaitTimeout bounds how long a follower waits for the leader's
	// disseminated block before giving up on this round. Without a bound,
	// a leader that never publishes (crashed, partitioned) would block
	// HandleCertificate forever — which blocks BFTClient's entire message
	// loop, not just this round, since HandleCertificate is called
	// synchronously from it. See docs/engine-api-adapter-plan.md C2.5: a
	// missed proposal should cost this validator one round (it abstains,
	// the timeout fires, the next UC — likely a repeat — starts the next
	// attempt), not the rest of its lifetime. This is a coarser version of
	// C2.5's full policy — SYNCING/ACCEPTED-aware retry is still missing —
	// but it is no longer a fixed value: cli/ubft derives it from the shard
	// conf's T2 via AwaitTimeoutForT2, because a budget longer than T2 makes
	// a validator consume certificates slower than the root chain issues
	// them and fall permanently behind. That was measured, not predicted;
	// see AwaitTimeoutForT2.
	awaitTimeout time.Duration

	// pacer is the best-effort block interval (pacing.go, bft-core#1167): it only delays this node's
	// build or extends its wait, and is never part of what a block must satisfy. Guarded by mu.
	pacer blockPacer
	// certificationInterval times the certified parent before the common signature.
	certificationInterval *certificationInterval
	// paceSource, pace, paceParent and onPace follow the timing record of the chain (pace_record.go). They replace the values above.
	paceSource PaceSource
	pace       certification.Pace
	paceParent Hash
	paceUnread Hash // the parent whose record could not be read, for one log line
	onPace     func(certification.Pace)

	mu      sync.Mutex
	pending *pendingSubmission // what we last submitted, awaiting certification

	// evidence is the optional serving buffer (evidencebuffer.go): what this node retains so that
	// it can SERVE the evidence chain a returning peer needs, over ProtocolAnchorEvidence. It is
	// fed here because HandleCertificate is the one place a certificate and the technical record
	// bound to it arrive together, already authenticated by BFTClient.
	//
	// It is a provider-side concern only. Nothing in this node's own round depends on it, no round
	// outcome changes with it present or absent, and a node that never sets one simply never
	// registers the protocol and serves nobody. Recovery — using somebody else's buffer to repair
	// this node's own anchor — is a separate decision and is not wired anywhere yet.
	evidence *EvidenceBuffer

	// finality serializes every executor call that changes what the executor considers canonical or
	// final — this file's commits and Build, and the recovery applier's commit. See finality.go for
	// why Round.mu is not that guarantee: it is a round lock, and it stopped being sufficient the
	// moment a second thing could commit.
	finality *FinalityGate

	// recovery is the authenticated-evidence recovery lifecycle (§6.3, §6.4), attached by
	// SetRecovery. Nil on a node that does not run it, and every use below is guarded: a node
	// without it behaves exactly as it did before, refusing rather than recovering.
	recovery *RecoveryStack

	// commitObserver, when set, is told about every block commitPrevious commits on a certificate's
	// authority (commitobserver.go). Nil on a node without a certified-record store.
	commitObserver CommitObserver

	// certificateObserver, when set, is fed every authenticated certificate and its bound technical
	// record at the retention site below. Nil on a node without the certified-record gate, and
	// installed only alongside childReadiness.
	certificateObserver CertificateObserver
	// journal is the durable v2 proposal store. A candidate is retained before a leader publishes
	// or a follower verifies/signs it. Certification is admitted by the configured progress store
	// before this round is delivered; this hook only handles proposal bytes.
	journal         ProposalJournal
	journalRecovery JournalRecovery
	// withoutTransactions is set when the journal could not retain this leader's block because of its size, and cleared once it has
	// retained one again: the next block is built without pool transactions, so the same block is not tried twice in a row.
	withoutTransactions bool

	// childReadiness, when set, decides whether this node may lead or sign for the held certificate's
	// child (#14 W3b-1). It is the round-facing half of recordwiring.Readiness, attached only with
	// the certified-record store and gate. Round.mu is held across HandleCertificate, so the gate's
	// Prepare runs under it by construction and its Revalidate runs inside the finality gate at the
	// two decisive points documented in HandleCertificate.
	childReadiness ChildReadiness

	// continuity is the live execution anchor and the interval this node has itself verified
	// quiet since it (see anchor.go, and docs/design/f6b-quiet-uc-recovery.md §3.3). It is what
	// gives reconcile a block hash to recover to when the certificate in hand is quiet and
	// therefore carries none — issue #92.
	//
	// In-process only. It is deliberately NOT restored from the checkpoint: an older checkpoint
	// replays perfectly (§6.1), so a restored anchor may only authorize a vote once the
	// independent monotonic signing contract (#105) exists. Persisting it is a later PR;
	// retaining it across quiet rounds WITHIN a process is what this one delivers.
	//
	// Note that the anchor is NOT the P-sign gate and never was: it says which block the executor
	// must be at, not whether this process is allowed to vote at all. That gate is restoredFrom
	// below, and it is enforced separately — an anchor arrives from the next non-quiet certificate
	// whether the process restarted or not.
	continuity continuityState

	// completed is the last round this node signed a request for, together with the certificate
	// that authorized it. A re-delivery of that same certificate re-sends those exact bytes
	// instead of rebuilding — see the replay guard in HandleCertificate.
	completed *completedRound
	// attempted is the last authorization this node built a candidate for and asked the signer to
	// sign, whether or not the signer agreed. A re-delivery of that same certificate must not
	// build a second candidate or ask a second time — see the refusal guard in HandleCertificate.
	attempted *attemptedRound
	// awaitGaveUp is the authorization whose leader's block this node waited for the whole await budget and abstained from (bft-core#728). A re-delivery of the
	// same certificate (several roots answer the same request, retransmissions) is polled once, not awaited again: the loop that handles it also queues every newer
	// certificate, so repeating a 5 s wait per copy of a dead leader's round stacked tens of seconds in front of the repeat UC that starts the fresh attempt.
	awaitGaveUp *attemptedRound
	// watchSupersession, when set, arms a cancel for a follower's wait on the held certificate, to fire when a repeat UC of it (same InputRecord, same root epoch, greater
	// authenticated root round) arrives while the node is still waiting (bft-core#728). See produceBlock.
	watchSupersession func(held *types.UnicityCertificate, cancel func()) (unregister func())
	// restoredFrom, when non-nil, is the partition round of the certificate this process was
	// resumed from (node.go's LoadLUC / verifyRestoredLUC / SeedLUC sequence). A Round marked this
	// way observes, reconciles and stays diagnosable, but never signs — see abstainRestored.
	restoredFrom *uint64
	// executorGenesis is the executor's block ZERO, read from it once via Executor.GenesisBlock.
	//
	// It is deliberately NOT "the first head this process observed". That was the previous
	// revision and it was unsound: a new process can attach to an executor that has already
	// committed blocks, so "this process has not committed" does not imply "nothing has
	// committed", and an arbitrary observed tip — block 99 with an arbitrary hash — was accepted
	// as the configured genesis. Block zero comes from the chain configuration and does not move.
	executorGenesis *BlockRef
	// inRecovery is set while HandleCertificate has DROPPED r.mu to run a recovery attempt against
	// the executor. BFTClient.Run drives certificates sequentially from one goroutine, so a second
	// entry cannot happen — and dropping a lock on the strength of "cannot happen" is exactly the
	// kind of claim that should be enforced rather than believed.
	inRecovery bool
	// warnedRestored keeps the abstention out of the log on every subsequent round; it is a
	// steady state for as long as the process lives, not an event.
	warnedRestored bool
}

// DefaultAwaitTimeout is the fallback when nothing better is known about the shard — see
// Round.awaitTimeout and AwaitTimeoutForT2, which is what production actually uses.
const DefaultAwaitTimeout = certification.MaxFollowerWait

/*
completedRound is one round this node has already built, signed and attempted to send, keyed by the
authorization that produced it.

It exists because a re-delivery must not produce a SECOND, DIFFERENT signed request for the same
round. The delivery layer re-drives a certificate whose application failed, and a checkpoint write
is part of applying one — so an ordinary "the store was full" failure, after the round had been
built and sent, re-entered HandleCertificate. The round was then rebuilt against whatever the
executor had by then, and a mempool that had gained one transaction was enough to make the node sign
a different input record for the same round under the same authorizing certificate. Two conflicting
signed statements for one round is what non-equivocation means, whatever the cause.

So the round is made idempotent in its authorization: the same certificate, assigning the same next
round, replays as the same bytes. A genuinely new authorization — a repeat certificate at a later
root round, which assigns a fresh round — is a different key and rebuilds, which is correct.
*/
type completedRound struct {
	round          uint64 // the round this request is for (TechnicalRecord.Round)
	partitionRound uint64 // the certificate that authorized it
	rootRound      uint64
	req            *certification.BlockCertificationRequest
	// token is the role token the request was signed under. A replay sends these bytes only under that token; when it has ended the
	// cache is kept (the authorization is answered, so nothing is rebuilt or re-signed) and the replay abstains.
	token uint64
	// handle holds the request's attempt across every send of it (resend.go attemptHandle): Round's retries and a re-delivery's re-send.
	handle *attemptHandle
}

func (c *completedRound) authorizes(uc *types.UnicityCertificate, exp Expectation) bool {
	return c != nil && c.round == exp.Round &&
		c.partitionRound == uc.GetRoundNumber() && c.rootRound == uc.GetRootRoundNumber()
}

/*
attemptedRound is one authorization this node has already built a candidate for and taken to the
signer, together with what the signer answered.

A refusal is final for the authorization that produced it, and staying refused is a requirement
rather than a convenience. The delivery layer re-drives a certificate whose application failed, so
the same authorization arrives again; without this record the round would build a fresh candidate
from whatever the executor holds now and ask again. That is the same defect completedRound exists
for, on the path where nothing was signed: a signing authority may already hold a reservation for
the first candidate (its response can be lost after it was made), and a second, different candidate
for that round is refused as a conflict at best, and is a second signed statement at worst.

So the candidate is retained with the refusal. The round abstains again, with the reason it first
recorded, without rebuilding and without asking again. A genuinely new authorization is a different
key and builds normally.
*/
type attemptedRound struct {
	round          uint64
	partitionRound uint64
	rootRound      uint64
	// req is the candidate that was taken to the signer, retained so that the round that was
	// attempted is knowable and cannot be replaced by a later rebuild.
	req *certification.BlockCertificationRequest
	// reason is the health reason recorded when the signer refused; it is empty while the attempt
	// is in flight and on an attempt that succeeded.
	reason string
}

func (a *attemptedRound) answers(uc *types.UnicityCertificate, exp Expectation) bool {
	return a != nil && a.round == exp.Round &&
		a.partitionRound == uc.GetRoundNumber() && a.rootRound == uc.GetRootRoundNumber()
}

// MinAwaitTimeout floors the derived budget. A shard with a very short T2 still has to allow the
// leader time to build, seal and publish a block over the local network; below this the follower
// would abstain from rounds nobody was late for.
const MinAwaitTimeout = certification.MinFollowerWait

// redeliveryPoll is the wait for the leader's block on a re-delivery of an authorization this node already abstained from after the full budget.
const redeliveryPoll = 20 * time.Millisecond

/*
AwaitTimeoutForT2 derives a follower's missing-leader await budget from the shard's own T2 timeout.
T2 is the inactivity timeout before the root chain instructs the shard to retry, NOT the normal
root or shard round interval. Test lanes use at least 5 seconds. Production should choose T2 with
a substantial margin over both normal round durations (approximately 10x as a starting sizing
rule, to be validated against execution and network latency). This helper does not choose T2.
For valid shard configurations the returned wait is SHORTER than T2.

Why, measured rather than argued. A follower waits for the leader's block SYNCHRONOUSLY: while it
waits it processes nothing else, because HandleCertificate is called from BFTClient's single message
loop. So the await budget is an upper bound on how fast the node can consume certificates. The root
chain issues one per T2 when a shard is not reaching quorum — exactly the situation a dead or silent
leader creates — so a budget longer than T2 means the node consumes certificates strictly slower
than they arrive. It does not merely lose the round it is waiting on; it falls further behind on
every round after it, and never catches up while the condition lasts.

That is not hypothetical. On a four-validator shard with T2=3s and the 5s default, a validator whose
leader had stopped publishing accepted exactly one certificate every 5.00s — the await budget, not
the round rate — logging "awaiting round N: context deadline exceeded" and immediately accepting the
next queued certificate, for as long as it was observed. See docs/design/f1-baseline.md §5.8.

Nothing in the framework was choosing this value: NewRound installed DefaultAwaitTimeout and
SetAwaitTimeout had no caller outside tests, so every deployment ran at 5s whatever its T2 was,
including the ones whose own comment said to set it lower.

Half of T2 is deliberate rather than tuned: it leaves the node the other half to finish the round
and be ready for the next certificate, and it makes the relationship to T2 visible instead of
encoding a constant that happens to work at one configuration.
*/
func AwaitTimeoutForT2(t2 time.Duration) time.Duration { return certification.FollowerWait(t2) }

type pendingSubmission struct {
	round uint64
	hash  Hash // block hash to Commit once certified

	// needsCommit is true iff the executor's own head actually moved this
	// round — NOT the same test as whether the InputRecord we submitted was
	// "quiet" (that compares against the root chain's PreviousHash, which
	// is nil at genesis even though a real executor's genesis state root
	// is not). The two coincide everywhere except the very first round: a
	// genesis round is always non-quiet from the root chain's point of view
	// (nil ≠ any real hash) but the executor may still report no change
	// (e.g. an Executor whose genesis Build with zero entries simply
	// echoes head) — see BlockHashOrFallback and TestRound_SingleValidator_GenesisToThreeRounds.
	needsCommit bool

	submittedAt time.Time // for Metrics.recordQuorumLatency
}

func NewRound(nodeID string, partitionID types.PartitionID, shardID types.ShardID, executor Executor, disseminator Disseminator, signer abcrypto.Signer, submitter Submitter, log *slog.Logger) *Round {
	return &Round{
		nodeID:       nodeID,
		partitionID:  partitionID,
		shardID:      shardID,
		executor:     executor,
		disseminator: disseminator,
		signer:       signer,
		certSigner:   LocalKeySigner(signer),
		submitter:    submitter,
		log:          log,
		awaitTimeout: DefaultAwaitTimeout,
	}
}

// SetAwaitTimeout overrides the default wait for the leader's disseminated
// block — see awaitTimeout. Deployments that know their shard's T2 should
// set this below it, so a stalled leader is discovered and abstained from
// well before the root chain would time the round out anyway.
// SetFollowerRole installs the non-active predicate: while it is true the round observes, recovers and commits what is certified, then
// stops. It never builds, verifies a proposal, disseminates, reserves a signature or sends a request. Call before the first certificate.
func (r *Round) SetFollowerRole(nonActive func() bool) { r.SetRole(funcRole{nonActive}) }

// SetRole installs the published role lease (see RoleLease). Call before the first certificate.
func (r *Round) SetRole(l RoleLease) { r.role.Store(followOnlyRole(r.followOnly.Load(), l)) }

// takeLease reads the role for one certificate's handling and reports whether this node may act in it.
func (r *Round) takeLease() bool {
	token, active := r.role.Load().current()
	r.leaseToken = token
	return active
}

// leaseLost reports whether the role this certificate's handling started under has ended (retired, or re-published) since takeLease. It
// is checked immediately before every irreversible action.
func (r *Round) leaseLost() bool {
	token, active := r.role.Load().current()
	return !active || token != r.leaseToken
}

// nonVotingFollower is the health reason of a non-active follower.
const nonVotingFollower = "non-active follower: follows certified blocks, does not build or sign"

func (r *Round) SetAwaitTimeout(d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.setAwaitTimeoutLocked(d)
}

// Network handlers cannot take the round lock while the round is waiting for them.
func (r *Round) setAwaitTimeoutLocked(d time.Duration) {
	r.awaitTimeout = d
	if net, ok := r.disseminator.(*NetDisseminator); ok {
		net.wait.Store(int64(d))
	}
}

// SetSupersessionWatch installs the signal that ends a follower's wait for the leader's block when a repeat UC of the certificate being handled arrives.
// Optional; without it every wait runs its full budget.
func (r *Round) SetSupersessionWatch(watch func(held *types.UnicityCertificate, cancel func()) func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.watchSupersession = watch
}

// errAwaitSuperseded is the cause of a wait ending because a repeat UC replaced the certificate being handled.
var errAwaitSuperseded = errors.New("the certificate was superseded by a repeat UC")

// SetEvidenceBuffer attaches the optional serving buffer, which is then fed by every certificate
// this node handles. Safe to call, or not, at any point before Run starts.
/*
SetRecovery attaches the authenticated-evidence recovery lifecycle, and the finality gate it shares
with this round's own executor calls.

Call after NewRound, before Run. A Round with none behaves exactly as it did before any of §6 existed
— it observes, reconciles from what it saw itself, and refuses when it cannot — which is what makes
this a deployment decision rather than a change to the protocol.
*/
// SetCommitObserver attaches an observer told about every block the round commits on a certificate's
// authority. Call before the node runs. See CommitObserver for what it may do.
func (r *Round) SetCommitObserver(o CommitObserver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commitObserver = o
}

// SetCertificateObserver attaches a receiver for every authenticated certificate and its bound
// technical record, fed at the same site as the evidence buffer. Call before the node runs. It
// authorizes nothing, and a refusal is logged rather than allowed to fail the round.
func (r *Round) SetCertificateObserver(o CertificateObserver) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.certificateObserver = o
}

// SetChildReadiness installs the certified-record readiness gate (#14 W3b-1). Call before the node
// runs. A round without one behaves exactly as it did before the gate existed.
func (r *Round) SetChildReadiness(c ChildReadiness) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.childReadiness = c
}

// SetJournalRecovery replaces the legacy in-memory Commit/reconcile path for
// journal deployments. The owner reads durable certification on every call.
func (r *Round) SetJournalRecovery(c JournalRecovery) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.journalRecovery = c
}

// SetFinalityGate installs the gate every finality-changing executor call takes, when none is installed yet.
// SetRecovery installs the node's gate as part of the recovery stack; a node that runs a certified-record
// capturer without recovery needs it installed here, because the capturer's publication decision is serialized
// with the round's commits and builds through the same gate (#14 W2).
func (r *Round) SetFinalityGate(g *FinalityGate) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.finality == nil {
		r.finality = g
	}
}

func (r *Round) SetRecovery(s *RecoveryStack) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.recovery = s
	if s != nil {
		r.finality = s.Gate
		// The stack owns the buffer's feed, so the standalone one is cleared rather than left to
		// run alongside it. Two feeds would hand the buffer every certificate twice; it refuses the
		// duplicate correctly, but a design that relies on a component refusing what we chose to
		// send it twice is one bug away from relying on it accepting.
		r.evidence = nil
	}
}

func (r *Round) SetEvidenceBuffer(b *EvidenceBuffer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.evidence = b
}

// SetMetrics attaches an optional Metrics recorder. Safe to call, or not, at
// any point before Run starts — round.go never assumes it's set.
func (r *Round) SetMetrics(m *Metrics) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.metrics = m
}

// SetHealth attaches an optional Health snapshot. Safe to call, or not, at
// any point before Run starts.
/*
SetCertificationSigner routes this round's certification requests through the given signer, in place
of the local key. Call after NewRound, before Run.

This is how a deployment turns on an independent signing authority (#105), and it is deliberately a
separate, explicit step: nothing about constructing a round switches it on, and the round is handed a
signer it does not create or configure. If the signer refuses, this node abstains; there is no code
path here that falls back to the local key.

This is wiring, not isolation. The independence the private profile relies on (an authority in its
own process on a host outside the shard's backup, snapshot and cloning domains, with its own
credentials and lifetime) is a deployment premise that nothing here can check. Only a signer built by
NewAuthoritySigner lets a restored process sign (abstainRestored); any other signer leaves it
non-voting.
*/
func (r *Round) SetCertificationSigner(s CertificationSigner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if s == nil || r.followOnly.Load() {
		return
	}
	r.certSigner = s
}

func (r *Round) SetHealth(h *Health) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health = h
	if r.restoredFrom != nil {
		// Report it immediately rather than on the first certificate: a node that is up but not
		// yet receiving UCs must not read as a voting validator in the meantime.
		r.health.updateVoting(false, nonVotingRestored)
	}
}

// nonVotingRestored is the health reason a restored process reports until it has signed: it signs only
// through a signing authority's independent record, after P-id, and a local signing key does not vote
// at all (#105). See MarkRestored and abstainRestored.
const nonVotingRestored = "restored from a persisted certificate: signs only what a signing authority's independent record admits, after P-id; a local signing key does not vote (#105)"

// nonVotingRestoredLocal is the reason once a restored process has reached the signing gate with a
// signer that keeps no independent record.
const nonVotingRestoredLocal = "restored from a persisted certificate: this signer keeps no independent signing record, so this process does not vote (#105)"

/*
MarkRestored records that this process resumed from a persisted certificate for partition round
`round`. Call before Run; node.go calls it exactly when the checkpoint produced a certificate that
authenticated (see New).

Since #105 step 4 the consequence depends on the signer. With a signer that keeps no independent
record (the local key, or anything other than NewAuthoritySigner) the process is NON-VOTING for its
whole lifetime, for the reasons below. With the authority signer it signs only what the authority's
record admits, and only after P-id: that record is the monotonic, non-rollback record of what this
validator has signed that the reasons below call for, held outside the shard's backup and restore
domain under the private profile's deployment premise. See abstainRestored.

Why a node that just proved its checkpoint genuine may not vote (design §6.1, #105). Verification
establishes that the file is authentic, not that it is CURRENT. An entire older checkpoint replays
perfectly: every signature, context check and consecutive-round check holds for a file whose latest
certificate is round 12 while the shard has reached round 13. Restoring it rolls the observation
cursor backwards, and that cursor is what stops this node acting twice in one round — so a node
resumed from a stale file can re-enter partition rounds it has already voted in and sign again.
That is a safety problem, not a liveness one, and it is not detectable from the file, from the
certificates, or from the executor (after a run of quiet rounds the executor's head is the same
whatever the current round is).

This is not a hypothetical staleness either: the checkpoint is written by persistingDriver AFTER
HandleCertificate returns, and HandleCertificate has by then already SUBMITTED for the next round.
So a saved certificate for round N always coexists with a vote this node cast in round N+1, and
`luc.RoundNumber` is by construction behind the highest round it has signed in. A restart followed
by a repeat certificate for N+1 — which is exactly what the root chain sends when it times out
waiting — puts the node back in a round it has already voted in, free to submit a different input
record for it.

Closing it needs a monotonic, crash-safe, non-rollback record of the highest round this node has
SIGNED in, held independently of the replayable evidence file — #105's subject, not this PR's. Until
that exists the fail-closed side is the only sound one, and this is that side, made explicit rather
than left to be implied by the absence of an anchor: an anchor gate alone lets one non-quiet
certificate re-authorize a restored process a round later, which is the same hazard with a delay.

What it withholds is exactly the vote. It still observes every certificate, keeps its continuity
state, reconciles and commits so its executor stays with the shard, and — this matters for liveness —
still builds and disseminates the block in the rounds it leads, because publishing a block is not
signing a statement about one. See the gate in HandleCertificate for what happened when it withheld
that too.

The cost is real and deliberate: a restarted validator contributes no certification requests until
it is restarted again with #105's contract in place, so a shard that restarts more than its quorum
margin stalls.
*/
func (r *Round) MarkRestored(round uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.restoredFrom = &round
	// Reported as soon as it is known, in whichever order the two are wired: a node that is up
	// but not yet receiving certificates must not read as a voting validator in the meantime.
	r.health.updateVoting(false, nonVotingRestored)
}

// HandleCertificate is the framework's single entry point, called for every
// UC classified as UCValid or UCRepeat — and, once, for a UCDuplicate of a
// certificate whose previous delivery failed, which is how a failed apply is
// retried (see BFTClient.handleCertificationResponse). It observes the
// certificate, commits the previous round's result, and then drives the round
// tr describes. Every step is idempotent, because that retry re-runs all of
// them.
func (r *Round) HandleCertificate(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (outErr error) {
	var skipReason string
	if tr.Leader == r.nodeID {
		defer func() {
			if outErr != nil {
				skipReason = outErr.Error()
			}
			if skipReason != "" {
				r.traceRound(ctx, uc, tr.Round, "leader skip", slog.String("reason", skipReason))
			}
		}()
	}
	ctx, logStep := beginCertificateStep(ctx, r.log, time.Time{}, func() []slog.Attr {
		return []slog.Attr{slog.Uint64("shardRound", uc.GetRoundNumber()), slog.Uint64("rootRound", uc.GetRootRoundNumber()),
			slog.Uint64("rootEpoch", uc.GetRootEpoch()), slog.Uint64("round", tr.Round)}
	})
	defer logStep() // runs after the round lock is released, and does nothing when the caller owns the step
	trace := steptrace.From(ctx)
	endLock := trace.Phase("roundLock")
	r.mu.Lock()
	endLock()
	defer r.mu.Unlock()
	ctx = WithProofEvidence(ctx)

	if r.inRecovery {
		// See Round.inRecovery. Reaching this means a second certificate is being handled while the
		// first has the lock dropped, which BFTClient.Run does not do — so it is a wiring fault in
		// whatever is driving this Round, and continuing would interleave two rounds.
		return fmt.Errorf("shardnode: HandleCertificate re-entered while a recovery attempt is running off the round lock — certificates must be driven sequentially")
	}

	endObserve := trace.Phase("observe")
	defer endObserve()
	var certificationParent certifiedExecutionParent
	if r.certificationInterval != nil {
		if uc.InputRecord == nil {
			return errors.New("certificate has no input record for the signing wait")
		}
		certificationParent = executionParentOf(uc.InputRecord)
		// Also covers verified deliveries that bypass the receive queue and certificates
		// re-learned by a newly started process.
		r.observeCertification(certificationParent)
	}

	// OBSERVATION COMES FIRST, BEFORE ANY FALLIBLE APPLICATION. uc is authenticated evidence
	// (P-ctx, verified by BFTClient) about what the root chain certified; whether this node then
	// manages to apply it is a separate question with a separate answer. Folding it in here means
	// a certified block hash is recorded even when the Commit below fails.
	//
	// This ordering is load-bearing, not cosmetic (design §5, §5.1). commitPrevious clears
	// r.pending and then commits; when that Commit returns SYNCING it returns an error and the
	// round ends. With observation after it, the certificate that named the block was never
	// recorded, so the next quiet certificate found no anchor and refused `no-anchor` — a
	// transient, retryable executor failure turned into a permanent inability to recover, with
	// the payload sitting right there. `anchor.round > appliedRound` is the normal retryable
	// state; the anchor must therefore be written when its certificate verifies, never when it
	// is applied.
	//
	// If uc is non-quiet it becomes the anchor, so reconcile targets this very block — the
	// behaviour that always worked. If uc is quiet the anchor stays where the last state-changing
	// round put it, which is exactly the target that used to be missing.
	// EVERY certificate is traced, not only the ones that change something. #92's open restart
	// refusals turn on which round arrived versus which round the previous certificate ASSIGNED,
	// and on whether an anchor was ever held — none of which can be recovered afterwards from a
	// line that was only written when the state moved. The cost is one debug line per certificate.
	obs := r.continuity.observeTraced(uc, tr.Round)
	if r.log != nil {
		r.log.LogAttrs(ctx, slog.LevelDebug, "continuity: observed certificate",
			append(obs.LogAttrs(),
				slog.Uint64("rootRound", uc.GetRootRoundNumber()),
				slog.String("nodeID", r.nodeID))...)
	}

	// RETENTION FOR OTHER NODES, alongside this node's own observation and under the same rule:
	// before anything fallible, and never able to fail the round. What is retained is what this
	// node has already authenticated, so retaining it costs no trust; failing to retain it costs
	// only this node's ability to help somebody else recover, which is an availability property and
	// is logged rather than escalated. A refusal here means the buffer would not stand behind what
	// it was handed — a defect on this delivery path, not a reason to stop building rounds.
	if r.evidence != nil {
		if err := r.evidence.Observe(uc, tr); err != nil && r.log != nil {
			r.log.LogAttrs(ctx, slog.LevelWarn, "evidence buffer refused an observation",
				slog.String("err", err.Error()),
				slog.Uint64("round", uc.GetRoundNumber()),
				slog.String("nodeID", r.nodeID))
		}
	}
	// THE RECORD GATE'S OWN FEED, under the retention block's rules: before anything fallible, and a
	// refusal is logged rather than allowed to fail the round. The observer retains the authenticated
	// pair so a later Prepare can prove the continuity between the durable record and the certificate
	// in hand. Being observed is not an authorization, so nothing here changes what the round does.
	if r.certificateObserver != nil {
		if err := r.certificateObserver.ObserveCertificate(uc, tr); err != nil && r.log != nil {
			r.log.LogAttrs(ctx, slog.LevelWarn, "certificate observer refused an observation",
				slog.String("err", err.Error()),
				slog.Uint64("round", uc.GetRoundNumber()),
				slog.String("nodeID", r.nodeID))
		}
	}
	// The recovery lifecycle observes here too, and for the same reason: this is the one place a
	// certificate and the technical record bound to it arrive together, already authenticated. Both
	// halves get the same feed — what a node retains for others and what it may later reason from
	// about itself are the same certificates, and letting them diverge would mean a node able to
	// prove something to a peer that it could not prove to itself.
	r.recovery.observe(ctx, uc, tr, r.nodeID)
	endObserve()
	if r.journalRecovery != nil && r.health.Snapshot().ExecutionRecovery == "stopped" {
		return fmt.Errorf("shardnode: execution journal stopped: %s", r.health.Snapshot().ExecutionRecoveryDetail)
	}

	var recoveredHead BlockRef
	if r.journalRecovery != nil {
		var err error
		endRecover := trace.Phase("executionRecovery")
		recoveredHead, err = r.journalRecovery.Recover(ctx, uc)
		endRecover()
		if err != nil {
			r.health.updateVoting(false, err.Error())
			if r.journalRecovery.Terminal(err) {
				r.health.updateExecutionRecovery("stopped", err.Error())
				r.metrics.recordRecoveryStop(ctx)
			} else {
				r.health.updateExecutionRecovery("unready", err.Error())
			}
			return fmt.Errorf("recovering certified execution: %w", err)
		}
		r.health.updateExecutionRecovery("ready", "")
		if r.pending != nil && uc.InputRecord != nil && r.pending.round == uc.InputRecord.RoundNumber {
			r.pending = nil
		}
	} else {
		endCommit := trace.Phase("commitPrevious")
		err := r.commitPrevious(ctx, uc, tr)
		endCommit()
		if err != nil {
			return transientError{fmt.Errorf("committing previously certified round: %w", err)}
		}
	}

	exp, err := ExpectationFromCertificate(uc, tr.Round, tr.Epoch)
	if err != nil {
		return fmt.Errorf("deriving next round expectation: %w", err)
	}

	endHead := trace.Phase("executionHead")
	head, err := r.executor.Head(ctx)
	endHead()
	if err != nil {
		r.health.updateExecutorStatus(false, err.Error())
		return transientError{fmt.Errorf("reading executor head: %w", err)}
	}
	r.health.updateExecutorStatus(true, "")
	if r.journalRecovery != nil && !sameBlockRef(head, recoveredHead) {
		return fmt.Errorf("shardnode: executor identity changed immediately after journal recovery: got %d/%x, certified %d/%x", head.Number, head.Hash, recoveredHead.Number, recoveredHead.Hash)
	}
	// THE FOLLOWER BOUNDARY. A non-active node has now observed and executed what is certified; it produces nothing for the next round.
	if !r.takeLease() {
		skipReason = nonVotingFollower
		r.health.updateVoting(false, nonVotingFollower)
		return nil
	}
	if r.certificationInterval != nil {
		r.certificationInterval.hold(certificationParent, time.Now())
	}
	if r.activation != nil {
		var end func()
		endWait := trace.Phase("activationWait")
		ctx, end, err = r.activation.work(ctx, uc.GetRootEpoch())
		endWait()
		if errors.Is(err, ErrRootActivationSuperseded) {
			skipReason = err.Error()
			return nil
		}
		defer end()
		defer func() {
			if errors.Is(outErr, ErrRootActivationSuperseded) ||
				(errors.Is(outErr, context.Canceled) && errors.Is(context.Cause(ctx), ErrRootActivationSuperseded)) {
				skipReason = ErrRootActivationSuperseded.Error()
				if r.log != nil {
					r.log.Info("speculative work ended at root activation", "rootEpoch", uc.GetRootEpoch(), "round", tr.Round)
				}
				outErr = nil
			}
		}()
	}
	if r.executorGenesis == nil {
		endGenesis := trace.Phase("executionHead")
		g, gerr := r.executor.GenesisBlock(ctx)
		endGenesis()
		if gerr != nil {
			return transientError{fmt.Errorf("reading executor genesis block: %w", gerr)}
		}
		r.executorGenesis = &g
	}

	// THE GENESIS PATH, gated. exp.PreviousHash is empty exactly when the root chain has certified
	// nothing for this shard, so the executor must still be at its own genesis block. Without this
	// a node whose executor is at some arbitrary later block signs the shard's first round on it,
	// and every check downstream is then anchored to that block.
	if len(exp.PreviousHash) == 0 && !sameBlockRef(head, *r.executorGenesis) {
		r.metrics.recordIRDivergence(ctx, "identity_genesis_head_mismatch")
		r.health.updateVoting(false, "executor is not at its configured genesis block")
		return fmt.Errorf("shardnode: the root chain has certified nothing for this shard yet, so the executor must be at its genesis block %d/%x, but its head is %d/%x — refusing to build round %d",
			r.executorGenesis.Number, r.executorGenesis.Hash, head.Number, head.Hash, exp.Round)
	}
	// exp.PreviousHash is nil exactly when the root chain has never
	// certified anything for this shard yet (its genesis IR.Hash is nil —
	// see rootchain/consensus/storage/sharding.go NewShardInfo). An
	// Executor's own genesis state, by contrast, is a real value (an EVM
	// genesis block has a real state root; Fake's is 32 zero bytes) — the
	// two are never byte-equal, and that is expected, not divergence: there
	// is nothing yet to compare against. Only compare once the root chain
	// has a real PreviousHash to hold the executor to.
	if r.journalRecovery == nil && len(exp.PreviousHash) > 0 && !bytes.Equal(head.StateRoot, exp.PreviousHash) {
		endReconcile := trace.Phase("reconcile")
		head, err = r.reconcile(ctx, uc, exp, head)
		endReconcile()
		if err != nil {
			return err
		}
	}

	// P-id, evaluated for EVERY round and EVERY process (§4). The state root is now equal — either
	// it always was, or reconcile just made it so — and that is not sufficient on its own: two
	// different blocks can share a post-state, so a node that missed a non-quiet interval and came
	// back to the same state root by a different block would otherwise sign on the wrong block
	// (§3.3.1, row 2). An earlier revision of the transition table had precisely that fast path
	// and it was removed as unsound.
	//
	// The VOTING verdict is applied further down, immediately before signing, and the round is
	// otherwise driven to completion — see the gate there for why refusing to build was measurably
	// worse. The LEADERSHIP verdict is applied before Build, below.
	//
	// A restored process is NOT exempt from the check, though an earlier revision made it so on
	// the grounds that it may not vote anyway. That confused two requirements: P-sign decides
	// whether a node may SIGN, P-id decides whether it may make its execution client FINALIZE a
	// block. A restored node holds no anchor and so cannot satisfy P-id, which is precisely why it
	// must not lead — skipping the check let it reach Build, and Build sets head, safe and
	// finalized to the parent. Being unable to vote is not an exemption from the identity
	// requirement for finality-changing Engine calls.
	var identityErr error
	if r.journalRecovery == nil && len(exp.PreviousHash) > 0 {
		// head may move: a successful evidence recovery commits the certified block, and the parent
		// every later step builds on is the executor's head AFTER that, not before.
		endIdentity := trace.Phase("identityCheck")
		head, identityErr = r.identityCheck(ctx, uc, head, exp)
		endIdentity()
	}
	if identityErr != nil && r.log != nil {
		// The other half of the trace: what the executor actually reported when the refusal was
		// decided. Without it the log says which rule fired but not against what.
		r.log.LogAttrs(ctx, slog.LevelDebug, "continuity: refusal operands",
			slog.Uint64("round", exp.Round),
			slog.String("refusal", identityErr.Error()),
			slog.Uint64("headNumber", head.Number),
			slog.String("headBlock", fmt.Sprintf("%x", head.Hash)),
			slog.String("headStateRoot", fmt.Sprintf("%x", head.StateRoot)),
			slog.String("certifiedPreviousHash", fmt.Sprintf("%x", exp.PreviousHash)),
			slog.Uint64("continuityThrough", r.continuity.through),
			slog.Uint64("expectedNext", r.continuity.expectedNext),
			slog.Bool("anchorHeld", r.continuity.anchor != nil),
			slog.String("anchorBlock", anchorHashForLog(r.continuity.anchor)))
	}

	// REPLAY OF AN AUTHORIZATION ALREADY ANSWERED. Everything above this point is idempotent by
	// construction — observing a certificate twice changes nothing, and commitPrevious commits only
	// what the certificate certifies — but building is not: it would produce a fresh candidate from
	// whatever the executor holds now. Re-send exactly what was signed for this authorization.
	if r.completed.authorizes(uc, exp) {
		skipReason = "authorization already answered"
		if r.log != nil {
			r.log.DebugContext(ctx, "re-delivery of an authorization already answered: re-sending the identical signed request",
				slog.Uint64("round", exp.Round), slog.Uint64("partitionRound", uc.GetRoundNumber()))
		}
		if !r.role.Load().admits(r.completed.token) {
			r.health.updateVoting(false, nonVotingFollower)
			return nil // signed under a role that has ended: kept, never rebuilt, re-signed or sent under another token
		}
		return r.sendUnder(withAttemptHandle(ctx, r.completed.handle), uc, r.completed.req, exp.Round, r.completed.token)
	}

	// RE-DELIVERY OF AN AUTHORIZATION THE SIGNER ALREADY REFUSED. Nothing was signed, so there is
	// nothing to re-send; what must not happen is a second candidate for the same round. The round
	// abstains again with the reason it recorded the first time, and the signer is not asked again.
	if r.attempted.answers(uc, exp) {
		skipReason = r.attempted.reason
		if r.log != nil {
			r.log.DebugContext(ctx, "re-delivery of an authorization already refused: abstaining again without rebuilding",
				slog.Uint64("round", exp.Round), slog.Uint64("partitionRound", uc.GetRoundNumber()),
				slog.String("reason", r.attempted.reason))
		}
		r.health.updateVoting(false, r.attempted.reason)
		return nil
	}

	sealHash, err := SealHash(uc)
	if err != nil {
		return fmt.Errorf("reading certificate seal hash: %w", err)
	}

	// THE RECORD GATE'S PREPARATION, once per round, immediately before the leadership decision and
	// only when P-id already passed: a round that already abstains on identity needs no store,
	// witness or trust work. The ticket and its error live for this round only. Prepare does all the
	// expensive verification with the round lock held and the finality gate free; the cheap
	// mutable-state revalidation happens later, inside the gate, at Build and again at the signature.
	var readinessTicket ReadinessTicket
	var readinessErr error
	if identityErr == nil {
		endReadiness := trace.Phase("readinessCheck")
		readinessTicket, readinessErr = r.prepareChildReadiness(ctx, uc)
		endReadiness()
	}

	// LEADERSHIP REQUIRES P-id, because building is not a neutral act. Executor.Build asks the
	// execution client to move its forkchoice to the parent — engineapi sends head, safe AND
	// finalized as p.Parent.Hash — so a leader that builds on a head it cannot prove is certified
	// makes the client finalize that head, before any vote is withheld and beyond any later
	// undoing. Following is different: a follower awaits and verifies, and engineapi's Verify is
	// newPayload only, which stores the payload without moving the forkchoice. So an abstaining
	// node keeps receiving payloads — which is what lets it recover — and does not lead.
	leader := tr.Leader
	if identityErr != nil && leader == r.nodeID {
		skipReason = identityErr.Error()
		r.metrics.recordIRDivergence(ctx, "identity_declined_leadership")
		if r.log != nil {
			r.log.WarnContext(ctx, "declining to lead this round: cannot prove the executor is on the certified block, and building would finalize it",
				slog.Uint64("round", exp.Round), slog.String("reason", identityErr.Error()),
				slog.Bool("restored", r.restoredFrom != nil))
		}
		r.health.updateVoting(false, r.nonVotingReason(identityErr))
		return nil
	}

	// LEADERSHIP REQUIRES READINESS FOR THE RECORD'S CHILD, for the same reason: building on a parent
	// whose certified-record continuity this node cannot prove would finalize it. This is the leader's
	// half of the gate. A follower does not build, so a refusal here leaves the follower to verify and
	// follow and only withholds its signature further down.
	if identityErr == nil && readinessErr != nil && leader == r.nodeID {
		skipReason = readinessErr.Error()
		r.metrics.recordIRDivergence(ctx, metricRecordReadinessDeclinedLeadership)
		r.health.updateVoting(false, nonVotingRecordReadiness+": "+readinessErr.Error())
		if r.log != nil {
			r.log.WarnContext(ctx, "declining to lead this round: the certified-block record cannot prove readiness for the held certificate's child, and building would finalize the parent",
				slog.Uint64("round", exp.Round), slog.String("reason", readinessErr.Error()))
		}
		return nil
	}

	if r.journalRecovery != nil && r.health.Snapshot().ExecutionRecovery == "stopped" {
		return fmt.Errorf("shardnode: execution journal stopped before block production: %s", r.health.Snapshot().ExecutionRecoveryDetail)
	}
	if r.leaseLost() {
		skipReason = nonVotingFollower
		r.health.updateVoting(false, nonVotingFollower)
		return nil
	}
	endPace := trace.Phase("timingRecord")
	err = r.followPace(ctx, head)
	endPace()
	if r.leaseLost() {
		skipReason = nonVotingFollower
		r.health.updateVoting(false, nonVotingFollower)
		return nil
	}
	if err != nil {
		return err
	}
	block, params, err := r.produceBlock(ctx, head, exp, sealHash, leader, uc, tr, readinessTicket)
	if err != nil {
		skipReason = err.Error()
		if errors.Is(err, ErrFollower) { // the role ended before one of the round's irreversible actions: an abstention, not a failure
			r.health.updateVoting(false, nonVotingFollower)
			return nil
		}
		if errors.Is(err, errReadinessRevoked) {
			r.recordReadinessRevoked(ctx, err)
			return nil
		}
		if errors.Is(err, ErrBuildUnavailable) {
			r.metrics.recordIRDivergence(ctx, "build_unavailable_declined_leadership")
			r.health.updateExecutionRecovery("unready", err.Error())
			r.health.updateVoting(false, err.Error())
			if r.log != nil {
				r.log.WarnContext(ctx, "declining round after executor build refusal", slog.Uint64("round", exp.Round), slog.String("reason", err.Error()))
			}
			return nil
		}
		if errors.Is(err, ErrBlockTooLarge) {
			r.metrics.recordIRDivergence(ctx, "own_block_too_large_declined_leadership")
			r.health.updateExecutionRecovery("unready", err.Error())
			r.health.updateVoting(false, err.Error())
			if r.log != nil {
				r.log.WarnContext(ctx, "declining leader round: the block is too large to retain; the next one is built without pool transactions",
					slog.Uint64("round", exp.Round), slog.String("reason", err.Error()))
			}
			return nil
		}
		if errors.Is(err, ErrLeaderProposalConflict) {
			r.metrics.recordIRDivergence(ctx, "leader_candidate_conflict_declined")
			r.health.updateExecutionRecovery("unready", err.Error())
			r.health.updateVoting(false, err.Error())
			if r.log != nil {
				r.log.WarnContext(ctx, "declining leader round after a different proposal was already journaled", slog.Uint64("round", exp.Round), slog.String("reason", err.Error()))
			}
			return nil
		}
		if errors.Is(err, errAwaitSuperseded) {
			// The certified application of this certificate has succeeded; only the speculative wait for its child was abandoned, because a repeat UC
			// replaced it and is delivered next. Returning success keeps the admission journal from redelivering the obsolete wait (the abstention is
			// remembered in awaitGaveUp); recovery and commit failures are returned as before.
			if r.log != nil {
				r.log.DebugContext(ctx, "abandoned the wait for the leader's block: a repeat UC replaced the certificate", slog.Uint64("round", exp.Round), slog.Uint64("rootRound", uc.GetRootRoundNumber()))
			}
			return nil
		}
		return fmt.Errorf("producing round %d block: %w", exp.Round, err)
	}
	if sizer, ok := r.executor.(BlockSizer); ok && leader != r.nodeID {
		// The sizes are part of what this validator signs, so they are taken from the block, not from the leader's message.
		if block.BlockSize, block.StateSize, err = sizer.BlockSizes(block); err != nil {
			return fmt.Errorf("%w: sizes of the round %d block: %w", ErrProposalRejected, exp.Round, err)
		}
	}
	if leader != r.nodeID && r.journal != nil {
		if len(block.Raw) == 0 {
			err := fmt.Errorf("%w: round %d proposal has no raw body to retain", ErrProposalRejected, exp.Round)
			r.health.updateExecutionRecovery("unready", err.Error())
			return err
		}
		binder, ok := r.executor.(interface {
			CheckBlockBinding(context.Context, Block, RoundParams) error
		})
		if !ok {
			return errors.New("retaining follower candidate: executor lacks raw block binding support")
		}
		endBinding := trace.Phase("blockBinding")
		bindingCtx, cancel := context.WithTimeout(ctx, r.awaitTimeout)
		err := RetryBlockBinding(bindingCtx, func(ctx context.Context) error {
			return binder.CheckBlockBinding(ctx, block, params)
		})
		cancel()
		endBinding()
		if err != nil {
			if errors.Is(err, ErrBlockBindingUnavailable) {
				r.health.updateExecutionRecovery("unready", err.Error())
				r.health.updateVoting(false, err.Error())
				if r.log != nil {
					r.log.WarnContext(ctx, "abstaining while local candidate binding is unavailable", "error", err)
				}
			}
			return fmt.Errorf("retaining follower candidate: %w", err)
		}
		if r.leaseLost() { // after the wait for the leader and the binding check, immediately before the speculative journal write
			r.health.updateVoting(false, nonVotingFollower)
			return nil
		}
		endRetain := trace.Phase("candidateStore")
		err = r.journal.RetainCandidate(ctx, block, params, false)
		endRetain()
		if err != nil {
			// A follower's candidate and its provenance came from the leader.
			// A conflict here refuses this proposal, never the process.
			if !errors.Is(err, ErrProposalRejected) {
				r.health.updateExecutionRecovery("stopped", err.Error())
				r.metrics.recordRecoveryStop(ctx)
			} else {
				r.health.updateExecutionRecovery("unready", err.Error())
			}
			return fmt.Errorf("retaining follower candidate before verification/signing: %w", err)
		}
	}

	verifyStart := time.Now()
	endVerify := trace.Phase("verifyBlock")
	status, err := r.verifyWithRetry(ctx, block, params)
	endVerify()
	r.metrics.recordVerifyDuration(ctx, time.Since(verifyStart), tr.Leader == r.nodeID)
	if err != nil {
		return fmt.Errorf("self-verifying round %d block: %w", exp.Round, err)
	}
	switch status {
	case StatusValid:
		// proceed
	case StatusSyncing, StatusAccepted:
		// Retried until r.awaitTimeout and still not resolved — abstain
		// from this round rather than treat "not yet validated" the same
		// as "rejected". The next certificate (likely a repeat UC) starts
		// the next attempt; see docs/engine-api-adapter-plan.md §6's
		// status policy table.
		r.metrics.recordIRDivergence(ctx, "self_verify_pending_timeout")
		skipReason = "executor remained " + status.String()
		if r.log != nil {
			r.log.WarnContext(ctx, "abstaining from round: executor still reports pending status after the retry deadline",
				slog.Uint64("round", exp.Round), slog.String("status", status.String()))
		}
		return nil
	default: // StatusInvalid or anything else
		r.metrics.recordIRDivergence(ctx, "self_verify_rejected")
		return fmt.Errorf("shardnode: executor rejected its own round %d block with status %s — refusing to submit it for certification", exp.Round, status)
	}

	// irQuiet: what the root chain will see (compared against its own
	// PreviousHash). executorChanged: what actually happened locally
	// (compared against this executor's own pre-round head). They diverge
	// only at genesis — see pendingSubmission.needsCommit.
	irQuiet := bytes.Equal(block.StateRoot, exp.PreviousHash)
	executorChanged := !bytes.Equal(block.StateRoot, head.StateRoot)
	blockHashForIR := BlockHashOrFallback(block, irQuiet)

	ir, err := BuildInputRecord(exp, block.StateRoot, blockHashForIR, irQuiet)
	if err != nil {
		return fmt.Errorf("building input record for round %d: %w", exp.Round, err)
	}
	if err := ValidateLocal(ir, exp); err != nil {
		r.metrics.recordIRDivergence(ctx, "local_validation_failed")
		return fmt.Errorf("shardnode: locally-built input record for round %d would be rejected by the root chain: %w", exp.Round, err)
	}

	// Recorded before the gate below, and deliberately: a non-voting node still commits what the
	// shard certifies, so it stays a warm follower rather than drifting behind and needing
	// recovery on every round.
	r.pending = &pendingSubmission{round: exp.Round, hash: block.Hash, needsCommit: executorChanged, submittedAt: time.Now()}

	// P-id's verdict (§4 rows 2, 8, 10). Withholding the SIGNATURE is the whole of it; the block
	// above was still built or verified, and commitPrevious will still apply what the shard
	// certifies, so this node stays with the chain instead of falling off it.
	//
	// It used to refuse before produceBlock, which is what the transition table's "abstain: do not
	// build" says. Measured on a four-validator real-reth devnet, that reading is self-defeating:
	// a node that does not build also never runs Verify, so its execution client never receives the
	// payload, so it cannot commit the block, so it is permanently behind — and the row's own
	// requirement to "stay recoverable" fails. Building keeps the executor in lockstep, and the
	// next non-quiet certificate then installs an anchor that matches its head, which re-arms
	// voting on its own. The safety property is untouched: no certification request is signed
	// while this node cannot prove which certified block it stands on.
	if identityErr != nil {
		r.health.updateVoting(false, r.nonVotingReason(identityErr))
		if r.log != nil {
			r.log.WarnContext(ctx, "abstaining from the vote: this node cannot prove its executor is on the certified block",
				slog.Uint64("round", exp.Round), slog.String("reason", identityErr.Error()))
		}
		return nil
	}

	// THE RECORD GATE'S VOTE VERDICT, immediately after P-id's abstention and before P-sign. The
	// revalidation takes the finality gate for itself alone and releases it before the signature, so
	// it excludes every commit and build in this process at the moment it reads the record, executor
	// and observed history. A refusal withholds the signature only: the block above was built or
	// verified and r.pending is recorded, so this node stays a warm follower.
	if readinessErr != nil {
		skipReason = readinessErr.Error()
		r.recordReadinessAbstained(ctx, readinessErr)
		return nil
	}
	var signingWait, parentWait time.Duration
	if r.certificationInterval != nil && r.certificationInterval.wait > 0 {
		endInterval := trace.Phase("certificationInterval")
		waitStarted := time.Now()
		err := r.waitToCertify(ctx, uc, r.certificationInterval.hold(certificationParent, waitStarted))
		signingWait = time.Since(waitStarted)
		// The parent may have been observed before building or verifying the child.
		parentWait = time.Since(r.certificationInterval.heldSince)
		trace.Excuse(signingWait) // the configured spacing of certified blocks
		endInterval()
		if err != nil {
			if errors.Is(err, errAwaitSuperseded) {
				skipReason = err.Error()
				return nil
			}
			return fmt.Errorf("waiting to sign round %d: %w", exp.Round, err)
		}
	}
	endRevalidate := trace.Phase("readinessCheck")
	err = r.revalidateUnderFinality(ctx, readinessTicket, uc)
	endRevalidate()
	if err != nil {
		if errors.Is(err, errReadinessRevoked) {
			skipReason = err.Error()
			r.recordReadinessRevoked(ctx, err)
			return nil
		}
		return fmt.Errorf("acquiring the finality gate for the vote's readiness check: %w", err)
	}

	// P-sign (§4, §6.1). THE VOTE is what a restored process withholds — not its participation.
	// It has by now observed the certificate, reconciled, and built or verified this round's block
	// and disseminated it if it is the leader; what it does not do is sign a certification request
	// for it. Nothing below this line runs, so no request is ever signed, not merely never sent.
	//
	// That distinction is load-bearing and was measured, not assumed. An earlier revision returned
	// before produceBlock, so a restored LEADER published nothing and every validator in the rounds
	// it led timed out awaiting a proposal: scripts/chaos-evm.sh -v 7 stalled at the cold-restart
	// scenario with quorum numerically intact. Disseminating a block is not signing a statement
	// about it, so withholding it buys no safety and costs the shard every round this node leads.
	signCtx, endBound := r.signingBound(ctx)
	defer endBound()
	if r.abstainRestored(signCtx, exp) {
		skipReason = "restored process cannot sign"
		return nil
	}

	req := &certification.BlockCertificationRequest{
		PartitionID: r.partitionID,
		ShardID:     r.shardID,
		NodeID:      r.nodeID,
		InputRecord: ir,
		// BlockSize/StateSize come from the Executor, not a framework
		// default: they are hashed into the root chain's quorum key
		// alongside the InputRecord (rootchain/request_buffer.go's Add),
		// so a hardcoded 0 here would silently agree by accident rather
		// than by the Executor's own deterministic accounting.
		BlockSize: block.BlockSize,
		StateSize: block.StateSize,
	}
	// Signing goes through the configured signer, and its refusal is final for this round.
	//
	// A refusal is not a delivery failure: the certificate has been observed, committed and
	// reconciled by everything above, so this node keeps following the shard and abstains from the
	// vote. What it must not do is get a different answer — rebuilding the candidate, retrying with
	// other bytes, or signing locally because the authority said no would each defeat the record
	// that produced the refusal (§8.3).
	//
	// The attempt is retained BEFORE the signer is called, because the interesting failure is the
	// one where the answer is lost: the authority may have reserved and signed this candidate and
	// this node never learned it. Retaining the candidate first means a re-delivery abstains on it
	// rather than building another one.
	r.attempted = &attemptedRound{
		round:          exp.Round,
		partitionRound: uc.GetRoundNumber(),
		rootRound:      uc.GetRootRoundNumber(),
		req:            req,
	}
	if r.journalRecovery != nil && r.health.Snapshot().ExecutionRecovery == "stopped" {
		return fmt.Errorf("shardnode: execution journal stopped before signature: %s", r.health.Snapshot().ExecutionRecoveryDetail)
	}
	if r.leaseLost() { // retired (or re-published) while this round built or verified: no signature
		skipReason = nonVotingFollower
		r.health.updateVoting(false, nonVotingFollower)
		return nil
	}
	endSign := trace.Phase("sign")
	signed, err := r.certSigner.Sign(signCtx, uc, tr, req)
	endSign()
	if err != nil {
		reason := signingDeclinedReason(err)
		skipReason = reason
		r.attempted.reason = reason
		r.metrics.recordIRDivergence(ctx, "signing_declined")
		r.health.updateVoting(false, reason)
		if r.log != nil {
			r.log.WarnContext(ctx, "abstaining from the vote: the certification request was not signed",
				slog.Uint64("round", exp.Round), slog.String("err", err.Error()))
		}
		return nil
	}
	req = signed
	if r.log != nil {
		proof := CurrentProofEvidence(ctx)
		var requestDigest string
		if requestBytes, digestErr := req.Bytes(); digestErr == nil {
			digest := sha256.Sum256(requestBytes)
			requestDigest = fmt.Sprintf("%x", digest)
		}
		r.log.InfoContext(ctx, "certification request signed", slog.Uint64("round", exp.Round),
			slog.Uint64("shardRound", uc.GetRoundNumber()), slog.Uint64("rootRound", uc.GetRootRoundNumber()),
			slog.Int64("signingWaitMs", signingWait.Milliseconds()), slog.Int64("parentWaitMs", parentWait.Milliseconds()),
			slog.String("parentHash", fmt.Sprintf("%x", params.Parent.Hash)), slog.String("childHash", fmt.Sprintf("%x", block.Hash)),
			slog.String("snapshotID", proof.SnapshotID), slog.Time("verifiedAt", proof.VerifiedAt),
			slog.String("requestDigest", requestDigest))
	}

	// Retained before the send, not after it: what must not change on a replay is the SIGNED
	// bytes, and they exist from here on whether or not the send succeeds.
	r.completed = &completedRound{
		round:          exp.Round,
		partitionRound: uc.GetRoundNumber(),
		rootRound:      uc.GetRootRoundNumber(),
		req:            req,
		token:          r.leaseToken,
		handle:         &attemptHandle{},
	}
	r.health.updateSubmitted(exp.Round)
	r.health.updateVoting(true, "")

	if r.log != nil {
		r.log.InfoContext(ctx, "submitting block certification request",
			slog.Uint64("round", exp.Round), slog.Bool("quiet", irQuiet), slog.Bool("leader", leader == r.nodeID))
	}
	return r.send(withAttemptHandle(ctx, r.completed.handle), uc, req, exp.Round)
}

// ErrSubmissionFailed marks a failure to SEND an already-applied round's certification request.
//
// It exists so the delivery layer can tell the two halves of HandleCertificate apart. Everything
// before the send is APPLICATION — observing the certificate, committing what it certified,
// reconciling — and if that fails the certificate should be retried. The send is not: by the time
// it runs, the certificate in hand has been fully applied, and what failed belongs to the NEXT
// round's proposal. Treating the two the same is what let a transport error cause a
// retransmission to re-enter the round and commit an uncertified proposal.
var ErrSubmissionFailed = errors.New("shardnode: certification request was not sent")

// submitRetries is how many extra times an uncertain send is retried with the SAME signed bytes.
// Small on purpose: the request is only useful while its round is current, and the root chain
// discards a stale one. Re-signing is never an option — a retry must not put different bytes for
// the same round on the wire.
const submitRetries = 2

const submitRetryInterval = 100 * time.Millisecond

// send submits req, authorised by uc, under the role lease this certificate's handling took.
func (r *Round) send(ctx context.Context, uc *types.UnicityCertificate, req *certification.BlockCertificationRequest, round uint64) error {
	return r.sendUnder(ctx, uc, req, round, r.leaseToken)
}

// sendUnder sends signed bytes bound to the role token they were signed under, and to the root epoch of uc, the certificate that authorised
// them (withRequestOrigin, #1036): the round and the client admit every network send of them only while that role holds and no later root
// epoch is installed.
func (r *Round) sendUnder(ctx context.Context, uc *types.UnicityCertificate, req *certification.BlockCertificationRequest, round uint64, token uint64) error {
	if !r.role.Load().admits(token) {
		return ErrFollower
	}
	ctx = withRoleToken(ctx, token)
	ctx = withRequestOrigin(ctx, uc.GetRootEpoch())
	defer steptrace.From(ctx).Phase("send")()
	var err error
	for attempt := 0; ; attempt++ {
		err = r.submitter.Submit(ctx, req)
		r.traceRound(ctx, uc, round, "send", slog.Int("attempt", attempt+1), slog.Any("error", err))
		if err == nil {
			return nil
		}
		if attempt >= submitRetries || ctx.Err() != nil || neverPending(err) {
			// a closed epoch's request, one whose role has ended, or one whose attempt was superseded never becomes sendable
			break
		}
		if r.log != nil {
			r.log.WarnContext(ctx, "retrying the certification request send with the same signed bytes",
				slog.Uint64("round", round), slog.Int("attempt", attempt+1), slog.String("err", err.Error()))
		}
		select {
		case <-ctx.Done():
		case <-time.After(submitRetryInterval):
		}
	}
	r.metrics.recordIRDivergence(ctx, "submit_failed")
	return fmt.Errorf("%w for round %d after %d attempts: %w", ErrSubmissionFailed, round, submitRetries+1, err)
}

// nonVotingReason reports the most actionable reason this node is not voting. A restored process is
// non-voting for its whole lifetime whatever else is true, so that fact leads; an identity refusal
// on top of it is the detail.
// nonVotingSigningDeclined prefixes the health reason when the signer refused, so an operator can
// tell "this node could not prove where it stands" (P-id) from "this node was not permitted to sign"
// (the authority's record, fencing, or its absence).
const nonVotingSigningDeclined = "the certification request was not signed"

func signingDeclinedReason(err error) string {
	return nonVotingSigningDeclined + ": " + err.Error()
}

func (r *Round) nonVotingReason(identityErr error) string {
	if r.restoredFrom != nil {
		if identityErr != nil {
			return nonVotingRestored + " (and " + identityErr.Error() + ")"
		}
		return nonVotingRestored
	}
	return identityErr.Error()
}

// identityCheck evaluates P-id (§4 rows 1, 2, 8, 10, 13) and returns the named refusal, or nil.
// It decides nothing on its own: HandleCertificate applies the verdict at the signing gate, so the
// diagnostic is computed from the head as it was BEFORE this round's block was built while the
// consequence lands where it belongs.
func (r *Round) identityCheck(ctx context.Context, uc *types.UnicityCertificate, head BlockRef, exp Expectation) (BlockRef, error) {
	err := r.continuity.checkHeadIdentity(head, Hash(exp.PreviousHash), r.executorGenesis)
	if err == nil {
		return head, nil
	}
	var rte *recoveryTargetError
	reason := "unknown"
	if errors.As(err, &rte) {
		reason = rte.reason
	}
	// The state agrees and this node still cannot name the block that produced it — row 8 after a
	// restart, row 10 after a missed certificate. reconcile is never entered on this path, because
	// there is nothing to reconcile: the executor is exactly where the certificate says. What is
	// missing is the IDENTITY, and authenticated evidence supplies precisely that.
	//
	// Applying it here commits a block the executor may already hold as canonical, which the
	// Executor contract makes a no-op returning VALID. It restores P-id and NOTHING ELSE: a
	// restored process still does not vote, because that gate is restoredFrom and #105, and it is
	// enforced separately further down. Recovering an execution identity is not re-authorization.
	if newHead, res, ok := r.applyVerifiedAnchor(ctx, uc, exp, head); ok {
		if idErr := r.continuity.checkHeadIdentity(newHead, Hash(exp.PreviousHash), r.executorGenesis); idErr == nil {
			r.metrics.recordIRDivergence(ctx, "identity_recovered_from_evidence")
			return newHead, nil
		}
		head = newHead
	} else if res.Outcome != ApplyNotAttempted {
		r.metrics.recordIRDivergence(ctx, "identity_evidence_"+strings.ReplaceAll(res.Outcome.String(), "-", "_"))
	}
	r.recovery.seek(ctx, reason, r.nodeID)

	r.metrics.recordIRDivergence(ctx, "identity_"+strings.ReplaceAll(reason, "-", "_"))
	return head, fmt.Errorf("shardnode: executor head is not the certified execution head for round %d (%w) — refusing to build or sign; a matching state root is not evidence of the same block (see docs/troubleshooting.md)",
		exp.Round, err)
}

// abstainRestored reports whether this round must stop short of building and signing because the
// process was resumed from a persisted certificate — see MarkRestored for why that is a safety
// gate and not a convenience. Everything before it in HandleCertificate (observation, commit,
// reconciliation) has already happened; only the vote is withheld.
func (r *Round) abstainRestored(ctx context.Context, exp Expectation) bool {
	if r.restoredFrom == nil {
		return false
	}
	// A restored process may sign only through a signer whose every signature is admitted by an
	// independent record (#105 step 4). That record is what the checkpoint cannot provide: it refuses
	// a lower assigned round and different bytes for the round it holds, whatever this process
	// re-enters after restoring an older file. P-id has already been required above; this does not
	// replace it. Every other signer keeps the blanket refusal.
	if signer, ok := r.certSigner.(interface {
		recordKeepingSigner
		RestoreReadiness(context.Context, uint64) error
	}); ok {
		if err := signer.RestoreReadiness(ctx, exp.Round); err != nil {
			r.metrics.recordIRDivergence(ctx, "restored_authority_not_ready")
			r.health.updateVoting(false, err.Error())
			if r.log != nil {
				r.log.WarnContext(ctx, "restored authority refused readiness", slog.Uint64("round", exp.Round), slog.String("err", err.Error()))
			}
			return true
		}
		if r.log != nil && !r.warnedRestored {
			r.warnedRestored = true
			r.log.InfoContext(ctx, "resumed from a persisted certificate: signing only what the signing authority's record admits (#105)",
				slog.Uint64("restoredFromRound", *r.restoredFrom), slog.Uint64("round", exp.Round))
		}
		return false
	}
	r.metrics.recordIRDivergence(ctx, "restored_non_voting")
	r.health.updateVoting(false, nonVotingRestoredLocal)
	if r.log != nil {
		if !r.warnedRestored {
			r.warnedRestored = true
			r.log.WarnContext(ctx, "resumed from a persisted certificate with a signer that keeps no independent signing record: this node follows and reconciles but will NOT vote in this process (#105, design §6.1)",
				slog.Uint64("restoredFromRound", *r.restoredFrom), slog.Uint64("round", exp.Round))
		} else {
			r.log.DebugContext(ctx, "abstaining: restored process is non-voting", slog.Uint64("round", exp.Round))
		}
	}
	return true
}

// commitPrevious finalizes what uc just certified. It is a no-op the very
// first time HandleCertificate is called (nothing pending yet — the
// executor already holds whatever state uc.InputRecord.Hash represents,
// since either it's genesis or a resumed node's store already recorded it)
// and a no-op when the last round submitted was quiet (nothing changed, so
// nothing to commit).
func (r *Round) commitPrevious(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	if r.pending == nil {
		return nil
	}
	p := r.pending

	// Does this certificate decide the round this node proposed for? If not, the proposal is still
	// outstanding and must be left where it is: consuming it here meant that one re-delivery of an
	// earlier certificate silently discarded the record of a round that was about to be certified.
	ir := uc.InputRecord
	if ir == nil || ir.RoundNumber != p.round {
		r.metrics.recordIRDivergence(ctx, "commit_not_certified")
		if r.log != nil {
			r.log.DebugContext(ctx, "not committing: this certificate is not about the round this node proposed for",
				slog.Uint64("proposedRound", p.round), slog.Uint64("certifiedRound", uc.GetRoundNumber()))
		}
		return nil
	}
	r.pending = nil

	// Recorded for every confirmed round, quiet or not — both are "this
	// round reached quorum," which is what the metric is for.
	r.metrics.recordRoundCertified(ctx, uc.GetRootEpoch())
	if !p.submittedAt.IsZero() {
		r.metrics.recordQuorumLatency(ctx, time.Since(p.submittedAt))
	}

	if !p.needsCommit {
		return nil
	}

	// NOTHING IS COMMITTED THAT THIS CERTIFICATE DOES NOT CERTIFY.
	//
	// r.pending is a PROPOSAL: the block this node built or verified for the round it last
	// submitted. Committing is a different act — for the Engine adapter it sets head, safe and
	// FINALIZED — and it may only ever apply to a block the root chain has certified.
	//
	// The two were conflated, and a plain transport failure was enough to expose it. Submit
	// returning an error ended HandleCertificate with the next round's proposal already installed
	// as pending; BFTClient recorded the certificate as unapplied; the retransmission re-entered
	// HandleCertificate; and commitPrevious finalised that uncertified proposal. Nothing later can
	// undo a finalisation.
	//
	// So the target comes from the certificate, and only when the certificate is about the round
	// this node proposed for. A certificate for another round — a replay of the one before it, a
	// repeat of an earlier round — certifies nothing about the proposal and commits nothing.
	if len(ir.BlockHash) == 0 {
		// The round was certified QUIET: the root chain says no block was produced, whatever this
		// node built. There is nothing certified to commit.
		r.metrics.recordIRDivergence(ctx, "commit_certified_quiet")
		return nil
	}
	target := Hash(ir.BlockHash)
	if !bytes.Equal(target, p.hash) && r.log != nil {
		// Following the root chain's decision means committing ITS block, not this node's. The
		// previous revision logged this line and then committed p.hash anyway — and compared the
		// certified STATE root against a BLOCK hash to decide whether to log it, so it fired on
		// every ordinary non-quiet round against a real executor.
		r.log.WarnContext(ctx, "the certified block differs from the one this node proposed — committing the certified one",
			slog.String("certified", fmt.Sprintf("%x", target)), slog.String("proposed", fmt.Sprintf("%x", p.hash)))
	}
	status, err := r.commitFinal(ctx, "round-commit", target)
	if err != nil {
		return err
	}
	if status != StatusValid {
		r.metrics.recordIRDivergence(ctx, "commit_failed")
		return fmt.Errorf("shardnode: executor could not commit round %d (hash %x, status %s) — this node has fallen behind and needs to resync (see docs/troubleshooting.md)",
			p.round, target, status)
	}
	r.notifyCommit(ctx, uc, tr, target)
	return nil
}

// sameBlockRef compares two heads by every field that identifies a block. Number and state root
// alone are not identity — that is the whole subject of P-id — and neither is a hash on its own.
/*
commitFinal and buildFinal are the only ways this file reaches a finality-changing executor call.

The gate is taken per OPERATION rather than for the whole round. Holding it across HandleCertificate
would be simpler and wrong in one specific way: recovery from authenticated evidence is applied from
inside reconcile, and the applier takes the gate for its own commit — a round-wide hold would have
the round waiting on itself.

A nil gate means an unwired node, where Round.mu is still the only concurrency there is. That is the
pre-recovery arrangement and it stays correct on its own; the gate is what keeps it correct once a
second thing can commit.
*/
/*
applyVerifiedAnchor makes one bounded recovery attempt and, if the executor reaches the certified
block, adopts the verified anchor as this node's own.

IT RUNS OFF THE ROUND LOCK. Review found the attempt — Commit, Head, sometimes GenesisBlock, plus
re-verifying a retained bundle — running under r.mu, where nothing else about this node can be read
or configured until an executor answers. The shape is snapshot, execute, revalidate, install:

  - SNAPSHOT while the lock is held. Everything the attempt is about is already a value: the
    certificate, the expectation derived from it, and the head just read. Nothing is re-read
    off-lock.
  - EXECUTE with the lock dropped, so a slow or unreachable executor delays only this round.
  - REVALIDATE and INSTALL under the lock again. The anchor is adopted only if it still explains the
    state THIS round is building on — the snapshot's, not whatever is current — so an attempt that
    was overtaken installs nothing rather than installing something about another round.

DROPPING A LOCK MID-OPERATION IS A CLAIM, so it is enforced rather than assumed: BFTClient.Run calls
HandleCertificate sequentially from one goroutine, and inRecovery below makes a second entry while
the lock is dropped a loud refusal instead of a silent interleaving.

BOTH HALVES, OR NEITHER. Committing the block without installing the anchor leaves this node at the
right block and still unable to say which block produced the state — so P-id goes on refusing and the
next certificate re-commits a block the executor already holds. Installing the anchor without the
commit would be worse: it would claim an execution identity the executor does not have. The predicate
established both facts at once, so they are adopted together.

The interval adopted is exactly what was verified: the anchor's block, quiet through the round this
certificate carries, with the next round taken from the authenticated technical record (exp.Round) —
the same assignment the live path uses, never round+1.
*/
func (r *Round) applyVerifiedAnchor(ctx context.Context, uc *types.UnicityCertificate, exp Expectation, head BlockRef) (BlockRef, ApplyResult, bool) {
	if r.recovery == nil || r.recovery.Applier == nil {
		return head, ApplyResult{Outcome: ApplyNotAttempted}, false
	}
	// The snapshot. Every operand is copied out before the lock is dropped; nothing below reads
	// Round state until it is held again.
	snapCertifiedState := Hash(bytes.Clone(exp.PreviousHash))
	snapRound, snapNext := uc.GetRoundNumber(), exp.Round

	r.inRecovery = true
	r.mu.Unlock()
	newHead, res, ok := r.recovery.apply(ctx, uc, head, r.nodeID)
	r.mu.Lock()
	r.inRecovery = false

	if !ok {
		return newHead, res, false
	}
	// Revalidate against the SNAPSHOT. The anchor must explain the state this round was asked to
	// build on; anything else is an answer about a different question, and installing it would put
	// this node's own cursor somewhere no certificate it holds points.
	//
	// Redundant as the code stands, and kept deliberately: TargetApplier.Apply already refuses a
	// target whose state does not match the binding it was given, and that binding is built from
	// the same certificate this snapshot came from. What this line states is the property that
	// makes dropping the lock safe, so that a future change to either side has to break it visibly
	// rather than silently. No fixture reaches it, and no mutation of it fails a test — that is a
	// property of it being unreachable, not of it being untested, and it is recorded here rather
	// than implied.
	if res.Target == nil || !bytes.Equal(res.Target.StateRoot, snapCertifiedState) {
		if r.log != nil {
			r.log.WarnContext(ctx, "a recovery attempt completed for a state this round is not building on; nothing installed",
				slog.String("certifiedState", fmt.Sprintf("%x", snapCertifiedState)),
				slog.String("anchorState", fmt.Sprintf("%x", anchorStateForLog(res.Target))),
				slog.Uint64("round", snapRound))
		}
		return newHead, res, false
	}
	r.continuity.installVerified(res.Target, snapRound, snapNext)
	// The commit is reported only NOW. A target that does not explain the state this round is
	// building on was not installed, and a block that is not installed must not be recorded. The
	// source pair is the certificate that certified the recovered block, never the held one, and the
	// capturer cannot tell a recovery commit from an ordinary one. The lock is held here, as
	// CommitObserver requires: it was dropped across recovery.apply and retaken above.
	r.notifyCommit(ctx, res.Source, res.SourceTechnical, res.Target.BlockHash)
	// The authenticated chain is fed to the certificate observer at the same point, so a later
	// Prepare can connect the durable record to the held certificate without its certificates ever
	// having arrived live. Nothing is observed when the target is not installed.
	r.observeRecoveryChain(ctx, res)
	return newHead, res, true
}

/*
observeRecoveryChain feeds the authenticated recovery chain to the certificate observer: the source
pair, then each tail link in order.

The chain needs no re-authentication here. VerifyAnchorEvidence checked every certificate against
this node's own configured trust base before the target existed, which is the same standard the live
arrival site applies, and AnchorEvidenceLimits bounded the bundle. The held certificate was already
observed at the arrival site, so source plus tail completes that chain rather than starting a second
one.

The rules are the arrival site's: observing authorizes nothing, and a refusal is logged rather than
allowed to fail the round. A history that cannot retain the pair costs only this node's ability to
prove its own continuity, which is an availability property, not a reason to abandon a certified
round.
*/
func (r *Round) observeRecoveryChain(ctx context.Context, res ApplyResult) {
	if r.certificateObserver == nil {
		return
	}
	feed := func(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) {
		if uc == nil || tr == nil {
			return
		}
		if err := r.certificateObserver.ObserveCertificate(uc, tr); err != nil && r.log != nil {
			r.log.LogAttrs(ctx, slog.LevelWarn, "certificate observer refused a recovery-chain observation",
				slog.String("err", err.Error()),
				slog.Uint64("round", uc.GetRoundNumber()),
				slog.String("nodeID", r.nodeID))
		}
	}
	feed(res.Source, res.SourceTechnical)
	for _, link := range res.Tail {
		feed(link.UC, link.Technical)
	}
}

func anchorStateForLog(a *ExecutionAnchor) string {
	if a == nil {
		return "none"
	}
	return fmt.Sprintf("%x", a.StateRoot)
}

func (r *Round) commitFinal(ctx context.Context, who string, hash Hash) (Status, error) {
	if r.finality != nil {
		release, err := r.finality.acquire(ctx, who)
		if err != nil {
			return StatusSyncing, err
		}
		defer release()
	}
	return r.executor.Commit(ctx, hash)
}

func (r *Round) buildFinal(ctx context.Context, params RoundParams, held *types.UnicityCertificate, ticket ReadinessTicket) (BuildID, error) {
	// An executor with a preparation phase acquires slow, immutable evidence before the finality
	// gate. Its returned closure alone may mutate forkchoice after readiness is rechecked below.
	build := func(runCtx context.Context) (BuildID, error) { return r.executor.Build(runCtx, params) }
	if preparer, ok := r.executor.(interface {
		PrepareBuild(context.Context, RoundParams) (func(context.Context) (BuildID, error), error)
	}); ok {
		var err error
		build, err = preparer.PrepareBuild(ctx, params)
		if err != nil {
			return "", err
		}
	}
	attempt := func() (BuildID, error) {
		// Build sets head, safe and finalized on the parent before any payload exists, so it changes
		// finality even though it reads as "start a block". Recheck mutable readiness under this hold.
		if r.finality != nil {
			release, err := r.finality.acquire(ctx, "build")
			if err != nil {
				return "", err
			}
			defer release()
		}
		if err := r.revalidateChildReadiness(ctx, ticket, held); err != nil {
			return "", err
		}
		if r.leaseLost() { // after the slow preparation and the gate, immediately before the Engine call
			return "", ErrFollower
		}
		return build(ctx)
	}
	id, err := attempt()
	// Admission can include proof acquisition. Run it outside the gate and then
	// check readiness and the lease again before a single retry of forkchoice.
	var admission interface{ ReadmitBuildParent(context.Context) bool }
	if errors.As(err, &admission) && admission.ReadmitBuildParent(ctx) {
		return attempt()
	}
	return id, err
}

func sameBlockRef(a, b BlockRef) bool {
	return a.Number == b.Number && bytes.Equal(a.Hash, b.Hash) && bytes.Equal(a.StateRoot, b.StateRoot)
}

// reconcile is the crash-recovery path: head diverges from what uc just
// certified, and r.pending — the in-memory record commitPrevious would
// normally use — is empty, because it never survives a restart. That does
// not necessarily mean the certified block is lost: an Executor backed by
// a persistent store may still have it sitting right there, simply never
// finalized because the process died between submitting the request and
// processing the confirming UC.
//
// MEASURED CORRECTION (issue #92 stage 2, scripts/reth-payload-retention.sh).
// This used to assert that "reth writes a block to disk the moment
// newPayload succeeds, before any forkchoiceUpdate makes it canonical".
// Against the pinned client that holds only WITHIN an execution-client
// process lifetime: forkchoiceUpdated to an accepted-but-unfinalised block
// returns VALID while the client lives, and after restarting the CLIENT on
// the same datadir the same target returns SYNCING — unavailable for
// immediate forkchoice, which is not a claim that it is invalid or
// physically gone.
//
// Which restart happened therefore matters. A shard-node-only restart
// leaves the executor running, so it does not by itself destroy the block
// and this path can work — but that is not a guarantee the executor ever
// received or still holds the payload; only the executor's own answer
// establishes that. An execution-client restart leaves the target
// unavailable for immediate forkchoice, and the payload has to be
// re-acquired. See docs/design/f6b-quiet-uc-recovery.md §1.1 for the
// restart matrix.
//
// So Commit is retried directly against the root-chain-certified hash
// before giving up. This is the one place the framework calls Commit with
// no local memory of ever having produced that block — Executor
// implementations must treat Commit as idempotent and safe to call
// speculatively, not assume it always follows a Build/Seal/Verify triple
// from the same process lifetime. See
// docs/adr/0001-executor-boundary.md §"Recovery relies on executor
// durability, not a replayable log" for the scope this covers (a same-host
// restart with the executor's data intact) and what it does not (recovery
// after the executor itself lost the block, e.g. disk loss — out of scope
// for exec-mode).
func (r *Round) reconcile(ctx context.Context, uc *types.UnicityCertificate, exp Expectation, head BlockRef) (BlockRef, error) {
	r.metrics.recordIRDivergence(ctx, "head_diverged")

	// THE TARGET. Commit is keyed by block hash everywhere in this file, never by state root.
	//
	// This used to be uc.InputRecord.BlockHash unconditionally, which is the #92 defect: a quiet
	// certificate carries nil there by construction (BuildInputRecord), so a node behind a
	// state-changing block that received a quiet certificate asked its executor to commit
	// nothing. The fake tolerated it by reporting SYNCING; the Engine API adapter rejects a
	// non-32-byte hash outright, which is why a fake-only chaos suite never surfaced it.
	//
	// The target now comes from the live continuity state (anchor.go). When uc is NON-QUIET this
	// is uc's own block — observe installed it a moment ago, so the previous behaviour is
	// unchanged. When uc is QUIET it is the last state-changing certified block, which is the
	// value that was missing. Commit(nil) is unreachable: recoveryTarget refuses rather than
	// returning an empty hash.
	blockHash, targetErr := r.continuity.recoveryTarget(Hash(exp.PreviousHash))
	if targetErr != nil {
		var rte *recoveryTargetError
		reason := "unknown"
		if errors.As(targetErr, &rte) {
			reason = rte.reason
		}

		// THE #92 PATH. This node cannot say which certified block produced the state it is being
		// asked to build on — `no-anchor` after a restart, or `continuity-gap` after a missed
		// certificate. Everything it observed itself is exhausted; authenticated evidence from a
		// peer is the remaining way to name that block, and it is subject to exactly the same
		// checks its own observations were (§3, §6.3).
		//
		// The attempt comes BEFORE the refusal and the refusal still stands if it fails, so a node
		// without the lifecycle wired, or one whose peers cannot help, ends exactly where it did
		// before: refusing, with the reason named.
		if newHead, res, ok := r.applyVerifiedAnchor(ctx, uc, exp, head); ok {
			r.metrics.recordIRDivergence(ctx, "recovery_from_evidence")
			if r.log != nil {
				r.log.InfoContext(ctx, "recovered from authenticated peer evidence: the certified block is committed",
					slog.Uint64("round", exp.Round),
					slog.String("blockHash", fmt.Sprintf("%x", newHead.Hash)),
					slog.String("liveAnchorRefusal", reason))
			}
			return newHead, nil
		} else if res.Outcome != ApplyNotAttempted {
			r.metrics.recordIRDivergence(ctx, "recovery_evidence_"+strings.ReplaceAll(res.Outcome.String(), "-", "_"))
		}
		// Ask for evidence for NEXT time. A fetch does not complete inside this round — it is
		// bounded background work off this lock (§6.3) — so the certificate that discovers the gap
		// starts the attempt and a later one applies it. That is the same rhythm the live path has.
		r.recovery.seek(ctx, reason, r.nodeID)

		r.metrics.recordIRDivergence(ctx, "recovery_"+strings.ReplaceAll(reason, "-", "_"))
		return head, fmt.Errorf("shardnode: executor head %x diverges from root-chain-certified state %x and this node cannot identify the certified block to recover to (%w) — refusing to build round %d; it must resync (see docs/troubleshooting.md)",
			head.StateRoot, exp.PreviousHash, targetErr, exp.Round)
	}

	if r.log != nil {
		r.log.WarnContext(ctx, "executor head diverges from certified state — attempting recovery via Commit before giving up",
			slog.String("executorHead", fmt.Sprintf("%x", head.StateRoot)),
			slog.String("certifiedStateRoot", fmt.Sprintf("%x", exp.PreviousHash)),
			slog.String("recoveryBlockHash", fmt.Sprintf("%x", blockHash)),
			slog.Uint64("anchorRound", r.continuity.anchor.Round),
			slog.Bool("targetFromQuietInterval", len(uc.InputRecord.BlockHash) == 0))
	}

	// Idempotent by contract: Commit on an already-canonical hash is a no-op returning VALID, so
	// a retry after a failed apply is safe and does not double-execute anything.
	status, err := r.commitFinal(ctx, "reconcile", blockHash)
	if err != nil {
		return head, transientError{fmt.Errorf("shardnode: recovery commit failed: %w", err)}
	}
	switch status {
	case StatusValid:
		// proceed to the post-conditions below
	case StatusSyncing, StatusAccepted:
		// UNAVAILABLE, NOT INVALID. The executor does not have the payload — expected after an
		// execution-client restart (§1.1) and retryable. The anchor is deliberately RETAINED:
		// the authority to retry is exactly what would be lost by dropping it, and the next
		// certificate (likely a repeat) is the next attempt.
		r.metrics.recordIRDivergence(ctx, "recovery_unavailable")
		return head, transientError{fmt.Errorf("shardnode: certified block %x is unavailable in the executor (status %s) — cannot build round %d yet; retaining the anchor and trying again",
			blockHash, status, exp.Round)}
	default:
		// StatusInvalid: the executor rejected the payload. A fault, not a wait.
		r.metrics.recordIRDivergence(ctx, "recovery_invalid_payload")
		return head, fmt.Errorf("shardnode: executor REJECTED certified block %x with status %s while recovering round %d — this is a fault, not an availability problem; manual recovery required (see docs/troubleshooting.md)",
			blockHash, status, exp.Round)
	}

	newHead, err := r.executor.Head(ctx)
	if err != nil {
		return head, transientError{fmt.Errorf("reading executor head after recovery commit: %w", err)}
	}
	// BOTH post-conditions, per P-id (§4). State-root equality alone is not sufficient: two
	// different blocks can share a post-state, so a node that checked only the state root could
	// resume on the wrong block and vote on it.
	if !bytes.Equal(newHead.Hash, blockHash) {
		return head, fmt.Errorf("shardnode: recovery commit reported %s but executor head block is %x, not the certified %x — refusing to build round %d",
			StatusValid, newHead.Hash, blockHash, exp.Round)
	}
	if !bytes.Equal(newHead.StateRoot, exp.PreviousHash) {
		return head, fmt.Errorf("shardnode: recovery commit reported %s but executor head state is %x, not the certified %x — refusing to build round %d",
			StatusValid, newHead.StateRoot, exp.PreviousHash, exp.Round)
	}
	if r.log != nil {
		r.log.InfoContext(ctx, "recovered: executor held the certified block, now committed",
			slog.Uint64("round", exp.Round),
			slog.String("blockHash", fmt.Sprintf("%x", blockHash)),
			slog.Uint64("anchorRound", r.continuity.anchor.Round))
	}
	return newHead, nil
}

// verifyRetryInterval is the poll spacing verifyWithRetry uses while an
// Executor reports StatusSyncing/StatusAccepted. Not configurable — the
// budget that matters is the deadline (r.awaitTimeout), not how finely it's
// polled.
const verifyRetryInterval = 100 * time.Millisecond

// verifyWithRetry applies the status policy from
// docs/engine-api-adapter-plan.md §6: StatusSyncing and StatusAccepted both
// mean "not yet validated," not "rejected" — retry until r.awaitTimeout
// elapses before giving up. StatusValid and StatusInvalid both return
// immediately, since neither benefits from waiting. Shares its deadline
// budget with the disseminator-await timeout (both are "how long is this
// validator willing to wait before abstaining from the round") rather than
// introducing a second, independently-tuned timeout.
func (r *Round) verifyWithRetry(ctx context.Context, block Block, params RoundParams) (Status, error) {
	verifyCtx, cancel := context.WithTimeout(ctx, r.awaitTimeout)
	defer cancel()
	// Give each locally unavailable verification at most one renewed proof acquisition.
	transientAttempts := 0
	for {
		status, err := r.executor.Verify(verifyCtx, block, params)
		if err != nil {
			var transient interface{ TransientVerify() bool }
			if !errors.As(err, &transient) || !transient.TransientVerify() || status != StatusSyncing {
				return status, err
			}
			if transientAttempts >= 1 || verifyCtx.Err() != nil {
				if r.log != nil {
					r.log.WarnContext(ctx, "abstaining after local proof acquisition remained unavailable", slog.String("err", err.Error()))
				}
				return status, nil
			}
			transientAttempts++
			select {
			case <-verifyCtx.Done():
				return status, nil
			case <-time.After(transientProofRetryDelay):
			}
			continue
		}
		if status != StatusSyncing && status != StatusAccepted {
			return status, nil
		}
		if verifyCtx.Err() != nil {
			return status, nil // caller treats a still-pending status as abstain, not reject
		}
		select {
		case <-verifyCtx.Done():
			if ctx.Err() != nil {
				return status, fmt.Errorf("verify retry: %w", ctx.Err())
			}
			return status, nil
		case <-time.After(verifyRetryInterval):
		}
	}
}

// produceBlock builds (leader) or awaits and verifies-for-dissemination-only
// (follower) the candidate for this round. Note: the leader's block is
// still passed through executor.Verify by the caller (HandleCertificate) —
// produceBlock only obtains it. The readiness ticket is threaded through
// explicitly rather than kept on the Round so it lives for one round only
// and cannot be reused by a later one.
func (r *Round) produceBlock(ctx context.Context, head BlockRef, exp Expectation, sealHash Hash, leader string, held *types.UnicityCertificate, heldRecord *certification.TechnicalRecord, ticket ReadinessTicket) (Block, RoundParams, error) {
	params := RoundParams{
		Activation: rootActivationOf(ctx),
		Round:      exp.Round,
		Epoch:      exp.Epoch,
		Timestamp:  exp.Timestamp,
		SealHash:   sealHash,
		Leader:     leader,
		Parent:     head,

		// The certificate and record that authorized this round, carried whole
		// rather than as the scalars above. held is the certificate being
		// handled now — the one whose bound record names this round — not a
		// cached or last-held value, and heldRecord is its preimage for
		// uc.TRHash. The same route the certificate already takes, no extra
		// lifetime: both live for this one produceBlock call.
		AuthorizingCertificate:     held,
		AuthorizingTechnicalRecord: heldRecord,
	}

	trace := steptrace.From(ctx)
	boundary := params.Activation.Epoch != 0 && r.lastActivation.Epoch != 0 && params.Activation != r.lastActivation
	r.lastActivation = params.Activation
	if leader == r.nodeID {
		if !boundary {
			endPace := trace.Phase("blockPacing")
			paceStarted := time.Now()
			err := r.paceLeader(ctx, held, exp.Round)
			trace.Excuse(time.Since(paceStarted)) // the configured block interval
			endPace()
			if err != nil {
				return Block{}, params, err
			}
		}
		if err := ctx.Err(); err != nil {
			return Block{}, params, err
		}
		if r.leaseLost() {
			return Block{}, params, ErrFollower
		}
		params.WithoutTransactions = r.withoutTransactions
		buildStart := time.Now()
		r.pacer.mark(buildStart)
		if boundary && r.log != nil {
			r.log.InfoContext(ctx, "building the first block after a handover",
				slog.Uint64("rootEpoch", held.GetRootEpoch()), slog.Uint64("rootRound", held.GetRootRoundNumber()),
				slog.Uint64("round", exp.Round), slog.String("parentHash", fmt.Sprintf("%x", params.Parent.Hash)))
		}
		r.traceRound(ctx, held, exp.Round, "leader build")
		endBuild := trace.Phase("buildBlock")
		id, err := r.buildFinal(ctx, params, held, ticket)
		endBuild()
		if err != nil {
			return Block{}, params, fmt.Errorf("build: %w", err)
		}
		if r.leaseLost() {
			return Block{}, params, ErrFollower
		}
		endSeal := trace.Phase("sealBlock")
		block, err := r.executor.Seal(ctx, id)
		endSeal()
		r.metrics.recordBuildDuration(ctx, time.Since(buildStart))
		if err != nil {
			return Block{}, params, fmt.Errorf("seal: %w", err)
		}
		if r.journal != nil {
			if len(block.Raw) == 0 {
				err := errors.New("leader candidate has no raw body to retain before publication")
				r.health.updateExecutionRecovery("stopped", err.Error())
				r.metrics.recordRecoveryStop(ctx)
				return Block{}, params, err
			}
			if r.leaseLost() {
				return Block{}, params, ErrFollower
			}
			endRetain := trace.Phase("candidateStore")
			err := r.journal.RetainCandidate(ctx, block, params, true)
			endRetain()
			if err != nil {
				if errors.Is(err, ErrLeaderProposalConflict) {
					return Block{}, params, err
				}
				if errors.Is(err, ErrBlockTooLarge) {
					r.withoutTransactions = true
					return Block{}, params, err
				}
				r.health.updateExecutionRecovery("stopped", err.Error())
				r.metrics.recordRecoveryStop(ctx)
				return Block{}, params, fmt.Errorf("retaining leader candidate before publication: %w", err)
			}
			r.withoutTransactions = false
		}
		if r.disseminator != nil {
			if r.leaseLost() {
				return Block{}, params, ErrFollower
			}
			endPublish := trace.Phase("publishBlock")
			err := underRootPublication(ctx, func(sendCtx context.Context) error { return r.disseminator.Publish(sendCtx, exp.Round, block) })
			endPublish()
			if err != nil {
				return Block{}, params, fmt.Errorf("publishing round %d block: %w", exp.Round, err)
			}
			r.traceRound(ctx, held, exp.Round, "leader publish")
		}
		return block, params, nil
	}

	if r.disseminator == nil {
		return Block{}, params, errors.New("shardnode: not leader this round and no disseminator configured — cannot obtain the leader's block")
	}
	budget := r.awaitTimeout
	if r.awaitGaveUp.answers(held, exp) && budget > redeliveryPoll {
		budget = redeliveryPoll // the same authorization again: the block may have arrived since, but there is nothing new to wait for
	} else if !boundary {
		// A paced leader builds up to the block interval after its previous block, so the wait is extended by what remains of it
		// here (pacing.go). The budget for a leader that is silent is unchanged on top of that.
		budget += r.pacer.remaining(time.Now())
	}
	traceWait := r.log != nil && r.log.Enabled(ctx, slog.LevelDebug)
	awaitCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// Only the wait for the speculative child block is cancelled: a repeat UC replaces the certificate that started it, and is handled next with its own full
	// budget. Nothing is signed or committed by either outcome, and no second HandleCertificate runs.
	waitCtx, cut := context.WithCancelCause(awaitCtx)
	defer cut(nil)
	if watch := r.watchSupersession; watch != nil && budget > redeliveryPoll {
		defer watch(held, func() { cut(errAwaitSuperseded) })()
	}
	waitStart := time.Now()
	endAwait := trace.Phase("awaitBlock")
	defer endAwait()
	var paced time.Duration // what is left of the leader's block interval: the part of the wait that is intended
	if trace != nil {
		paced = r.pacer.remaining(waitStart)
	}
	block, err := r.disseminator.Await(waitCtx, exp.Round, leader)
	trace.Excuse(min(paced, time.Since(waitStart)))
	if traceWait {
		waited := time.Since(waitStart)
		outcome := "block"
		switch {
		case err != nil && errors.Is(context.Cause(waitCtx), errAwaitSuperseded):
			outcome = "superseded"
		case err != nil && errors.Is(context.Cause(waitCtx), context.DeadlineExceeded):
			outcome = "timeout"
		case err != nil:
			outcome = "error"
		}
		// A synchronous log sink must run after both the timed wait and any late-block poll.
		defer func(waitErr error) {
			r.traceRound(ctx, held, exp.Round, "follower wait start",
				slog.String("leader", leader), slog.Time("startedAt", waitStart), slog.Duration("budget", budget))
			r.traceRound(ctx, held, exp.Round, "follower wait end",
				slog.String("leader", leader), slog.String("outcome", outcome), slog.Any("error", waitErr),
				slog.Duration("waited", waited), slog.Duration("budget", budget))
		}(err)
	}
	if err != nil && errors.Is(context.Cause(waitCtx), errAwaitSuperseded) {
		pollCtx, pollCancel := context.WithTimeout(ctx, redeliveryPoll)
		lateBlock, lateErr := r.disseminator.Await(pollCtx, exp.Round, leader) // a block that landed in the same instant is still taken
		pollCancel()
		if lateErr == nil {
			r.pacer.mark(time.Now())
			return lateBlock, params, nil
		}
		err = errAwaitSuperseded
	}
	if err == nil {
		r.pacer.mark(time.Now())
	}
	if err != nil {
		if r.awaitGaveUp == nil || !r.awaitGaveUp.answers(held, exp) {
			r.awaitGaveUp = &attemptedRound{round: exp.Round, partitionRound: held.GetRoundNumber(), rootRound: held.GetRootRoundNumber()}
		}
		return Block{}, params, fmt.Errorf("awaiting round %d block from leader %s: %w (this validator abstains from the round; the next certificate — likely a repeat UC — will start a fresh attempt)", exp.Round, leader, err)
	}
	return block, params, nil
}

// BlockHashOrFallback returns the InputRecord's BlockHash for a non-quiet
// round. Ordinarily that is the executor's own Block.Hash; the fallback to
// StateRoot exists for one specific case — the very first round ever
// certified, whose root-chain PreviousHash is nil (see
// docs/shard-protocol.md §"Genesis is always non-quiet") while an
// Executor's own genesis head has no meaningful "block hash" distinct from
// its state root. Every round after that has a real, executor-assigned
// block hash and this fallback never triggers.
func BlockHashOrFallback(b Block, quiet bool) []byte {
	if quiet {
		return nil
	}
	if len(b.Hash) == 0 {
		return b.StateRoot
	}
	return b.Hash
}

// SealHash extracts UnicitySeal.Hash — see RoundParams.SealHash for why this
// is the field to use for round-derived randomness, and specifically why it
// is not a hash of the certificate as a whole.
func SealHash(uc *types.UnicityCertificate) (Hash, error) {
	if uc == nil || uc.UnicitySeal == nil {
		return nil, fmt.Errorf("shardnode: certificate has no unicity seal")
	}
	return Hash(uc.UnicitySeal.Hash), nil
}

func (r *Round) traceRound(ctx context.Context, uc *types.UnicityCertificate, round uint64, action string, attrs ...slog.Attr) {
	if r.log == nil || !r.log.Enabled(ctx, slog.LevelDebug) {
		return
	}
	fields := []slog.Attr{
		slog.String("nodeID", r.nodeID), slog.String("action", action), slog.Uint64("round", round),
	}
	if uc != nil {
		fields = append(fields, slog.Uint64("shardRound", uc.GetRoundNumber()),
			slog.Uint64("rootRound", uc.GetRootRoundNumber()), slog.Uint64("rootEpoch", uc.GetRootEpoch()))
	}
	r.log.LogAttrs(ctx, slog.LevelDebug, "shard round decision", append(fields, attrs...)...)
}
