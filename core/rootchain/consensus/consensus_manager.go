package consensus

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/observability"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/leader"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/core/steptrace"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/monitoring"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"
	"golang.org/x/sync/errgroup"
)

type (
	RootNet interface {
		Send(ctx context.Context, msg any, receivers ...peer.ID) error
		ReceivedChannel() <-chan any
	}

	// Leader provides interface to different leader selection algorithms
	Leader interface {
		// GetLeaderForRound returns valid leader (node id) for round/view number
		GetLeaderForRound(round uint64) (peer.ID, error)

		// Update - what PaceMaker considers to be the current round at the time QC is processed.
		Update(qc *drctypes.QuorumCert, currentRound uint64, b leader.BlockLoader) error

		UpdateWithTrustBase(trustBase types.RootTrustBase, currentRound uint64) error
	}

	Observability interface {
		Meter(name string, opts ...metric.MeterOption) metric.Meter
		Tracer(name string, options ...trace.TracerOption) trace.Tracer
		Logger() *slog.Logger
		RoundLogger(curRound func() uint64) *slog.Logger
	}

	Orchestration interface {
		NetworkID() types.NetworkID
		ShardConfig(partitionID types.PartitionID, shardID types.ShardID, rootRound uint64) (*types.PartitionDescriptionRecord, error)
		ShardConfigs(rootRound uint64) (map[types.PartitionShardID]*types.PartitionDescriptionRecord, error)
		storage.ConfigHistory
	}

	PersistentStore interface {
		SafetyStorage
		ProposalStorage
		FenceLegacyProposals(epoch uint64) error
		storage.PersistentStore
	}

	certRequest struct {
		ircr IRChangeRequest
		rsc  trace.SpanContext
		gen  uint64 // the consensus context the request was made in (#1086): another context's worker drops it
	}

	ConsensusManager struct {
		// timeoutVerify verifies a timeout message; nil is TimeoutMsg.Verify against the trust base store (a test seam counts the calls)
		timeoutVerify  func(*abdrc.TimeoutMsg) error
		shadow         *certShadow    // shadow certificate counters (UBFT_SHADOW_CERT=1), see cert_shadow.go; nil otherwise
		backoff        *backoffShadow // shadow model of a timeout rebroadcast backoff (UBFT_SHADOW_BACKOFF=1), see backoff_shadow.go; nil otherwise
		msgSeq         uint64         // ordinal of the root network message being handled
		profile        loopProfile    // scaling-run measurement aid, see loop_profile.go
		certCacheStart time.Time      // start of the current verified-certificate cache report period
		// channel via which validator sends "certification requests" to CM
		certReqCh chan certRequest
		// channel via which CM sends "certification request" response to validator
		certResultCh chan *certification.CertificationResponse
		// internal buffer for "certification request" response to allow CM to
		// continue without waiting validator to consume the response
		ucSink          chan []*certification.CertificationResponse
		params          *Parameters
		genesis         storage.GenesisPins
		id              peer.ID
		checkpointEntry [32]byte
		// voting is the checkpoint-voting gate of a checkpoint-started root with signer custody; nil: such a root signs nothing
		voting *votingGate
		// duties derives the gate's duty report in the background, one committed head at a time; nil without custody (or with a test's own)
		duties *dutyDeriver
		// heldBack is what this root owes the current round because its gate was closed when it was asked (loop-owned, checkpoint_duties.go)
		heldBack *silencedRound
		follow   checkpointFollow
		states   stateRequests
		// backfillMu guards the suffix sources, the outcome of the last reconstruction attempt and its retry backoff; the peers are listed
		// anew for each attempt, the outcome is local (it is what the status endpoint reports, never a durable claim), and a failure is retried from the
		// first round it owes on the next install, backing off so an unreachable source costs one attempt per interval.
		backfillMu      sync.Mutex
		backfillSources []SuffixSource        // configured by the operator
		backfillPeers   func() []SuffixSource // the roots to ask at this moment
		backfillErr     string
		backfillTries   int
		backfillNext    time.Time
		// backfillWork is the newest reconstruction the worker has not started, and backfillRunning says the worker is alive: the commit path
		// only hands work over, so no fetch, judgement or staging runs on the consensus loop. backfillCtx is Run's context, the one the worker
		// runs under: a consensus context ends at every in-process epoch switch, and the worker must outlive it (it judges against durable,
		// epoch-keyed state only) but not the process.
		backfillWork    *backfillItem
		backfillCtx     context.Context
		backfillRunning bool
		// backfillActivation replaces the verified history's lookup of an activation a reconstruction crosses into; nil in production. A test
		// sets it (setBackfillActivation) to withhold an activation the follower would otherwise hold.
		backfillActivation func(epoch uint64) (q3format.Entry, bool)
		// dutiesMu guards custodyFacts and custodyProver, the certified EVM proof the checkpoint-started root reconciles its custody duty
		// against and the reader that produces it.
		dutiesMu           sync.Mutex
		custodyFacts       *storage.CustodyFacts
		custodyProver      CustodyProver
		custodyFailedAt    time.Time
		custodyProvenHead  custodyProofPosition
		custodyFailedHead  custodyProofPosition
		custodyRefreshes   uint64 // counts RefreshVRDuties: a proof that was running during one does not start the cooldown
		net                RootNet
		pacemaker          *Pacemaker
		leaderSelector     Leader
		retained           map[types.PartitionShardID]*retainedRequest // the ingress copies of shard requests; owned by the manager loop
		leaderCheckedRound uint64                                      // last round checked by the manager loop
		activity           *leaderActivity
		links              *links                                // which members hear each other, #1828; owned by the manager loop
		unheard            prometheus.Gauge                      // how many members this root does not hear
		trustBase          atomic.Pointer[types.RootTrustBaseV1] // valid in current round
		trustBaseStore     *trustbase.TrustBaseStore
		irReqBuffer        *IrReqBuffer
		safety             *SafetyModule
		storeRef           atomic.Pointer[storage.BlockStore] // the block store, read through blockStore() (#1191)
		replayStore        *storage.BlockStore                // what a state transfer replays into until it replaces the block store; consensus loop only
		orchestration      Orchestration
		irReqVerifier      *IRChangeReqVerifier
		t2Timeouts         *PartitionTimeoutGenerator
		// viewResolver selects the view-aware branch (Q2-C2) for leader admission, timeouts and payload generation. Production
		// leaves it nil: the legacy round-only dispatch stays selected. It is selected again by an in-process epoch switch while the
		// shard-facing node runs, so it is read through resolver().
		viewResolver atomic.Pointer[viewResolverRef]
		// votes need to be buffered when CM will be the next leader (so other nodes
		// will send votes to it) but it hasn't got the proposal yet, so it can't process
		// the votes. voteBuffer maps author id to vote, so we do not buffer same vote
		// multiple times (votes are buffered for single round only)
		voteBuffer map[string]*abdrc.VoteMsg
		// voteVariants holds the same votes with the endorsement the buffered one lacks, or without the one it has (see authorVote)
		voteVariants map[string]*abdrc.VoteMsg
		// the unicity_* metrics (VT-12, docs/operations/monitoring/metrics-catalogue.md); nil-safe
		mon          *monitoring.Registry
		clockOffsets *clockOffsets
		votesMissed  *prometheus.CounterVec
		proposals    prometheus.Counter
		roundTimeout prometheus.Counter
		// requestMissCnt and requestMissBytes show the shards whose requests this root did not get certified as leader (request_misses.go)
		requestMissCnt   *prometheus.CounterVec
		requestMissBytes *prometheus.GaugeVec
		requestMisses    requestMisses
		// handoffRefusedCnt counts the leader rounds that left out a refused handoff record (unicity_root_handoff_refused_total, #1306)
		handoffRefusedCnt *prometheus.CounterVec
		// handoffStallCnt counts the stall phases of an opted-in endorsed handoff (unicity_root_handoff_stall_total)
		handoffStallCnt  *prometheus.CounterVec
		stallNotes       handoffStallNotes
		memberOverride   func() bool // test seam for the committee membership
		lastTimeoutRound uint64      // the round of the last counted local timeout (a round counts once); owned by the manager loop
		missedRun        int         // consecutive rounds this member ended without any vote; owned by the manager loop
		// whether the CM is in recovery mode, trying to get into the same state as other CMs
		recovery         *recoveryState
		frontier         *frontierSampler
		recoveryProfile2 bool
		utbPrevious      func(epoch uint64) (*types.RootTrustBaseV2, error)
		utbStore         *utbstore.Store
		evidence         *rootevidence.Observer
		utbConfig        func(epoch uint64) (votesig.Config, error) // test seam: the authenticated signing configuration the binding consults; nil is the trust base store's
		recoveryHistory  *trusthistorystore.Store
		// stageRecovery, when set (tests), replaces the staged validation of a recovery state
		stageRecovery func(*storage.RecoveryReplay, *drctypes.QuorumCert) error
		lockCerts     []*drctypes.QuorumCert // the certificates in the signing records at the start, highest first (restoreLock)
		// recoveryBeforeSwap, when set (tests), runs after a recovered head is written and before its store replaces the one in memory
		recoveryBeforeSwap atomic.Pointer[func() error]
		// stageEvidence and retainEvidence, when set (tests), replace the fetch of a recovery head's handoff evidence and its promotion
		stageEvidence  func(context.Context, *drctypes.BlockData, *handoffstate.ControlState) storage.StagedEvidence
		retainEvidence func(storage.StagedEvidence) error
		// evidenceMu guards the handoff evidence fetched but not yet retained, by hash (fetchHandoffEvidence), and the per-hash rotation of the
		// first peer asked for it (fetchFromPeers)
		evidenceMu    sync.Mutex
		evidenceCache map[[32]byte][]byte
		evidenceTurns map[[32]byte]uint64
		// evidencePeers, when set (tests), replaces the peers handoff evidence is asked of (witnessPeers)
		evidencePeers func(*drctypes.BlockData) []peer.ID
		// refused is the leader's memory of the handoff records its own executor refused deterministically (#1306); volatile
		refused handoffRefusals
		// handoffTrial, when set (tests), replaces the trial execution of a proposal that orders handoff records
		handoffTrial func(*drctypes.BlockData) error
		// handoffSource, when set (tests), replaces handoffRecordsForRound as the source of the proposal's handoff records
		handoffSource func(round uint64, parentQC *drctypes.QuorumCert) ([][]byte, error)
		// proposalRequestCheck, when set (tests), replaces the verification requestStillValid applies
		proposalRequestCheck func(round uint64, r *drctypes.IRChangeReq) error
		posPrefetching       atomic.Int32
		posQueue             posSubmissions // submitted Retirement and RejectResult controls waiting for a leader
		witnesses            WitnessFetcher // nil: control witnesses are only what the store already holds
		closure              closureCache
		q3                   Q3Authority      // the verified Q3 history, nil when the binary does not know it
		vr                   *vrProposalState // local validator-registry proposal inputs, kept across epoch switches
		vrRecordsForRound    func(round uint64, parent *storage.ExecutedBlock, parentQC *drctypes.QuorumCert) ([][]byte, error)
		v3Planned            atomic.Pointer[V3Candidate]      // the last candidate PlanV3Candidate derived: the exact body the members declared readiness for
		q3Staged             atomic.Pointer[Q3Staged]         // the V3 candidate this validator last derived for its operator
		q3StagedEVM          atomic.Pointer[stagedEVMMembers] // the EVM validators of the successor assignment of the candidate last staged here
		// admitted and proposers answer the root consensus network's gate on received proposals (#1113, proposal_ingress.go)
		admitted       atomic.Pointer[admittedRoots]
		proposers      atomic.Pointer[proposerSet]
		epochAnchor    *drctypes.EpochAnchor
		primaryWitness atomic.Pointer[PrimaryWitnessSource] // the execution client's side of a primary candidate's EVM proof
		primaryCache   primaryCache
		// approvalSink and judgeHook are test seams: where a released parked approval goes, and the intake's proof judgement
		approvalSink func(*abdrc.HandoffApprovalMsg) error
		judgeHook    func(*abdrc.HandoffApprovalMsg) error
		handoffMu    sync.Mutex
		handoffPlans map[[32]byte]*pendingHandoff
		// handoffIntent is the unsigned plan this validator holds for the leader to order a Prepare.
		handoffIntent *heldHandoffIntent
		handoffReady  operatorReadiness
		// handoffIntentGen counts the registrations of an intent (setHandoffIntent): a later cleanup of an intent it judged drops only that registration
		handoffIntentGen uint64
		handoffAborts    map[handoffAbortKey]*pendingHandoffAbort
		// autoRecoveryAfter is the generation's T_ack (0: off) and autoRecovery the policy's own small state (vr_auto_recovery.go)
		autoRecoveryAfter uint64
		autoRecovery      autoRecoveryState
		// test seams: the poll period (0: autoRecoveryPoll) and a hook between deriving an automatic plan and installing it
		autoRecoveryEvery         time.Duration
		autoRecoveryBeforeInstall func()

		// the in-process epoch switch (#1086, epoch_switch.go): the process's switch, the barrier (held by a switch from Switching until
		// the successor is published; the operator entry points hold its read side), the context generation, the published switch state,
		// and two loop-owned fields: the committed root last evaluated as a trigger and the messages of the next epoch parked for it
		switcher           EpochSwitch
		ctxMu              sync.RWMutex
		ctxGen             atomic.Uint64
		switchCtx          atomic.Pointer[switchContext]
		signingRefusal     func(epoch uint64) error
		resume             atomic.Pointer[resumeCheck]
		workerRunning      atomic.Bool
		switchCheckedRound uint64
		// step is the trace of the step of the loop (or of an epoch switch) now running, nil outside one; arrived is when the message being
		// handled has waited in the queue, handover the times of the handover out of the installed epoch and sends the proposals still being sent. Only read
		// to log the time of slow steps (step_trace.go, handover_marks.go).
		step     *steptrace.Trace
		waited   time.Duration
		handover handoverMarks
		sends    proposalSends
		future   futureMessages
		// residence and deferred are the HandoffView live-vote residence rule of a VR chain (vr_residence.go); deferredReady wakes the loop
		// when a deferred vote's wait ends.
		residence       *vrResidence
		deferred        *deferredVote
		deferredReady   chan struct{}
		switchDeclined  atomic.Pointer[switchDecline]
		origins         MessageOrigins // the network's authenticated senders, tracked while the manager may switch epoch in process
		acq             acquisition    // loop-owned: an activation this root fetches from a root peer (acquire.go, PR 2)
		switchPublished func()         // test seam: runs after a switch published its successor, before the successor's worker starts
		rules           vrrules.Set    // the rules this binary supports; nil is vrrules.Known() (test seam, VT-07a)
		upgrades        upgradeWatch   // the unsupported scheduled rules last seen in the committed schedule (warning and gauge)

		log    *slog.Logger
		tracer trace.Tracer

		leaderCnt     metric.Int64Counter
		execMsgCnt    metric.Int64Counter
		execMsgDur    metric.Float64Histogram
		voteCnt       metric.Int64Counter
		withheldCerts metric.Int64Counter // shard certificates held back, see late_certificates.go
		proposedCR    metric.Int64Counter
		qcSize        metric.Int64Counter
		qcVoters      metric.Int64Counter
		susVotes      metric.Int64Counter
		recoveryReq   metric.Int64Counter
		// frontierFault counts the latch of the frontier fault (once per process)
		frontierFault metric.Int64Counter
		addBlockDur   metric.Float64Histogram
	}
)

// ErrScheduledTrustBase refuses a root without the handoff profile that has the trust base of a later epoch: only a committed handoff changes
// the root committee.
var ErrScheduledTrustBase = errors.New("a root committee change needs the handoff profile")

// networkParameters replaces the round length of params by the one of the network's pace, if it has one. T2 is counted in rounds of this length,
// so it must not come from a node's own settings. The second value is the least duration of a round in which a shard request waits. It holds for
// the ordinary rounds of a root that keeps the network's pace. There are two exceptions: --target-block-interval replaces the pace of one root
// for tests, and a certificate that follows from a timeout starts the next round at once, as DiemBFT requires.
//
// These are the genesis values. A timing record replaces them: requests and timeouts are judged by the record in the parent of their block
// (storage.ShardInfo.T2), and each round takes its lengths from the block it extends (roundLengths).
func networkParameters(params Parameters, orchestration Orchestration) (*Parameters, time.Duration, error) {
	pace, err := storage.PaceAt(orchestration, nil)
	if err != nil || pace.RootRound == 0 {
		return &params, 0, err
	}
	if err := ValidateRootRoundLength(pace.RootRound, params.LocalTimeout); err != nil {
		return nil, 0, err
	}
	if pace.BlockInterval != 0 {
		if err := pace.Check(); err != nil {
			return nil, 0, fmt.Errorf("genesis configuration: %w", err)
		}
	}
	params.BlockRate = 2 * pace.RootRound
	return &params, pace.EarlyEnd, nil
}

// roundLengths gives the pacemaker the lengths of the round that starts, zero while the genesis values hold. The round's proposal extends the block
// of the highest certificate, or the epoch anchor before there is one, and the record in the state of that block applies. A round length is no
// validity rule: a root that doesn't have the block yet keeps the lengths of its last round.
func (x *ConsensusManager) roundLengths() (length, short time.Duration) {
	store := x.pacingStore()
	parent := store.GetHighQc().GetRound()
	if parent == 0 && x.epochAnchor != nil {
		parent = x.epochAnchor.Slot
	}
	pace, ok := store.TimingAfter(parent)
	if !ok {
		return 0, 0
	}
	return pace.RootRound, pace.EarlyEnd
}

// pacingStore holds the certificate that starts the round. A state transfer advances the rounds before it replaces the block store.
func (x *ConsensusManager) pacingStore() *storage.BlockStore {
	if x.replayStore != nil {
		return x.replayStore
	}
	return x.blockStore()
}

// NewConsensusManager creates new "Atomic Broadcast" protocol based distributed consensus manager
func NewConsensusManager(
	nodeID peer.ID,
	trustBaseStore *trustbase.TrustBaseStore,
	orchestration Orchestration,
	net RootNet,
	signer abcrypto.Signer,
	rcDB PersistentStore,
	observe Observability,
	genesis storage.GenesisPins,
	opts ...Option,
) (*ConsensusManager, error) {
	// Sanity checks
	if net == nil {
		return nil, errors.New("network is nil")
	}
	if trustBaseStore == nil {
		return nil, errors.New("trust base store is nil")
	}
	// load options
	optional, err := LoadConf(opts)
	if err != nil {
		return nil, fmt.Errorf("loading optional configuration: %w", err)
	}
	if optional.RecoveryProfile2 && optional.RecoveryHistory == nil {
		return nil, errors.New("profile 2 recovery requires verified trust history")
	}
	// a store an older binary replayed into or started from a checkpoint is refused before anything reads it: nothing migrates it
	if format, ok := rcDB.(interface{ CheckReplayFormat() error }); ok {
		if err := format.CheckReplayFormat(); err != nil {
			return nil, err
		}
	}
	var checkpointEntry [32]byte
	if marked, ok := rcDB.(interface{ CheckpointFollowerEntry() ([32]byte, error) }); ok {
		checkpointEntry, err = marked.CheckpointFollowerEntry()
		if err != nil {
			return nil, fmt.Errorf("read checkpoint follower marker: %w", err)
		}
	}
	var transferredTo [32]byte
	if marked, ok := rcDB.(interface{ SignerTransferred() ([32]byte, error) }); ok {
		if transferredTo, err = marked.SignerTransferred(); err != nil {
			return nil, fmt.Errorf("read signer transfer marker: %w", err)
		}
	}
	if checkpointEntry != ([32]byte{}) {
		if err := checkpointSigningConfig(signer, optional); err != nil {
			return nil, err
		}
		if optional.Custody != nil && transferredTo != ([32]byte{}) {
			return nil, storage.ErrSignerTransferred
		}
		signer = checkpointFollowerSigner{}
	} else if optional.Custody != nil {
		return nil, errors.New("signer custody is for a checkpoint-started root")
	} else if signer == nil {
		return nil, errors.New("root consensus signer is required")
	} else if transferredTo != ([32]byte{}) {
		// the signing state left this store: the key signs from the journal it was transferred into, never from here
		return nil, storage.ErrSignerTransferred
	}

	if optional.TargetBlockIntervalSet {
		if err := ValidateTargetBlockInterval(optional.TargetBlockInterval, optional.Params.LocalTimeout); err != nil {
			return nil, err
		}
	}
	// before anything reads or writes the database: every start, also one that installs or recovers an epoch, comes through here
	if err := bindSigningRule(rcDB, trustBaseStore, optional.Q3); err != nil {
		return nil, err
	}

	cParams, shortRoundLen, err := networkParameters(*optional.Params, orchestration)
	if err != nil {
		return nil, err
	}
	minRoundLen := cParams.BlockRate / 2
	if optional.TargetBlockIntervalSet {
		minRoundLen, shortRoundLen = optional.TargetBlockInterval, 0
	}
	pm, err := NewPacemaker(minRoundLen, cParams.LocalTimeout, observe)
	if err != nil {
		return nil, fmt.Errorf("creating Pacemaker: %w", err)
	}
	pm.shortRoundLen = shortRoundLen
	log := observe.RoundLogger(pm.GetCurrentRound)

	// The EVM shard's configuration is derived from committed handoff history.
	// Reconcile it before the block tree rebuilds trust bases, before the frontier
	// service starts and before this node can vote.
	if cParams.NetworkProfileVersion == storage.ProfileHandoff {
		if profileOrchestration, ok := orchestration.(interface{ EnableHandoffProfile() }); ok {
			profileOrchestration.EnableHandoffProfile()
		}
		if err := reconcileAssignmentHistory(rcDB, trustBaseStore, orchestration); err != nil {
			return nil, fmt.Errorf("reconciling committed EVM assignment history: %w", err)
		}
	}

	store := rcDB
	var frontier *frontierSampler
	if optional.FrontierSampler != nil {
		reader, ok := rcDB.(frontierSafetyReader)
		if !ok {
			return nil, errors.New("frontier sampler requires checked safety reader")
		}
		samplerConfig := *optional.FrontierSampler
		if samplerConfig.TrustBase != nil {
			// the covering QCs are in the wire form the sampled epoch signs with; an epoch not in the store keeps the legacy default
			if signing, serr := trustBaseStore.SigningConfig(samplerConfig.TrustBase.Epoch); serr == nil {
				samplerConfig.Signing = signing
			}
		}
		frontier, err = newFrontierSampler(samplerConfig, reader)
		if err != nil {
			return nil, err
		}
		store = &frontierPersistentStore{PersistentStore: rcDB, sampler: frontier, reader: reader}
	}
	if optional.FrontierSigning {
		if frontier == nil {
			return nil, errors.New("frontier signing requires frontier sampler")
		}
		if err := frontier.enableSigning(nodeID.String(), signer); err != nil {
			return nil, err
		}
	}

	if cParams.NetworkProfileVersion == storage.ProfileHandoff {
		if profileOrchestration, ok := orchestration.(interface{ EnableHandoffProfile() }); ok {
			profileOrchestration.EnableHandoffProfile()
		}
	}
	// init storage
	bStore, err := storage.New(cParams.HashAlgorithm, store, orchestration, log, genesis, cParams.NetworkProfileVersion)
	if err != nil {
		return nil, fmt.Errorf("consensus block storage init failed: %w", err)
	}
	// Pin the genesis QC, so that the only round-1 QC a verifier accepts without signatures is this node's own: the QC of the genesis block the
	// store still holds (its Qc: the CommitQc is replaced when the block is committed, so after QC2 it is a round-2 certificate), else the one the software builds for an empty store (a store that has moved past round 1 no longer holds the block).
	genesisQC := (*drctypes.QuorumCert)(nil)
	if b, err := bStore.Block(drctypes.GenesisRootRound); err == nil && b.Qc != nil {
		genesisQC = b.Qc
	} else {
		genesisBlock, err := storage.NewGenesisBlock(orchestration.NetworkID(), crypto.SHA256, genesis, cParams.NetworkProfileVersion)
		if err != nil {
			return nil, fmt.Errorf("deriving the genesis QC: %w", err)
		}
		genesisQC = genesisBlock.CommitQc
	}
	pin, err := drctypes.GenesisPinOf(genesisQC)
	if err != nil {
		return nil, fmt.Errorf("pinning the genesis QC: %w", err)
	}
	trustBaseStore.SetGenesisPin(pin)
	reqVerifier, err := NewIRChangeReqVerifier(cParams, bStore)
	if err != nil {
		return nil, fmt.Errorf("block verifier construct error: %w", err)
	}
	t2TimeoutGen, err := NewT2TimeoutGenerator(cParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create T2 timeout generator: %w", err)
	}
	trustBase, err := trustBaseStore.LoadFirst()
	if err != nil {
		return nil, err
	}
	if cParams.NetworkProfileVersion != storage.ProfileHandoff {
		last, err := trustBaseStore.LoadLast()
		if err != nil {
			return nil, err
		}
		if last.Epoch != trustBase.Epoch {
			return nil, fmt.Errorf("%w: trust bases of epochs %d to %d", ErrScheduledTrustBase, trustBase.Epoch, last.Epoch)
		}
	}
	var installedAnchor *drctypes.EpochAnchor
	if cParams.NetworkProfileVersion == storage.ProfileHandoff {
		if durable, ok := store.(epochAnchorSafetyStore); ok {
			installedAnchor, err = durable.ReadEpochAnchorSafety()
			if err != nil {
				return nil, fmt.Errorf("read durable epoch anchor: %w", err)
			}
		}
		if rootAnchor := bStore.RootAnchor(); rootAnchor != nil &&
			(installedAnchor == nil || !bytes.Equal(rootAnchor.GenesisID, installedAnchor.GenesisID)) {
			return nil, errors.New("root anchor has no matching durable safety state")
		}
		if installedAnchor != nil {
			if !optional.RecoveryProfile2 || optional.RecoveryHistory == nil {
				return nil, fmt.Errorf("installed epoch anchor requires profile 2 recovery: %w", abdrc.ErrRecoveryEpoch)
			}
			if bStore.RootEpoch() != installedAnchor.Epoch {
				return nil, errors.New("root epoch differs from installed anchor")
			}
			trustBase, err = trustBaseStore.GetByEpoch(installedAnchor.Epoch)
			if err != nil {
				return nil, fmt.Errorf("successor trust base unavailable: %w", err)
			}
		}
	}
	if cParams.NetworkProfileVersion == storage.ProfileHandoff {
		if err := configureHandoffAuthorities(bStore, trustBase, installedAnchor, optional.Q3, optional.RecoveryHistory); err != nil {
			return nil, err
		}
	}
	if _, err := store.ReadProposalRecord(); errors.Is(err, storage.ErrLegacyProposalStore) {
		// A root signs only in its installed epoch.
		if err := store.FenceLegacyProposals(trustBase.Epoch); err != nil {
			return nil, fmt.Errorf("fencing legacy proposal slots: %w", err)
		}
		log.Warn("legacy proposal signing fenced until a successor epoch", "epoch", trustBase.Epoch)
	} else if err != nil {
		return nil, fmt.Errorf("reading durable proposal record: %w", err)
	}
	// The lookup reads the manager's CURRENT block store: recovery replaces x.blockStore(), and a store captured here would go stale.
	// The manager is assigned below, before anything can sign.
	var manager *ConsensusManager
	safetyOptions := []SafetyOption{
		WithParentTimestamp(func(round uint64) (uint64, error) {
			b, err := manager.blockStore().Block(round)
			if err != nil {
				return 0, err
			}
			return b.BlockData.Timestamp, nil
		}),
		WithDomainBoundSigning(trustBaseStore, func(round uint64) (CommittedBlockInfo, error) {
			b, err := manager.blockStore().Block(round)
			if err != nil {
				return CommittedBlockInfo{}, err
			}
			return CommittedBlockInfo{Epoch: b.BlockData.Epoch, RootHash: b.RootHash, Timestamp: b.BlockData.Timestamp}, nil
		})}
	if optional.UTBStore != nil && optional.UTBPrevious == nil {
		optional.UTBPrevious = optional.UTBStore.Entry
	}
	if optional.UTBPrevious != nil {
		// the successor entry of a committing vote comes from the manager's CURRENT block store, like the executed block above
		safetyOptions = append(safetyOptions, WithUTB(func(committed *drctypes.RoundInfo, epoch uint64) ([]byte, error) {
			return UTBSuccessor{State: manager.blockStore(), Previous: optional.UTBPrevious, Profile: manager.utbProfile}.Entry(committed, epoch)
		}), WithUTBFinal(func(block *drctypes.BlockData) ([]byte, error) {
			return UTBSuccessor{State: manager.blockStore(), Previous: optional.UTBPrevious, Profile: manager.utbProfile}.FinalEntry(block)
		}))
		bStore.SetUTBBinding(utbBindingFor(trustBaseStore.SigningConfig, bStore, optional.UTBPrevious,
			func() (checkpoint.Profile, error) { return manager.utbProfile() })) // manager is set once constructed
		bStore.SetUTBRetention(timedUTBRetention(func() *ConsensusManager { return manager },
			utbRetentionFor(trustBaseStore.SigningConfig, trustBaseStore, bStore, optional.UTBStore, log)))
	}
	// the in-process epoch switch's fence is in front of every signature (#1086); without a switch it never refuses
	safetyOptions = append(safetyOptions, WithSigningFence(func(epoch uint64) error { return manager.signingFence(epoch) }))
	if optional.Q3 != nil {
		safetyOptions = append(safetyOptions, WithActivationGate(optional.Q3))
		// a Q3 deployment's committee is the authenticated trust base of the epoch: a node it does not name (a joiner before its activation, a
		// validator after its removal) is a follower and signs nothing
		safetyOptions = append(safetyOptions, WithMembership(committeeMembership{store: trustBaseStore, id: nodeID.String()}))
	}
	var safetyStore SafetyStorage = store
	var voting *votingGate
	var duties *dutyDeriver
	if optional.Custody != nil {
		var custody CheckpointCustody
		custody, duties = custodyOf(optional.Custody, func() *ConsensusManager { return manager })
		voting, signer, safetyStore, err = checkpointCustodyOf(custody, nodeID.String(), trustBase.GetNetworkID(), store, trustBaseStore,
			optional.UTBStore, func() uint64 { return manager.InstalledRootEpoch() }, func() (uint64, uint64) { return manager.blockStore().CommittedPosition() },
			func() *drctypes.QuorumCert { return manager.blockStore().GetHighQc() })
		if err != nil {
			return nil, err
		}
		safetyOptions = append(safetyOptions, withVotingGate(voting))
	}
	safetyModule, err := NewSafetyModule(trustBase.GetNetworkID(), nodeID.String(), signer, safetyStore, safetyOptions...)
	if err != nil {
		return nil, err
	}

	// we're limited to window size and exclude size 1 as our block loader (block store) doesn't
	// keep history, ie we can't load blocks older than previous block.
	ls, err := leader.NewReputationBased(1, 1, trustBaseStore)
	if err != nil {
		return nil, fmt.Errorf("failed to create consensus leader selector: %w", err)
	}
	var chosenLeader Leader = ls
	if installedAnchor != nil {
		chosenLeader, err = newEpochLeader(trustBaseStore, installedAnchor.Epoch, installedAnchor.Slot+1, trustBase.RootNodes,
			func() (Leader, error) { return newBootstrapLeader(ls, installedAnchor.Slot+1, trustBase.RootNodes) },
			func() (Leader, error) {
				return reputationLeader(cParams.NetworkProfileVersion, installedAnchor, trustBase, trustBaseStore, func() leaderHeads { return manager.blockStore() })
			})
	} else if cParams.NetworkProfileVersion == storage.ProfileHandoff {
		// the genesis epoch: its schedule starts at the genesis round, whatever start the trust base records
		qualityEnabled, qerr := storage.QualityGenesisEnabled(orchestration)
		if qerr != nil {
			return nil, qerr
		}
		if qualityEnabled {
			if err := storage.ValidateQualityGenesis(orchestration, trustLeaderInputs{store: trustBaseStore}); err != nil {
				return nil, err
			}
			genesisBlock, gerr := storage.NewGenesisBlock(orchestration.NetworkID(), crypto.SHA256, genesis, cParams.NetworkProfileVersion)
			if gerr != nil {
				return nil, gerr
			}
			// The initial epoch's scheduler is seeded by the authenticated
			// genesis root. Its first ordinary round follows genesis.
			initial := &drctypes.EpochAnchor{GenesisID: genesisBlock.RootHash, Epoch: trustBase.GetEpoch(), Slot: drctypes.GenesisRootRound}
			chosenLeader, err = newEpochLeader(trustBaseStore, initial.Epoch, initial.Slot+1, trustBase.RootNodes,
				func() (Leader, error) { return nil, ErrLeaderPolicy },
				func() (Leader, error) {
					return reputationLeader(cParams.NetworkProfileVersion, initial, trustBase, trustBaseStore, func() leaderHeads { return manager.blockStore() })
				})
		} else {
			chosenLeader, err = newEpochLeader(trustBaseStore, trustBase.GetEpoch(), max(trustBase.GetEpochStart(), 1), trustBase.RootNodes,
				func() (Leader, error) { return ls, nil },
				func() (Leader, error) {
					return reputationLeader(cParams.NetworkProfileVersion, nil, trustBase, trustBaseStore, nil)
				})
		}
	}
	if err != nil {
		return nil, err
	}

	bStore.SetLeaderInputs(trustLeaderInputs{store: trustBaseStore, quality: &qualityScheduleCache{}})
	if err := bStore.ValidateQualityReplay(); err != nil {
		return nil, err
	}
	consensusManager := &ConsensusManager{
		certReqCh:        make(chan certRequest),
		certResultCh:     make(chan *certification.CertificationResponse),
		ucSink:           make(chan []*certification.CertificationResponse, 1),
		deferredReady:    make(chan struct{}, 1),
		params:           cParams,
		genesis:          genesis.Clone(),
		id:               nodeID,
		checkpointEntry:  checkpointEntry,
		voting:           voting,
		duties:           duties,
		net:              net,
		pacemaker:        pm,
		leaderSelector:   chosenLeader,
		trustBaseStore:   trustBaseStore,
		irReqBuffer:      NewIrReqBuffer(log, cParams.NetworkProfileVersion),
		safety:           safetyModule,
		orchestration:    orchestration,
		irReqVerifier:    reqVerifier,
		t2Timeouts:       t2TimeoutGen,
		voteBuffer:       make(map[string]*abdrc.VoteMsg),
		recovery:         &recoveryState{},
		frontier:         frontier,
		recoveryProfile2: optional.RecoveryProfile2,
		utbPrevious:      optional.UTBPrevious,
		utbStore:         optional.UTBStore,
		evidence:         optional.Evidence,
		recoveryHistory:  optional.RecoveryHistory,
		witnesses:        optional.Witnesses,
		q3:               optional.Q3,
		switcher:         optional.EpochSwitch,
		signingRefusal:   optional.SigningRefusal,
		epochAnchor:      installedAnchor,
		log:              log,
		tracer:           observe.Tracer("cm.distributed"),
	}
	consensusManager.autoRecoveryAfter = optional.VRAutoRecoveryAfter
	if p, ok := observe.(interface{ PrometheusRegisterer() prometheus.Registerer }); ok {
		consensusManager.mon = monitoring.New(p.PrometheusRegisterer())
	}

	bStore.SetLockRound(safetyModule.storage.GetHighestQcRound)
	consensusManager.storeRef.Store(bStore)
	if voting != nil {
		// a key in signer custody signs its handoff statements and readiness through the gate, not the safety module: the same signing fence
		// (a durable conflict, a temporary hold) stands in front of them (#1611)
		voting.refuse = consensusManager.refuseSignature
	}
	// Probably not the correct trust base, but we start with it and update as we discover current round
	consensusManager.trustBase.Store(trustBase)
	// what a manager that may switch epoch in process keeps of the next epoch's unverified messages is accounted to their authenticated
	// senders (#1086 review), and a state is an answer only from the root that was asked; the loop takes every received message's origin
	if origins, ok := net.(MessageOrigins); ok {
		origins.TrackOrigins()
		consensusManager.origins = origins
	}

	// a root consensus network admits proposals only from the roots this manager names, and keeps part of its proposal budget for the
	// leaders of the current and the next round (#1113)
	if gated, ok := net.(interface {
		SetRootConsensusGate(network.RootConsensusGate)
	}); ok {
		gated.SetRootConsensusGate(consensusManager)
	}

	if !optional.TargetBlockIntervalSet {
		pm.roundLengths = consensusManager.roundLengths
	}
	if err := consensusManager.initMetrics(observe); err != nil {
		return nil, fmt.Errorf("initializing metrics: %w", err)
	}
	if frontier != nil {
		frontier.onFirstFault = consensusManager.frontierFaultLatched
	}
	manager = consensusManager
	return consensusManager, nil
}

func (x *ConsensusManager) initMetrics(observe Observability) (err error) {
	m := observe.Meter("cm.distributed")

	if err = x.registerUpgradeMetric(m); err != nil {
		return fmt.Errorf("creating the upgrade-required gauge: %w", err)
	}
	_, err = m.Int64ObservableCounter("round", metric.WithDescription("current round"),
		metric.WithInt64Callback(func(ctx context.Context, io metric.Int64Observer) error {
			io.Observe(int64(x.pacemaker.GetCurrentRound())) /* #nosec G115 its unlikely that value of current round exceeds int64 max value */
			return nil
		}))
	if err != nil {
		return fmt.Errorf("creating counter for round number: %w", err)
	}

	x.leaderCnt, err = m.Int64Counter("round.leader", metric.WithDescription("Number of times node has been round leader"))
	if err != nil {
		return fmt.Errorf("creating counter for leader count: %w", err)
	}
	x.voteCnt, err = m.Int64Counter("count.vote", metric.WithDescription("Number of times node has voted (might be more than once per round for a different reason, ie proposal and timeout)"))
	if err != nil {
		return fmt.Errorf("creating vote counter: %w", err)
	}
	x.susVotes, err = m.Int64Counter("sus.vote", metric.WithDescription(`Number of "suspicious" votes node has seen (ie stale votes, votes before proposal, etc)`))
	if err != nil {
		return fmt.Errorf("creating suspicious vote counter: %w", err)
	}

	x.proposedCR, err = m.Int64Counter("count.proposed.cr", metric.WithDescription("Number of Change Requests included into proposal by the round leader"))
	if err != nil {
		return fmt.Errorf("creating counter for proposal change requests count: %w", err)
	}

	x.execMsgCnt, err = m.Int64Counter("exec.msg.count", metric.WithDescription("Number of messages processed by the consensus manager"))
	if err != nil {
		return fmt.Errorf("creating counter for processed messages: %w", err)
	}
	x.execMsgDur, err = m.Float64Histogram("exec.msg.time",
		metric.WithDescription("How long it took to process message"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(100e-6, 200e-6, 400e-6, 800e-6, 0.0016, 0.01, 0.05, 0.1))
	if err != nil {
		return fmt.Errorf("creating histogram for processed messages: %w", err)
	}

	x.addBlockDur, err = m.Float64Histogram("add.block.time",
		metric.WithDescription("How long it took to add block from proposal"),
		metric.WithUnit("s"),
		metric.WithExplicitBucketBoundaries(0.001, 0.002, 0.004, 0.008, 0.016, 0.032, 0.064, 0.128))
	if err != nil {
		return fmt.Errorf("creating histogram for adding block: %w", err)
	}

	x.qcSize, err = m.Int64Counter("qc.vote.count", metric.WithDescription("Number of votes in the quorum certificate"))
	if err != nil {
		return fmt.Errorf("creating counter for votes in QC: %w", err)
	}
	x.qcVoters, err = m.Int64Counter("qc.participated", metric.WithDescription("Number of times node participated in the QC (vote was included)"))
	if err != nil {
		return fmt.Errorf("creating counter for votes by node included into QC: %w", err)
	}

	x.recoveryReq, err = m.Int64Counter("recovery", metric.WithDescription("Number of state-request batches sent during recovery"))
	if err != nil {
		return fmt.Errorf("creating counter for recovery attempts: %w", err)
	}

	x.frontierFault, err = m.Int64Counter("frontier.fault", metric.WithDescription("Latched frontier faults: 1 once the root refuses frontier replies until it restarts"))
	if err != nil {
		return fmt.Errorf("creating counter for frontier faults: %w", err)
	}

	x.withheldCerts, err = m.Int64Counter("shard.certificate.withheld", metric.WithDescription("Shard certificates not sent because their seal is at or after the start of the next root epoch"))
	if err != nil {
		return fmt.Errorf("creating counter for withheld shard certificates: %w", err)
	}

	x.initUnicityMetrics()
	if x.pacemaker != nil {
		x.pacemaker.roundEnded = x.roundEnded
	}
	return nil
}

// frontierFaultLatched reports the first latch of the frontier fault: from now on the root refuses frontier and signed-frontier requests until it
// restarts, so the reason is logged once, at WARN, and counted.
func (x *ConsensusManager) frontierFaultLatched(reason error) {
	x.log.Warn("frontier fault latched: frontier replies are refused until restart", logger.Error(reason))
	if x.frontierFault != nil {
		x.frontierFault.Add(context.Background(), 1)
	}
}

func (x *ConsensusManager) RequestCertification(ctx context.Context, cr IRChangeRequest) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.RequestCertification")
	defer span.End()

	// admitted in one published context, whose generation it carries: a request made during an in-process epoch switch waits for the
	// successor's, and one admitted before it is dropped by the successor's worker, as a restart loses it (#1086). The barrier's read
	// side is not held while the request waits for the worker.
	var gen uint64
	if err := x.shardFacing(ctx, func() error {
		gen = x.contextGen()
		if x.recovery.InRecovery() {
			return fmt.Errorf("node is in recovery: %s", x.recovery)
		}
		return nil
	}); err != nil {
		return err
	}

	select {
	case <-ctx.Done():
		return ctx.Err()
	case x.certReqCh <- certRequest{ircr: cr, rsc: trace.SpanContextFromContext(ctx), gen: gen}:
	}
	return nil
}

func (x *ConsensusManager) CertificationResult() <-chan *certification.CertificationResponse {
	return x.certResultCh
}

func (x *ConsensusManager) Run(ctx context.Context) error {
	if x.frontier != nil {
		if !x.frontier.runState.CompareAndSwap(0, 1) {
			return errors.New("frontier sampler permits only one Run owner")
		}
		defer func() {
			x.frontier.eligible.Store(false)
			x.frontier.runState.Store(2)
			x.frontier.stopOnce.Do(func() { close(x.frontier.stopped) })
		}()
	}
	// a store whose checkpoint import did not finish installed its anchors as the archive's history, which only the finished import vouches
	// for: it never runs, so it cannot pass off what it skipped as history it does not owe
	if pending, ok := x.blockStore().GetDB().(interface {
		CheckpointImportPending() (uint64, bool, error)
	}); ok {
		if through, unfinished, err := pending.CheckpointImportPending(); err != nil {
			return err
		} else if unfinished {
			return fmt.Errorf("%w (through epoch %d)", storage.ErrCheckpointImportUnfinished, through)
		}
	}
	if err := x.custodySelfCheck(); err != nil {
		return err
	}
	x.backfillMu.Lock()
	x.backfillCtx = ctx // the reconstruction worker lives as long as Run, across every in-process epoch switch
	x.backfillMu.Unlock()
	if err := x.checkVRStartup(); err != nil {
		return err
	}
	// the activation schedule's fence: never run an epoch whose committed schedule needs a rule this binary lacks (VT-07a)
	if err := x.upgradeFence(x.InstalledRootEpoch()); err != nil {
		return err
	}
	// the bridge-receipt rule's genesis binding (ristik/bft-core#1355): never vote on a history that does not carry the pinned activation
	if err := x.checkBridgeReceiptBinding(); err != nil {
		return err
	}
	// A committed activation that this root switches into in process (#1086) ends the worker; the successor's worker is started by the
	// same code, from the durable state the install left. Any failure of the switch ends Run: the process exits to its recovery.
	started := false
	defer func() {
		x.closure.clear()
		x.closure.workers.Wait()
	}()
	for {
		sw, err := x.runWorker(ctx, started)
		if sw == nil {
			x.log.InfoContext(ctx, "exited distributed consensus manager main loop", logger.Error(err))
			return err
		}
		if err != nil { // the worker did not stop cleanly at the barrier (the process is stopping)
			x.faultSwitch(sw, err)
			return err
		}
		if err := x.switchEpoch(ctx, sw); err != nil {
			return err
		}
		started = true // the switch started the successor's context before it published it
		if x.switchPublished != nil {
			x.switchPublished()
		}
	}
}

// runWorker runs one consensus context: the start-up of the pacemaker and leader (unless started: an in-process switch started it before
// publishing it), the loop and the certificate sender. It returns the switch the loop raised the barrier for, once both have stopped, or
// the error that ended them.
func (x *ConsensusManager) runWorker(ctx context.Context, started bool) (*errEpochSwitch, error) {
	x.workerRunning.Store(true)
	defer x.workerRunning.Store(false)
	g, ctx := errgroup.WithContext(ctx)
	drain := make(chan struct{})
	var sw *errEpochSwitch

	g.Go(func() error {
		defer x.pacemaker.Stop()
		err := x.startAndLoop(ctx, started)
		if errors.As(err, &sw) {
			close(drain) // the sender delivers what it holds and returns; the group's context stays up meanwhile
			return nil
		}
		return err
	})

	g.Go(func() error { return x.sendCertificatesUntil(ctx, drain) })
	g.Go(func() error { x.runAutoRecoveryUntil(ctx, drain); return nil })

	err := g.Wait()
	return sw, err
}

// startAndLoop is the start of a consensus context, exactly as at a process start (startContext, unless started), then its first actions
// (beginContext) and the loop.
func (x *ConsensusManager) startAndLoop(ctx context.Context, started bool) error {
	if !started {
		if err := x.restoreLock(ctx); err != nil {
			return err
		}
		if err := x.startContext(ctx); err != nil {
			return err
		}
	}
	x.beginContext(ctx)
	// Forward any retained requests before the first network or timer event.
	x.forwardOnRoundEntry(ctx)
	return x.loop(ctx)
}

// startContext restores the context's pacemaker, trust base and leader from durable state, as at a process start: the recovered vote and
// TC, and the round after max(high QC, anchor slot). It signs and sends nothing. An in-process switch runs it while still fenced, before
// the successor is published (#1086).
func (x *ConsensusManager) startContext(ctx context.Context) error {
	vote, err := x.blockStore().ReadLastVote()
	if err != nil {
		return fmt.Errorf("last vote read failed: %w", err)
	}
	hQc := x.blockStore().GetHighQc()
	lastTC, err := x.blockStore().GetLastTC()
	if err != nil {
		return fmt.Errorf("failed to read last TC from block store: %w", err)
	}
	highRound := hQc.GetRound()
	if x.epochAnchor != nil {
		if hQc != nil && hQc.VoteInfo.Epoch != x.epochAnchor.Epoch {
			return errors.New("old QC cannot start successor pacemaker")
		}
		if lastTC != nil && (lastTC.Timeout == nil || lastTC.Timeout.Epoch != x.epochAnchor.Epoch) {
			return errors.New("old TC cannot start successor pacemaker")
		}
		highRound = max(highRound, x.epochAnchor.Slot)
	}
	// The root starts in the round it signed in last, as far as its signing records hold the certificate that led there. In an earlier round its
	// marks would let it sign nothing, and the others may need its signature to leave that round.
	if len(x.lockCerts) > 0 { // the block of this one can be missing
		highRound = max(highRound, x.lockCerts[0].GetRound())
	}
	if tc := x.signedRoundTC(ctx, max(highRound, lastTC.GetRound())); tc != nil {
		if err := x.blockStore().ProcessTc(tc); err != nil {
			return fmt.Errorf("restoring the last timeout certificate: %w", err)
		}
		lastTC = tc
	}
	logRecoveredVote(ctx, x.log, vote)
	x.pacemaker.Reset(ctx, highRound, lastTC, vote)
	x.resetLeaderActivity()

	err = x.leaderSelector.UpdateWithTrustBase(x.trustBase.Load(), x.pacemaker.GetCurrentRound())
	if err != nil {
		return fmt.Errorf("failed to update leader from trust base: %w", err)
	}

	leader, err := x.proposalLeader(x.pacemaker.GetCurrentRound(), x.blockStore().GetHighQc())
	if err != nil {
		// start CM even if leader selection failed
		x.log.WarnContext(ctx, "Failed to select leader when starting consensus manager", logger.Error(err))
	}
	x.log.InfoContext(ctx, fmt.Sprintf("CM starting, leader is %s", leader))
	x.observeVR() // a (re)started context learns its committed opening at its start, never earlier than a restart
	if x.epochAnchor != nil {
		x.syncClosurePreparation(ctx)
	}
	// a gap a jump left before a restart is reconstructed without waiting for another install
	x.continueBackfill(ctx)
	return nil
}

// beginContext is the first activity of a started, published context: the frontier serves again, the leader of the anchor's first round
// proposes, and the successor's messages parked before an in-process switch are handled.
func (x *ConsensusManager) beginContext(ctx context.Context) {
	if x.frontier != nil && !x.frontier.faulted.Load() {
		x.frontier.eligible.Store(true)
	}
	// The first round of an anchored epoch is entered with neither a QC nor a TC, and the pacemaker's maturity event belongs to the
	// leader of the NEXT round, so nothing else makes its leader propose: the epoch would begin with a round timeout (#559).
	if x.epochAnchor != nil && x.pacemaker.GetCurrentRound() == x.epochAnchor.Slot+1 {
		x.processNewRoundEvent(ctx)
	}
	// the successor's messages that arrived before this root switched into its epoch (#1086), through the ordinary handlers
	x.replayFuture(ctx)
}

func (x *ConsensusManager) loop(ctx context.Context) error {
	defer x.recovery.Clear()
	if os.Getenv("UBFT_CERT_CACHE") == "0" {
		x.trustBaseStore.SetCertCacheCapacity(0) // measurement: the verified-certificate cache off, e.g. for the shadow's baseline of repeats
	}
	if x.shadow == nil {
		x.shadow = shadowFromEnv()
	}
	if x.shadow != nil {
		x.trustBaseStore.SetCertObserver(x.shadow)
	}
	if x.backoff == nil && x.params != nil {
		x.backoff = backoffShadowFromEnv(x.params.LocalTimeout)
	}
	sweep, stopSweep := x.futureSweep()
	defer stopSweep()
	acquireTick, stopAcquireTick := x.acquireTicker()
	defer stopAcquireTick()
	checkpointTick, stopCheckpointTick := x.checkpointStateTicker()
	defer stopCheckpointTick()
	resumeTick, stopResumeTick := x.resumeTicker()
	defer stopResumeTick()
	linkTick, stopLinkTick := x.linkTicker()
	defer stopLinkTick()
	acquired := x.acquiredResults()
	for {
		// a committed activation this root switches into ends the context here, before anything else is handled in it (#1086)
		if err := x.checkEpochSwitch(ctx); err != nil {
			return err
		}
		// a root that does not hold the commit itself asks a root peer for the activation (#1086, PR 2)
		x.checkAcquire(ctx, time.Now())
		x.refreshProposers()
		recoveryTick := x.recovery.tick()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case msg, ok := <-x.net.ReceivedChannel():
			if !ok {
				return fmt.Errorf("root network received channel has been closed")
			}
			origin, now := x.takeOrigin(msg), time.Now()
			// A message that lacks a part every message of its type has, or carries an oversized identifier, is dropped before anything
			// reads it: the log line below, the parking of a later epoch's messages, the handlers and the evidence tap all rely on the
			// structure. The root consensus network refuses such a message itself, right after decoding; this is the same check for
			// every other network a manager is given.
			if err := network.CheckStructure(msg); err != nil {
				x.log.WarnContext(ctx, fmt.Sprintf("dropping a malformed %T", msg), logger.Error(err))
				if _, ok := msg.(*abdrc.StateMsg); ok {
					x.states.answered(origin.from, now) // it was the answer: a recovery need not wait for it any longer
				}
				continue
			}
			x.log.LogAttrs(ctx, logger.LevelTrace, fmt.Sprintf("received %T", msg), logger.Data(msg))
			// a proposal, vote or timeout of the next epoch, sent by a member that switched into it first, waits for this root's own
			// switch unverified, within the bounds its authenticated sender has; it is handled by the successor's worker or dropped (#1086).
			// Any later epoch's message from an authenticated root also tells a root that is behind to acquire the activation (PR 2).
			if x.passOn(ctx, msg, origin, now) {
				continue
			}
			x.noteAhead(msg, origin, now)
			if x.parkFuture(msg, origin, now) {
				continue
			}
			x.msgSeq++
			if !origin.arrived.IsZero() {
				x.waited = time.Since(origin.arrived) // the time in the queue, not what the handling does before its step begins
			}
			x.shadow.begin(msg, x.msgSeq, x.pacemaker.GetCurrentRound())
			handled := time.Now()
			var used bool
			var err error
			switch rsp := msg.(type) {
			case *abdrc.StateMsg:
				x.checkResumeState(ctx, rsp, origin) // a resume cross-check reads every peer state it is given, solicited or not (#1611)
				if x.states.answered(origin.from, now) {
					_, err = x.beginPolledRecovery(rsp, origin)
				}
			case *abdrc.StateRequestMsg:
				err = origin.names(rsp.NodeId)
			case *abdrc.IrChangeReqMsg:
				err = origin.signed(rsp.Author)
			case *abdrc.CommitCertRequestMsg:
				err = origin.names(rsp.NodeId)
			case *abdrc.CommitCertMsg:
				used = true
				if err = x.onCommitCert(ctx, rsp, origin, now); errors.Is(err, errRecoveryWrite) {
					return err
				}
			}
			if rsp, ok := msg.(*abdrc.StateMsg); ok && err == nil {
				used = true
				err = x.acceptAnswer(ctx, &recoveryAnswer{state: rsp, sender: origin.from, done: make(chan error, 1)})
			}
			if err == nil && !used {
				err = x.handleRootNetMsg(ctx, msg)
			}
			if errors.Is(err, errRecoveryWrite) && x.IsCheckpointFollower() {
				return err
			}
			if err != nil {
				if _, isTimeout := msg.(*abdrc.TimeoutMsg); isTimeout && (errors.Is(err, quorumweight.ErrDuplicateSigner) || errors.Is(err, errStaleTimeoutVote)) {
					// a retransmission of a counted timeout vote, and a vote of a round this node has left (every vote after the quorum one of a
					// round: about n-q per round and root, #982), are routine
					x.log.DebugContext(ctx, fmt.Sprintf("processing %T", msg), logger.Error(err))
				} else {
					x.log.WarnContext(ctx, fmt.Sprintf("processing %T", msg), logger.Error(err))
				}
			}
			x.shadow.end()
			x.profile.observe(msg, time.Since(handled))
			x.waited = 0
		case req := <-x.certReqCh:
			ctx := trace.ContextWithRemoteSpanContext(ctx, req.rsc)
			if req.gen != x.contextGen() {
				// counted before an in-process epoch switch: the successor never certifies it (the shard requests again, #1086)
				x.log.DebugContext(ctx, "certification request of a replaced consensus context dropped", logger.Shard(req.ircr.Partition, req.ircr.Shard))
			} else if err := x.onPartitionIRChangeReq(ctx, &req.ircr); err != nil {
				x.log.WarnContext(ctx, "failed to process IR change request from partition", logger.Error(err), logger.Shard(req.ircr.Partition, req.ircr.Shard))
			}
		case event := <-x.pacemaker.StatusEvents():
			x.handlePacemakerEvent(ctx, event)
		case now := <-sweep:
			x.sweepFuture(now)
		case res := <-acquired:
			// a bundle a root peer served: authenticated here, on the loop, before anything is staged (#1086, PR 2)
			if err := x.onAcquired(ctx, res, time.Now()); err != nil {
				return err
			}
		case <-acquireTick:
		case now := <-checkpointTick:
			x.pollCheckpointState(ctx, now)
		case now := <-linkTick:
			x.checkLinks(ctx, now)
		case now := <-resumeTick:
			x.pollResumeState(ctx, now)
		case err := <-x.recovery.results():
			if err = x.finishFetch(ctx, err); err != nil {
				if errors.Is(err, errRecoveryWrite) && x.IsCheckpointFollower() {
					return err
				}
				x.log.WarnContext(ctx, "processing recovery answer", logger.Error(err))
			}
		case <-recoveryTick:
			if x.states.arriving(time.Now()) {
				x.recovery.postpone(recoveryTick)
				break
			}
			if err := x.sendRecoveryBatch(ctx, x.recovery.retry(recoveryTick)); err != nil {
				x.log.WarnContext(ctx, "retrying recovery request", logger.Error(err))
			}
		case req := <-x.frontierRequests():
			x.handleFrontierRequest(ctx, req)
		case <-x.deferredReady:
			x.voteDeferred(ctx)
		case <-x.dutiesReady():
			x.resumeSilenced(ctx)
		}
		x.forwardOnRoundEntry(ctx)
		x.profile.report(x.log, time.Now())
		x.shadow.report(x.log, time.Now())
		x.backoff.report(x.log, time.Now())
		x.reportCertCache(time.Now())
	}
}

// forwardOnRoundEntry checks for silence and retries held requests once per round.
func (x *ConsensusManager) forwardOnRoundEntry(ctx context.Context) {
	round := x.pacemaker.GetCurrentRound()
	if round == x.leaderCheckedRound {
		return
	}
	x.leaderCheckedRound = round
	if x.silentLeader(round) {
		x.sendTimeoutVote(ctx, "silent_leader")
	}
	x.forwardRetained(ctx)
}

func (x *ConsensusManager) frontierRequests() <-chan frontierRequest {
	if x.frontier == nil {
		return nil
	}
	return x.frontier.requests
}

/*
handleRootNetMsg routes messages from "root net" iow messages sent by other rootchain
validators to appropriate message handler.
*/
func (x *ConsensusManager) handleRootNetMsg(ctx context.Context, msg any) (rErr error) {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.handleRootNetMsg", trace.WithNewRoot(), trace.WithAttributes(observability.Round(x.pacemaker.GetCurrentRound())), trace.WithSpanKind(trace.SpanKindServer))
	defer func(start time.Time) {
		if rErr != nil {
			span.RecordError(rErr)
			span.SetStatus(codes.Error, rErr.Error())
		}
		msgAttr := attribute.String("msg", fmt.Sprintf("%T", msg))
		x.execMsgCnt.Add(ctx, 1, metric.WithAttributeSet(attribute.NewSet(msgAttr, observability.ErrStatus(rErr))))
		x.execMsgDur.Record(ctx, time.Since(start).Seconds(), metric.WithAttributes(msgAttr))
		span.SetAttributes(msgAttr)
		span.End()
	}(time.Now())

	switch mt := msg.(type) {
	case *abdrc.IrChangeReqMsg:
		return x.onIRChangeMsg(ctx, mt)
	case *abdrc.ProposalMsg:
		return x.onProposalMsg(ctx, mt)
	case *abdrc.VoteMsg:
		return x.onVoteMsg(ctx, mt)
	case *abdrc.TimeoutMsg:
		return x.onTimeoutMsg(ctx, mt)
	case *abdrc.StateRequestMsg:
		return x.onStateReq(ctx, mt)
	case *abdrc.CommitCertRequestMsg:
		return x.onCommitCertReq(ctx, mt)
	case *abdrc.StateMsg:
		return x.onStateResponse(ctx, mt)
	case *abdrc.HandoffApprovalMsg:
		return x.onHandoffApprovalMsg(ctx, mt)
	case *abdrc.HandoffAbortApprovalMsg:
		return x.onHandoffAbortApprovalMsg(mt)
	case *abdrc.PosControlSubmissionMsg:
		return x.onPosControlSubmission(ctx, mt)
	}
	return fmt.Errorf("unknown message type %T", msg)
}

func (x *ConsensusManager) handlePacemakerEvent(ctx context.Context, event paceMakerStatus) {
	currentRound := x.pacemaker.GetCurrentRound()
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.handlePacemakerEvent", trace.WithNewRoot(), trace.WithAttributes(observability.Round(currentRound), attribute.Stringer("event", event)))
	defer span.End()

	switch event {
	case pmsRoundMatured:
		qc := x.pacemaker.RoundQC()
		if qc == nil && currentRound != 2 {
			return
		}
		// Round 2 bootstraps from the genesis QC without collecting votes.
		if err := x.finishCollection(ctx, qc); err != nil {
			x.log.WarnContext(ctx, "not proposing", logger.Error(err))
		}
	case pmsRoundTimeout:
		x.onLocalTimeout(ctx)
	}
}

// onLocalTimeout handle local timeout, either no proposal is received or voting does not
// reach consensus. Triggers timeout voting.
func (x *ConsensusManager) onLocalTimeout(ctx context.Context) {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onLocalTimeout")
	defer span.End()
	x.log.InfoContext(ctx, "local timeout", "round", x.pacemaker.GetCurrentRound(), monitoring.Event(monitoring.EvRootRoundTimeout))
	x.askWhenStuck(ctx, time.Now())
	x.noteRoundTimeout(x.pacemaker.GetCurrentRound())
	x.sendTimeoutVote(ctx, "pacemaker")
}

// Recovery may participate in ordinary timeouts under the same lock,
// last-vote and recorded-timeout checks. A proposal vote requires catch-up
// or local execution of its certified parent, checked by onProposalMsg.
// sendTimeoutVote signs, stores and broadcasts the node's timeout vote of the current round, or sends the one it holds.
func (x *ConsensusManager) sendTimeoutVote(ctx context.Context, trigger string) {
	if x.checkpointSilent() {
		x.holdBack(func(s *silencedRound) { s.timeout = true })
		if x.voting != nil {
			x.requestLock(ctx) // a missing lock certificate is one of the things that silence a key in custody
		}
		return
	}
	// has the validator voted in this round, if true send the same (timeout)vote
	// maybe less than quorum of nodes where operational the last time
	timeoutVoteMsg := x.pacemaker.GetTimeoutVote()
	rebroadcast := timeoutVoteMsg != nil // the round's vote was already sent: this attempt is a repeat (shadow backoff model only)
	if timeoutVoteMsg == nil {
		// create timeout vote
		qc := x.blockStore().GetHighQc()
		var timeout *drctypes.Timeout
		if x.epochAnchor != nil && qc == nil {
			timeout = drctypes.NewAnchorTimeout(x.pacemaker.GetCurrentRound(), x.epochAnchor)
		} else {
			timeout = drctypes.NewTimeout(x.pacemaker.GetCurrentRound(), x.trustBase.Load().Epoch, qc)
		}
		// A timeout this node already signed for the round (and recorded with its decision before it left the node) is sent
		// again as it was, with the HighQC it carried: a node restarted after the signing may hold a newer HighQC, and a
		// timeout built from it would be a different statement that the decision refuses.
		recorded, err := x.safety.RecordedTimeout(timeout.Epoch, timeout.Round)
		if err != nil {
			if errors.Is(err, ErrNotAMember) {
				x.log.DebugContext(ctx, "follower: no timeout vote, this root is not a member of the epoch's committee", logger.Error(err))
				return
			}
			x.log.WarnContext(ctx, "failed to read the recorded timeout", logger.Error(err))
			return
		}
		if recorded == nil {
			// A legacy epoch records no decision, but the node stores every timeout vote it sends as its last vote. A recovery
			// resets the pacemaker without handing that vote over and can come back to the round it was signed in, with a newer
			// HighQC: the stored vote is this node's statement for the round and is sent again, as it is after a restart.
			recorded = x.storedTimeoutVote(ctx, timeout.Epoch, timeout.Round)
		}
		if recorded != nil {
			timeoutVoteMsg = recorded
			x.log.InfoContext(ctx, "recovered recorded timeout vote", "epoch", timeout.Epoch, "round", timeout.Round, "messageID", timeoutMessageID(recorded))
		} else {
			timeoutVoteMsg = abdrc.NewTimeoutMsg(
				timeout,
				x.id.String(),
				x.pacemaker.LastRoundTC())
			if err := x.safety.SignTimeout(timeoutVoteMsg, x.pacemaker.LastRoundTC()); err != nil {
				if errors.Is(err, ErrNotAMember) {
					// a follower (a joiner root before its activation, a removed one after it) signs nothing and its timer fires every round
					// time: that is its state, not a failure (#550), so it is a debug line
					x.log.DebugContext(ctx, "follower: no timeout vote, this root is not a member of the epoch's committee", logger.Error(err))
					return
				}
				x.log.WarnContext(ctx, "failed to sign timeout", logger.Error(err))
				x.requestLock(ctx) // if a missing certificate is the reason
				return
			}
			x.log.InfoContext(ctx, "signed timeout vote", "epoch", timeout.Epoch, "round", timeout.Round, "messageID", timeoutMessageID(timeoutVoteMsg), "trigger", trigger)
		}
		// A vote is stored before it leaves the node, and not sent if it cannot be: after a restart or a recovery the stored vote
		// is what the node sends again for the round, so a vote on the wire with no stored copy could be followed by a different
		// one. Nothing is remembered either: the next local timeout tries again (and, in a scheme 2 epoch, finds its recorded
		// decision).
		if err := x.blockStore().StoreLastVote(timeoutVoteMsg); err != nil {
			x.log.WarnContext(ctx, "timeout vote not sent: storing it failed", logger.Error(err))
			return
		}
		x.pacemaker.SetTimeoutVote(timeoutVoteMsg)
	}
	// #1611: a timeout this root already holds is sent again without the signer being asked, so the signing fence is asked here too: a
	// durable conflict and a temporary hold (a resume cross-check that has not completed, a retained state not read yet) fence a retransmission
	// exactly as they fence a signature -- the message on the wire is this key's statement either way.
	if timeoutVoteMsg.Timeout != nil {
		if err := x.refuseSignature(timeoutVoteMsg.Timeout.Epoch); err != nil {
			x.log.WarnContext(ctx, "timeout vote not sent: this root's signing is fenced", logger.Error(err))
			return
		}
	}
	// in the case root chain has not made any progress (less than quorum nodes online), broadcast the same vote again
	// broadcast timeout vote
	x.log.LogAttrs(ctx, logger.LevelTrace, "broadcasting timeout vote")
	x.log.InfoContext(ctx, "broadcast timeout vote", "round", x.pacemaker.GetCurrentRound(), "messageID", timeoutMessageID(timeoutVoteMsg))
	if x.backoff != nil {
		// The optional rebroadcast model compares against this round's actual retry interval.
		x.backoff.T = x.pacemaker.roundTimeout()
	}
	x.backoff.attempt(x.pacemaker.GetCurrentRound(), rebroadcast)
	if err := x.net.Send(ctx, timeoutVoteMsg, x.Validators()...); err != nil {
		x.log.WarnContext(ctx, "error on broadcasting timeout vote", logger.Error(err))
	} else {
		x.pacemaker.timeoutBroadcast = true
	}
	x.voteCnt.Add(ctx, 1, attrSetVoteForTC)
}

// storedTimeoutVote is the timeout vote this node stored as its last vote, if it is its own vote for exactly this epoch and round;
// nil otherwise (no last vote, a vote for a proposal, another round). A store that cannot be read yields nil with a warning: the
// caller then signs under the safety rules as before.
func (x *ConsensusManager) storedTimeoutVote(ctx context.Context, epoch, round uint64) *abdrc.TimeoutMsg {
	last, err := x.blockStore().ReadLastVote()
	if err != nil {
		x.log.WarnContext(ctx, "failed to read the last vote", logger.Error(err))
		return nil
	}
	vote, ok := last.(*abdrc.TimeoutMsg)
	if !ok || vote == nil || vote.Timeout == nil || vote.Timeout.Round != round || vote.Timeout.Epoch != epoch || vote.Author != x.id.String() {
		return nil
	}
	return vote
}

// onPartitionIRChangeReq handle partition change requests. Received from go routine handling
// partition communication when either partition reaches consensus or cannot reach consensus.
func (x *ConsensusManager) onPartitionIRChangeReq(ctx context.Context, req *IRChangeRequest) (rErr error) {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onPartitionIRChangeReq", trace.WithAttributes(observability.Round(x.pacemaker.GetCurrentRound())))
	defer func() {
		if rErr != nil {
			span.RecordError(rErr)
			span.SetStatus(codes.Error, rErr.Error())
		}
		span.End()
	}()

	irReq := &drctypes.IRChangeReq{
		Partition: req.Partition,
		Shard:     req.Shard,
		Requests:  req.Requests,
	}
	if err := x.refuseFrozenIR(irReq); err != nil {
		return err
	}
	// a change is certified only in the root epoch its collector counted it in (#1032); a change that names none is refused (fail
	// closed). The installed epoch changes only on this loop (trust-base update) or while consensus is stopped (an activation installs
	// before Run), so the check is serialized with activation.
	if req.RootEpoch == 0 || req.RootEpoch != x.InstalledRootEpoch() {
		return fmt.Errorf("%w: change counted in root epoch %d, root epoch %d is installed", ErrChangeOfAnotherRootEpoch, req.RootEpoch, x.InstalledRootEpoch())
	}
	switch req.Reason {
	case Quorum:
		irReq.CertReason = drctypes.Quorum
	case QuorumNotPossible:
		irReq.CertReason = drctypes.QuorumNotPossible
	default:
		return fmt.Errorf("invalid IR change request from partition %s: unknown reason %v", irReq.Partition, req.Reason)
	}

	return x.retainRequest(ctx, irReq)
}

// SelectRequestHistory selects the view-aware branch of request collection and judgement from a committed request history: the request
// verifier judges every certification request under the view resolved from it, and the leader's buffer, timeouts and proposal payload
// resolve the same views. Without it a shard whose installed assignment is weighted has no request context at all (counting is refused,
// never a fallback to counting members), so a Q3 deployment selects it at startup, before any activation.
func (x *ConsensusManager) SelectRequestHistory(h storage.RequestHistory) error {
	if h == nil {
		return ErrNoRequestHistory
	}
	// the committed parent: the shard's state and the identity of its block from one read of the committed root (#1032), never two
	// reads a commit can fall between
	parent := func(p types.PartitionID, s types.ShardID) (*storage.ShardInfo, []byte, error) {
		return x.blockStore().CommittedShardParent(p, s)
	}
	resolver, err := NewRequestViewResolver(h, crypto.SHA256, parent, nil)
	if err != nil {
		return err
	}
	x.irReqVerifier.SetRequestHistory(h)
	x.SetViewResolver(resolver)
	return nil
}

// SetSuccessorRequestHistory sets the request history a block that orders the final handoff record H is judged with: the successor's request
// authority of every shard is derived through it, read-only, before any root votes for H (#1511 final review B2). A root of protocol revision 4
// sets it at startup, before any activation; without it every H is refused.
func (x *ConsensusManager) SetSuccessorRequestHistory(h storage.SuccessorRequestHistory) {
	x.blockStore().SetSuccessorRequestHistory(h)
}

// ErrChangeOfAnotherRootEpoch refuses a certification request whose collector counted it under another root epoch than the installed one.
var ErrChangeOfAnotherRootEpoch = errors.New("certification request of another root epoch")

// ErrNoRequestHistory is returned when the view-aware branch is selected without a request history.
var ErrNoRequestHistory = errors.New("consensus: no request history to select")

// HandoffCandidate is the retained candidate preimage of a committed successor body: the source a request history serves from.
func (x *ConsensusManager) HandoffCandidate(bodyID []byte) ([]byte, error) {
	return x.blockStore().HandoffCandidate(bodyID)
}

// HandoffCommittedPreimage is the committed candidate of a successor body in the form the body binds (the candidate v6 of a VR handoff):
// what a request history that checks the candidate against the body reads.
func (x *ConsensusManager) HandoffCommittedPreimage(bodyID []byte) ([]byte, error) {
	return x.blockStore().HandoffCommittedPreimage(bodyID)
}

// SetViewResolver selects the view-aware branch of the leader's buffer, timeouts and proposal payload. Production selects it only through
// SelectRequestHistory (a Q3 deployment); otherwise the legacy dispatch stays.
func (x *ConsensusManager) SetViewResolver(r ViewResolver) {
	if r == nil {
		x.viewResolver.Store(nil)
		return
	}
	x.viewResolver.Store(&viewResolverRef{r})
}

// viewResolverRef holds the selected resolver for an atomic pointer.
type viewResolverRef struct{ r ViewResolver }

// resolver is the selected view resolver, nil while the legacy dispatch is selected.
func (x *ConsensusManager) resolver() ViewResolver {
	if ref := x.viewResolver.Load(); ref != nil {
		return ref.r
	}
	return nil
}

// RequestView resolves the authenticated view the node's collector admits the shard's certification requests under, for the next
// proposal round and the collection purpose (which may name a committed successor before its activation round: the view is then
// collection-only). enabled is false while the view-aware branch is not selected, so the collector keeps the committed ShardInfo.
// A node in recovery refuses, like ShardInfo.
func (x *ConsensusManager) RequestView(partition types.PartitionID, shard types.ShardID) (view *storage.RequestRoundView, enabled bool, err error) {
	// resolved in one published context, under the barrier's read side: an in-process epoch switch waits for a resolution in flight,
	// and one asked during a switch is resolved in the successor's started context (#1086)
	enabled = true
	if serr := x.shardFacing(context.Background(), func() error {
		resolver := x.resolver()
		if resolver == nil {
			enabled = false
			return nil
		}
		if x.recovery.InRecovery() {
			return fmt.Errorf("%w: %w: node is in recovery: %s", ErrViewRecovery, storage.ErrAssignmentHistory, x.recovery)
		}
		view, err = resolver.ResolveView(partition, shard, x.pacemaker.GetCurrentRound()+1, storage.PurposeCollect)
		return nil
	}); serr != nil {
		return nil, true, serr
	}
	return view, enabled, err
}

// bufferIRChange buffers an IR change request of the next proposal, under the view resolved for it when the view-aware branch is
// selected, else by the legacy round-only verification.
func (x *ConsensusManager) bufferIRChange(req *drctypes.IRChangeReq) error {
	resolver := x.resolver()
	if resolver == nil || req == nil {
		return x.irReqBuffer.Add(x.pacemaker.GetCurrentRound(), req, x.irReqVerifier)
	}
	view, err := resolver.ResolveView(req.Partition, req.Shard, x.pacemaker.GetCurrentRound()+1, storage.PurposeCertify)
	if err != nil {
		return fmt.Errorf("resolving the request view: %w", err)
	}
	if err := x.irReqBuffer.AddView(view, req, x.irReqVerifier); err != nil {
		return err
	}
	x.pacemaker.ShortenRound() // this node proposes next, and has something to propose
	return nil
}

// stateHistory is the lineage a StateMsg's certificates are verified against: the verified Q3 history's view over the recovery
// history when the binary knows Q3, so that the certificates of an activated epoch are checked under its own weights, and the
// recovery history alone otherwise.
func (x *ConsensusManager) stateHistory() abdrc.HistoricalTrustBases {
	if x.q3 != nil {
		return x.q3.Lineage(x.recoveryHistory)
	}
	return x.recoveryHistory
}

// recoveryVerifier is the verifier of the replacement block store of a recovery: the manager's own, with its request history already carried.
func (x *ConsensusManager) recoveryVerifier(store *storage.BlockStore) (*IRChangeReqVerifier, error) {
	return newRecoveryVerifier(x.params, store, x.irReqVerifier)
}

// newRecoveryVerifier is the verifier of a recovery's replacement block store, with the request history of the verifier it replaces already carried: the recovery
// blocks are executed with it, and a verifier without the history judges them under the legacy dispatch.
func newRecoveryVerifier(params *Parameters, store *storage.BlockStore, replaced *IRChangeReqVerifier) (*IRChangeReqVerifier, error) {
	v, err := NewIRChangeReqVerifier(params, store)
	if err != nil {
		return nil, err
	}
	carryRequestHistory(replaced, v)
	return v, nil
}

// carryRequestHistory keeps the history the view-aware branch resolves from across a recovery that replaces the verifier: it is
// committed state, not recovered state, and losing it would silently select the legacy dispatch.
func carryRequestHistory(from, to *IRChangeReqVerifier) {
	if from != nil && to != nil {
		to.SetRequestHistory(from.RequestHistory())
	}
}

// onIRChangeMsg handles IR change request messages from other root nodes
func (x *ConsensusManager) onIRChangeMsg(ctx context.Context, irChangeMsg *abdrc.IrChangeReqMsg) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onIRChangeMsg")
	defer span.End()

	if err := irChangeMsg.Verify(x.trustBase.Load()); err != nil {
		return fmt.Errorf("invalid IR change request from node %s: %w", irChangeMsg.Author, err)
	}
	if err := x.refuseFrozenIR(irChangeMsg.IrChangeReq); err != nil {
		return err
	}
	// A request can take longer than the round it was sent in, so this node may no longer be the next leader. It keeps the request for its
	// next proposal, which judges it again, and sends it to nobody: its ingress still holds it and sends it to the next leaders (#886 S3).
	if err := x.bufferIRChange(irChangeMsg.IrChangeReq); err != nil {
		return fmt.Errorf("failed to add IR change request from %s into buffer: %w", irChangeMsg.Author, err)
	}
	x.log.DebugContext(ctx, fmt.Sprintf("IR change request from node %s buffered", irChangeMsg.Author), logger.Shard(irChangeMsg.IrChangeReq.Partition, irChangeMsg.IrChangeReq.Shard))
	return nil
}

func (x *ConsensusManager) refuseFrozenIR(req *drctypes.IRChangeReq) error {
	if req == nil || x.params.NetworkProfileVersion != storage.ProfileHandoff {
		return nil
	}
	qc := x.blockStore().GetHighQc()
	if qc == nil {
		return nil
	}
	frozen, active, err := x.blockStore().FrozenShardAt(qc.GetRound())
	if err != nil {
		return err
	}
	if active && frozen == (types.PartitionShardID{PartitionID: req.Partition, ShardID: req.Shard.Key()}) {
		return storage.ErrHandoffFrozen
	}
	return nil
}

// onVoteMsg handle votes messages from other root validators
func (x *ConsensusManager) onVoteMsg(ctx context.Context, vote *abdrc.VoteMsg) error {
	return x.handleVote(ctx, vote, false)
}

func (x *ConsensusManager) handleVote(ctx context.Context, vote *abdrc.VoteMsg, replay bool) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onVoteMsg", trace.WithAttributes(observability.Round(vote.VoteInfo.RoundNumber)))
	defer span.End()

	// the evidence tap sees the vote before the stale, epoch and duplicate filters below: those decide what consensus uses, not what a
	// voter signed
	x.evidence.Offer(vote)
	if vote.VoteInfo.RoundNumber < x.pacemaker.GetCurrentRound() {
		if !replay {
			x.observeSignature(vote.Author, vote.VoteInfo.Epoch, vote.VoteInfo.RoundNumber, func() error { return vote.Verify(x.trustBaseStore) })
		}
		x.susVotes.Add(ctx, 1, attrSetQCVoteStale)
		return fmt.Errorf("stale vote for round %d from %s", vote.VoteInfo.RoundNumber, vote.Author)
	}
	// verify signature on vote
	if err := vote.Verify(x.trustBaseStore); err != nil {
		return fmt.Errorf("invalid vote: %w", err)
	}
	if err := x.noteOwnVote(vote); err != nil {
		return err
	}
	// the vote's high QC was verified with it: this key's statement in it is judged now, before the vote is buffered, triggers a recovery or
	// is dropped (a buffered vote need never become a recovery trigger, and a later recovery state need not carry the same signers)
	if err := x.noteOwnLiveQC(vote.HighQc); err != nil {
		return err
	}
	// The author was authenticated under the trust base of the vote's epoch; its weight is taken from the current one.
	if err := x.checkWeightEpoch(vote.VoteInfo.Epoch); err != nil {
		return err
	}
	if x.epochAnchor != nil {
		if vote.VoteInfo.Epoch != x.epochAnchor.Epoch ||
			(vote.Anchor != nil && !x.matchesInstalledAnchor(vote.Anchor)) ||
			(vote.HighQc != nil && (vote.HighQc.VoteInfo == nil || vote.HighQc.VoteInfo.Epoch != x.epochAnchor.Epoch)) {
			return drctypes.ErrEpochAnchor
		}
	} else if vote.Anchor != nil {
		return drctypes.ErrEpochAnchor
	}
	if !replay {
		x.observeSignature(vote.Author, vote.VoteInfo.Epoch, vote.VoteInfo.RoundNumber, nil)
	}
	// if a vote is received for future round it is intended for the node which is going to be the
	// leader. Cache the vote and wait for more one vote is not enough to trigger recovery.
	// If the node has received at least f+1 votes, then at least 1 honest node also agrees that this node
	// should be the next leader - try and recover.
	if vote.VoteInfo.RoundNumber > x.pacemaker.GetCurrentRound() {
		// either vote arrived before proposal or node is just behind (others think we're the leader of
		// the round, but we haven't seen QC or TC for previous round?)
		// Votes are buffered for one round only so if we overwrite author's vote it is either stale
		// or we have received the vote more than once.
		x.susVotes.Add(ctx, 1, attrSetQCVoteEarly)
		x.log.DebugContext(ctx, "received vote for future round")
		x.bufferVote(vote)
		// if we have received quorum votes, but no proposal yet or otherwise behind, then try and recover.
		// other nodes seem to think we are the next leader
		// NB! it seems that it's quite common that votes arrive before proposal and going into recovery
		// too early is counterproductive... maybe do not trigger recovery here at all - if we're lucky
		// proposal will arrive on time, otherwise round will likely TO anyway?
		bufferedWeight, err := x.bufferedWeight()
		if err != nil {
			return fmt.Errorf("buffered vote weight: %w", err)
		}
		if vote.HighQc != nil && reached(bufferedWeight, x.voteQuorumInfo()) {
			err := fmt.Errorf("have received vote weight %d but no proposal, entering recovery", bufferedWeight)
			if e := x.sendRecoveryRequests(ctx, vote); e != nil {
				err = errors.Join(err, fmt.Errorf("sending recovery requests failed: %w", e))
			}
			return err
		}
		return nil
	}
	if vote.HighQc != nil {
		if err := x.checkRecoveryNeeded(vote.HighQc); err != nil {
			// we need to buffer the vote(s) so that when recovery succeeds we can "replay"
			// them - otherwise there might not be enough votes to achieve quorum and round
			// will time out
			x.bufferVote(vote)
			err = fmt.Errorf("vote triggers recovery: %w", err)
			if e := x.sendRecoveryRequests(ctx, vote); e != nil {
				err = errors.Join(err, fmt.Errorf("sending recovery requests failed: %w", e))
			}
			return err
		}
	}

	// Until the certificate forms, the collector may not have executed the
	// proposal. Register verified votes by block identity, even before X arrives.
	qc, mature, err := x.pacemaker.RegisterVote(vote, x.voteQuorumInfo())
	if err != nil {
		return fmt.Errorf("failed to register vote: %w", err)
	}
	x.log.LogAttrs(ctx, logger.LevelTrace, fmt.Sprintf("processed vote, quorum: %t, mature: %t", qc != nil, mature))
	if qc != nil && mature {
		return x.finishCollection(ctx, qc)
	}
	return nil
}

// finishCollection handles immediate and timer-delayed quorum alike. Process
// the QC even if we cannot propose. This also handles a missing X through
// normal recovery. The leader check belongs to the resulting certified branch.
func (x *ConsensusManager) finishCollection(ctx context.Context, qc *drctypes.QuorumCert) error {
	defer x.handover.arrivesFrom(certificateCollected)()
	// the votes come to the leader of the next round: its step begins with their certificate
	_, done := x.beginStep("proposalBuild")
	defer func() { done(ctx, true, slog.Uint64("round", x.pacemaker.GetCurrentRound())) }()
	if err := x.processQC(ctx, qc); err != nil {
		return err
	}
	x.processNewRoundEvent(ctx)
	x.updateQCMetrics(ctx, qc)
	return nil
}

// bufferVote keeps a vote for replay. A copy of it that was passed on with another endorsement does not replace it.
func (x *ConsensusManager) bufferVote(vote *abdrc.VoteMsg) {
	if prev := x.voteBuffer[vote.Author]; prev != nil && prev.VoteInfo.RoundNumber == vote.VoteInfo.RoundNumber && (prev.UTB == nil) != (vote.UTB == nil) {
		if x.voteVariants == nil {
			x.voteVariants = make(map[string]*abdrc.VoteMsg)
		}
		x.voteVariants[vote.Author] = vote
		return
	}
	x.voteBuffer[vote.Author] = vote
}

// bufferedVoteWeight is the weight of the authors of the buffered future-round votes, under the same weighting as QC
// formation: it must be taken from the profile-aware quorum info, not from the raw trust base.
func bufferedVoteWeight(buffer map[string]*abdrc.VoteMsg, quorum QuorumInfo) (uint64, error) {
	var tally quorumweight.Tally
	for author := range buffer {
		w, err := authorWeight(quorum, author)
		if err == nil {
			err = tally.Add(author, w)
		}
		if err != nil {
			return 0, err
		}
	}
	return tally.Weight(), nil
}

// bufferedWeight weighs the buffered votes with the manager's profile-aware quorum info (see voteQuorumInfo).
func (x *ConsensusManager) bufferedWeight() (uint64, error) {
	return bufferedVoteWeight(x.voteBuffer, x.voteQuorumInfo())
}

// ErrVoteEpoch is returned for a vote or timeout vote whose epoch is not the epoch the voting weights are taken from.
// ErrViewRecovery refuses a request view while the node is in recovery. It is an unavailable-view refusal (also
// storage.ErrAssignmentHistory), never a fallback to the legacy dispatch.
var ErrViewRecovery = errors.New("request view unavailable: node is in recovery")

var ErrVoteEpoch = errors.New("vote epoch differs from the weighting epoch")

// checkWeightEpoch refuses a vote for another epoch than the current trust base: its author would be weighed by a
// committee that did not authenticate it (an author of the previous epoch is unknown, or has another weight, here).
func (x *ConsensusManager) checkWeightEpoch(epoch uint64) error {
	if tb := x.trustBase.Load(); tb != nil && tb.Epoch != epoch {
		return fmt.Errorf("%w: message epoch %d, trust base epoch %d", ErrVoteEpoch, epoch, tb.Epoch)
	}
	return nil
}

func (x *ConsensusManager) voteQuorumInfo() QuorumInfo {
	trust := x.trustBase.Load()
	if x.params.NetworkProfileVersion == storage.ProfileHandoff {
		return profile2QuorumInfo{QuorumInfo: trust}
	}
	return trust
}

// errStaleTimeoutVote refuses a timeout vote of a round before the current one.
var errStaleTimeoutVote = errors.New("stale timeout vote")

// onTimeoutMsg handles timeout vote messages from other root validators
// Timeout votes are broadcast to all nodes on local timeout and all validators try to assemble
// timeout certificate independently.
func (x *ConsensusManager) onTimeoutMsg(ctx context.Context, vote *abdrc.TimeoutMsg) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onTimeoutMsg")
	defer span.End()
	defer x.handover.arrivesFrom(certificateTimeout)()
	trace, done := x.beginStep("timeoutVote")
	defer func() {
		done(ctx, true, slog.Uint64("round", vote.Timeout.Round), slog.Uint64("epoch", vote.Timeout.Epoch))
	}()
	endCheck := trace.Phase("check")
	if vote.Timeout.Round < x.pacemaker.GetCurrentRound() {
		trace.ExcuseQueued() // the votes behind the quorum one of a round wait while it is handled, and then change nothing
		x.observeSignature(vote.Author, vote.Timeout.Epoch, vote.Timeout.Round, func() error { return x.verifyTimeoutVote(vote) })
		return fmt.Errorf("%w for round %d from %s", errStaleTimeoutVote, vote.Timeout.Round, vote.Author)
	}
	// A message that is byte for byte one already verified and counted in this round (a retransmission) is not verified again: only vote.Verify
	// is skipped. Everything else below runs as before, in the same order, so a certificate it carries is still processed (#982).
	digest, vctx, cacheable := x.timeoutCacheKey(vote)
	if cacheable && x.pacemaker.VerifiedTimeoutHit(vote.Author, vote.Timeout.Round, vote.Timeout.Epoch, digest, vctx) {
		x.profile.verifyHits++
	} else {
		x.profile.verifyMisses++
		// verify signature on vote
		if err := x.verifyTimeoutVote(vote); err != nil {
			return fmt.Errorf("invalid timeout vote: %w", err)
		}
		if err := x.noteOwnTimeout(vote); err != nil {
			return err
		}
		// the certificates the timeout carries were verified with it: they are judged now, before a recovery request returns early or
		// the previous certificate's parent is found known or older (a replaced recovery target, or an equal round with other signers,
		// would otherwise leave them unjudged)
		if err := x.noteOwnTimeoutQCs(vote.Timeout, vote.LastTC); err != nil {
			return err
		}
	}
	if err := x.checkWeightEpoch(vote.Timeout.Epoch); err != nil {
		return err
	}
	if err := x.validateTimeoutParent(vote.Timeout); err != nil {
		return err
	}
	if err := x.validateTimeoutCert(vote.LastTC); err != nil {
		return err
	}
	x.observeSignature(vote.Author, vote.Timeout.Epoch, vote.Timeout.Round, nil)
	endCheck()
	// SyncState, compare last handled QC
	if vote.Timeout.HighQc != nil {
		if err := x.checkRecoveryNeeded(vote.Timeout.HighQc); err != nil {
			err = fmt.Errorf("timeout vote triggers recovery: %w", err)
			if e := x.sendRecoveryRequests(ctx, vote); e != nil {
				err = errors.Join(err, fmt.Errorf("sending recovery requests failed: %w", e))
			}
			return err
		}
	}
	// node is up-to-date, first handle high QC, maybe this has not been seen yet
	if err := x.processQC(ctx, vote.Timeout.HighQc); err != nil {
		return fmt.Errorf("timeout vote high QC: %w", err)
	}
	// when there is multiple consecutive timeout rounds and instance is in one of the previous round
	// (ie haven't got enough timeout votes for the latest round quorum) recovery is not triggered as
	// the highQC is the same for both rounds. So checking the lastTC helps the instance into latest TO round.
	// the high QC of the carried certificate is admitted before the certificate is used, no recovery is started for it (#1210)
	parentKnown, err := x.admitTCParent(ctx, vote.LastTC)
	if err != nil {
		return err
	}
	if x.processTC(ctx, vote.LastTC) && parentKnown {
		// #1194: this root has entered a new round by a certificate it did not collect itself; as the leader of that round it proposes
		// now, as it would had it collected the certificate: only the votes of a collector would otherwise end the round, and with
		// exactly a quorum live and lossy links the leader's round only timed out
		x.processNewRoundEvent(ctx)
	}

	// the register remembers the exact message once it is verified, counted and its weight accounted (before processTC below can end the round)
	var remember []timeoutMemo
	if cacheable {
		remember = []timeoutMemo{{digest: digest, ctx: vctx}}
	}
	tc, err := x.pacemaker.RegisterTimeoutVote(ctx, vote, x.voteQuorumInfo(), remember...)
	if err != nil {
		return fmt.Errorf("failed to register timeout vote: %w", err)
	}
	if vote.Timeout.Round == x.pacemaker.GetCurrentRound() {
		x.backoff.registered(vote.Timeout.Round) // a new signer of the current round (shadow backoff model only)
	}
	if tc == nil {
		x.log.LogAttrs(ctx, logger.LevelTrace, fmt.Sprintf("processed timeout vote for round %d, no quorum yet", vote.Timeout.Round))
		return nil
	}
	x.log.DebugContext(ctx, fmt.Sprintf("timeout quorum for round %d achieved", vote.Timeout.Round))
	// process timeout certificate to advance to next the view/round; the leader of the new round proposes when it was entered by this certificate
	if x.processTC(ctx, tc) {
		x.processNewRoundEvent(ctx)
	}
	return nil
}

/*
checkRecoveryNeeded verify current state against received state and determine if the validator needs to
recover or not. Basically either the state is different or validator is behind (has skipped some views/rounds).
Returns nil when no recovery is needed and error describing the reason to trigger the recovery otherwise. A local
block which the QC does not certify (different state root, epoch, timestamp or parent) needs recovery too, the QC is
not attached to it.
*/
func (x *ConsensusManager) checkRecoveryNeeded(qc *drctypes.QuorumCert) error {
	// when node has fallen behind we trigger recovery here as we fail to load block for
	// the round - it would be nicer to have explicit round check?
	block, err := x.blockStore().Block(qc.VoteInfo.RoundNumber)
	if err != nil {
		return fmt.Errorf("failed to read root hash for round %d from local block store: %w", qc.VoteInfo.RoundNumber, err)
	}
	// the same predicate as storing the QC and as staging a recovery: round, parent round, epoch, timestamp and state
	// root of the QC against the executed local block, not only the root
	if err = storage.CheckQcOfBlock(qc, block); err != nil {
		return fmt.Errorf("unexpected round %d state - QC (root %X) does not match the local block (root %X): %w", qc.VoteInfo.RoundNumber, qc.VoteInfo.CurrentRootHash, block.RootHash, err)
	}
	return drctypes.VerifyTimestampProof(block.BlockData, qc)
}

// onProposalMsg handles block proposal messages from other validators.
// Only a proposal made by the leader of this view/round shall be accepted and processed
func (x *ConsensusManager) onProposalMsg(ctx context.Context, proposal *abdrc.ProposalMsg) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onProposalMsg")
	defer span.End()
	trace, done := x.beginStep("proposal")
	defer func() {
		done(ctx, true, slog.Uint64("round", proposal.Block.Round), slog.Uint64("epoch", proposal.Block.Epoch))
	}()
	endCheck := trace.Phase("check")
	defer x.handover.arrivesFrom(certificateProposal)()
	joins := x.recovery.joins()
	if !joins && proposal.Block.Round < x.pacemaker.GetCurrentRound() {
		return fmt.Errorf("stale proposal for round %d from %s", proposal.Block.Round, proposal.Block.Author)
	}
	// verify signature on proposal (does not verify partition request signatures)
	if err := proposal.Verify(x.trustBaseStore); err != nil {
		return fmt.Errorf("invalid proposal: %w", err)
	}
	// measured before anything can refuse the proposal: a root whose clock is behind refuses them and still has to learn why
	x.noteClockOffset(ctx, proposal.Block)
	x.observeSignature(proposal.Block.Author, proposal.Block.Epoch, proposal.Block.Round, nil)
	if err := x.noteOwnProposal(proposal); err != nil {
		return err
	}
	// the previous round's certificate was verified with the proposal; processTC below does not judge the high QC it carries
	if tc := proposal.LastRoundTc; tc != nil {
		if err := x.noteOwnTimeoutQCs(tc.Timeout, nil); err != nil {
			return err
		}
	}
	if err := x.validateProposalParent(proposal.Block); err != nil {
		return err
	}
	if err := x.validateTimeoutCert(proposal.LastRoundTc); err != nil {
		return err
	}
	// the proposal's certificate is judged here too, before a recovery request can return early, but only in the installed epoch, as
	// processQC judges it
	if qc := proposal.Block.Qc; qc != nil && (x.epochAnchor == nil || qc.VoteInfo != nil && qc.VoteInfo.Epoch == x.epochAnchor.Epoch) {
		if err := x.noteOwnLiveQC(qc); err != nil {
			return err
		}
	}
	// Check current state against new QC
	if proposal.Block.Qc == nil && joins {
		if err := x.recovery.buffer(proposal, len(x.Validators())); err != nil {
			return err
		}
		return x.tryJoin(ctx)
	}
	if proposal.Block.Qc != nil {
		if err := x.checkRecoveryNeeded(proposal.Block.Qc); err != nil || joins {
			// A fixed schedule can identify the leader even without the parent.
			switch x.leaderSelector.(type) {
			case *leader.Weighted, *leader.RoundRobin:
				if l, e := x.proposalLeader(proposal.Block.Round, proposal.Block.Qc); e != nil || l.String() != proposal.Block.Author {
					return fmt.Errorf("invalid recovery proposal leader for round %d", proposal.Block.Round)
				}
			}
			if err == nil {
				if err = x.sendRecoveryRequests(ctx, proposal); err != nil {
					return err
				}
				return x.tryJoin(ctx)
			}
			err = fmt.Errorf("proposal triggers recovery: %w", err)
			if e := x.sendRecoveryRequests(ctx, proposal); e != nil {
				err = errors.Join(err, fmt.Errorf("sending recovery requests failed: %w", e))
			}
			return err
		}
	}
	// Is from valid leader
	l, err := x.proposalLeader(proposal.Block.Round, proposal.Block.Qc)
	if err != nil {
		return fmt.Errorf("could not determine leader for round %d to verify proposal: %w", proposal.Block.Round, err)
	}
	if l.String() != proposal.Block.Author {
		return fmt.Errorf("expected %s to be leader of the round %d but got proposal from %s", l, proposal.Block.Round, proposal.Block.Author)
	}
	// Refuse invalid live time before executing or mutating the pacemaker.
	if err := x.safety.validateVoteTimestamp(proposal.Block); err != nil {
		return fmt.Errorf("proposal timestamp: %w", err)
	}
	// Every proposal must carry a QC or TC for previous round
	// Process QC first, update round
	endCheck()
	if err = x.processQC(ctx, proposal.Block.Qc); err != nil {
		// recovery was requested, nothing is executed or voted on top of a QC which was not accepted
		return fmt.Errorf("proposal QC: %w", err)
	}
	x.processTC(ctx, proposal.LastRoundTc)
	// the witnesses of the block's controls are not in the proposal: fetch what is missing from the root nodes, the author first
	endWitnesses := trace.Phase("witnessFetch")
	batch := witnessBatch{store: x.blockStore()}
	err = x.fetchWitnesses(ctx, &batch, proposal.Block)
	endWitnesses()
	if err != nil {
		return fmt.Errorf("proposal controls: %w", err)
	}
	// a handoff's evidence this root lacks: the candidate a Commit's endorsed parent binds, the body a committing vote derives its entry from (#1381)
	endEvidence := trace.Phase("evidenceFetch")
	_ = x.ensureBlockEvidence(ctx, x.blockStore(), proposal.Block, x.witnessFetchBudget()) // logged; the executor refuses what still lacks its evidence
	endEvidence()
	// execute proposed payload
	start := time.Now()
	endExecute := trace.Phase("execute")
	execStateId, err := x.blockStore().AddTimed(proposal.Block, x.irReqVerifier, func() func() { return trace.Phase("blockStore") }, batch.data)
	endExecute()
	x.addBlockDur.Record(ctx, time.Since(start).Seconds())
	if err != nil {
		// wait for timeout, if others make progress this node will need to recover
		// cannot send vote, so just return and wait for local timeout or new proposal (and try to recover then)
		return fmt.Errorf("failed to execute proposal: %w", err)
	}
	if x.requestInFlight(proposal.Block) {
		x.pacemaker.ShortenRound()
	}
	// the block is the candidate parent of the next proposal: collect the Retirement proofs against the EVM state it certified
	endProofs := trace.Phase("retirementProofs")
	x.prepareRetirements(ctx, proposal.Block)
	x.prepareRejection(ctx, proposal.Block)
	endProofs()
	// the block that orders H in protocol revision 4: the successor's signed trust-base entry must be derivable before the vote (#1511 ruling 3)
	endEntry := trace.Phase("successorEntry")
	err = x.checkSuccessorEntry(proposal.Block, execStateId)
	endEntry()
	if err != nil {
		return fmt.Errorf("vote withheld: %w", err)
	}
	// a HandoffView of a validator-registry chain waits for the live-vote residence rule: a deferred vote, never an invalid block
	endResidence := trace.Phase("residenceRule")
	deferred, err := x.residenceDefers(proposal.Block, execStateId)
	endResidence()
	if deferred || err != nil {
		if err != nil {
			return fmt.Errorf("vote withheld: %w", err)
		}
		x.log.InfoContext(ctx, "vote deferred by the HandoffView residence rule", "round", proposal.Block.Round)
		return nil
	}
	if err := x.castVote(ctx, proposal.Block, execStateId); err != nil {
		return err
	}
	// if everything goes fine, but the node is in recovery state, then clear it
	// most likely ended up here because proposal was late and votes arrived before
	if x.recovery.Clear() != nil {
		x.log.DebugContext(ctx, "clearing recovery state on proposal")
	}
	return nil
}

// requestInFlight reports whether block or one of its ancestors that is not committed yet carries a shard request.
func (x *ConsensusManager) requestInFlight(block *drctypes.BlockData) bool {
	committed := x.blockStore().CommittedRound()
	for block != nil && block.Round > committed {
		if block.Payload != nil && len(block.Payload.Requests) > 0 {
			return true
		}
		if block.Qc == nil {
			return false
		}
		parent, err := x.blockStore().Block(block.Qc.GetRound())
		if err != nil {
			return false
		}
		block = parent.BlockData
	}
	return false
}

// castVote signs, stores and sends the vote for an executed proposal.
// WouldVote reports the vote decision this root would make for block, computed but never recorded or signed: the differential handle on
// "the next legal vote" for a checkpoint-started root, which may not cast it until its duties and signer custody are complete (PR 3).
func (x *ConsensusManager) WouldVote(block *drctypes.BlockData, execStateID []byte) error {
	return x.safety.WouldVote(block, execStateID, x.blockStore().GetHighQc(), x.pacemaker.LastRoundTC())
}

func (x *ConsensusManager) castVote(ctx context.Context, block *drctypes.BlockData, execStateId []byte) error {
	if x.checkpointSilent() {
		x.holdBack(func(s *silencedRound) { s.vote = &deferredVote{block: block, stateID: execStateId} })
		return nil
	}
	endStage := x.step.Phase("voteStage")
	err := x.stageVote(block)
	endStage()
	if err != nil {
		return fmt.Errorf("vote withheld: %w", err)
	}
	endSign := x.step.Phase("voteSign")
	voteMsg, err := x.safety.MakeVote(block, execStateId, x.blockStore().GetHighQc(), x.pacemaker.LastRoundTC())
	endSign()
	if err != nil {
		// wait for timeout, if others make progress this node will need to recover
		return fmt.Errorf("failed to sign vote: %w", err)
	}
	if voteMsg.UTB != nil && !x.handover.final.IsZero() && x.handover.signed.IsZero() {
		x.handover.signed = time.Now()
	}
	x.log.InfoContext(ctx, "signed vote", "round", block.Round, "messageID", voteMessageID(voteMsg))
	// stored before it is sent, and not sent if it cannot be stored (see onLocalTimeout); the round then ends by timeout
	endStore := x.step.Phase("voteStore")
	err = x.blockStore().StoreLastVote(voteMsg)
	endStore()
	if err != nil {
		return fmt.Errorf("vote not sent: storing it failed: %w", err)
	}
	x.pacemaker.SetVoted(voteMsg)
	nextLeader, err := x.voteCollector(voteMsg.VoteInfo)
	if err != nil {
		return fmt.Errorf("could not determine next leader to send vote: %w", err)
	}
	x.log.LogAttrs(ctx, logger.LevelTrace, fmt.Sprintf("sending vote to next leader %s, round %d", nextLeader.String(), block.Round))
	x.voteCnt.Add(ctx, 1, attrSetVoteForQC)
	endSend := x.step.Phase("voteSend")
	err = x.sendVote(ctx, voteMsg, nextLeader)
	endSend()
	if err != nil {
		return fmt.Errorf("failed to send vote to next leader: %w", err)
	}
	endBuffered := x.step.Phase("bufferedVotes")
	x.replayVoteBuffer(ctx)
	endBuffered()
	return nil
}

// processQC - handles quorum certificate. A non-nil error means that the QC was not accepted (and recovery was
// requested): the caller must not go on with anything which is based on the QC (execute a proposal, vote, advance
// the round, propose, update the leader).
func (x *ConsensusManager) processQC(ctx context.Context, qc *drctypes.QuorumCert) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.processQC")
	defer span.End()
	defer x.step.Phase("certificate")()
	if qc == nil {
		return nil
	}
	if x.epochAnchor != nil && (qc.VoteInfo == nil || qc.VoteInfo.Epoch != x.epochAnchor.Epoch) {
		return fmt.Errorf("QC is not of the epoch %d of the installed anchor", x.epochAnchor.Epoch)
	}
	if err := x.noteOwnLiveQC(qc); err != nil {
		return err
	}
	var handoff bool
	if parent, err := x.blockStore().Block(qc.GetRound()); err == nil && parent.BlockData.Anchor == nil {
		handoff = parent.BlockData.Payload != nil && len(parent.BlockData.Payload.HandoffRecords) != 0
		if err := drctypes.VerifyTimestampProof(parent.BlockData, qc); err != nil {
			x.log.WarnContext(ctx, "QC timestamp differs from executed block", logger.Error(err))
			if e := x.sendRecoveryRequests(ctx, qc); e != nil {
				x.log.WarnContext(ctx, "timestamp recovery request failed", logger.Error(e))
			}
			return fmt.Errorf("QC of round %d does not match the executed block: %w", qc.GetRound(), err)
		}
	}
	endCommit := x.step.Phase("certificateApply")
	certs, err := x.blockStore().ProcessQc(qc)
	endCommit()
	if x.duties != nil {
		x.duties.kick() // a new committed head: derive its duties off the signing path, before the gate asks
	}
	if err != nil {
		if x.frontier != nil && errors.Is(err, storage.ErrPersistenceUncertain) {
			x.frontier.latchFault(fmt.Errorf("QC of round %d: %w", qc.GetRound(), err))
		}
		phase := "qc-apply"
		if errors.Is(err, storage.ErrUTBBinding) || errors.Is(err, storage.ErrUTBRetention) {
			phase = "utb-apply"
			x.noteHandoffStall(handoffStallUTBApply)
		}
		x.log.WarnContext(ctx, "failure to process QC triggers recovery", "phase", phase, logger.Error(err), monitoring.Event(monitoring.EvRootRecovery))
		if e := x.sendRecoveryRequests(ctx, qc); e != nil {
			x.log.WarnContext(ctx, "sending recovery requests failed", logger.Error(e))
		}
		return fmt.Errorf("QC of round %d not accepted: %w", qc.GetRound(), err)
	}
	if x.closure.active.Load() != nil {
		x.syncClosurePreparation(ctx)
	}
	if handoff {
		x.log.InfoContext(ctx, "handoff proposal certified", "epoch", qc.VoteInfo.Epoch, "round", qc.GetRound())
	}
	if x.log.Enabled(ctx, slog.LevelDebug) {
		for _, cert := range certs {
			x.log.DebugContext(ctx, "shard certificate committed", logger.Shard(cert.Partition, cert.Shard),
				slog.Uint64("sealRound", cert.UC.GetRootRoundNumber()), slog.Uint64("nextRound", cert.Technical.Round),
				slog.String("blockHash", fmt.Sprintf("%x", cert.UC.InputRecord.BlockHash)))
		}
	}
	x.forgetOrderedRetirements()
	x.forgetResolvedRejections()
	endOpening := x.step.Phase("committedOpening")
	x.observeVR() // the residence rule's clock starts when this root first holds a committed opening
	endOpening()
	x.noteHandoffFinal()
	// a checkpoint-started root that follows consensus names the rounds it owes from its own commits, not only from installs
	x.continueBackfill(ctx)
	endHandOver := x.step.Phase("certificateSenderWait")
	handedOver := x.handOverCertificates(ctx, certs)
	endHandOver()
	if !handedOver {
		return nil // node is exiting certificates have been stored and we are done
	}

	if !x.pacemaker.AdvanceRoundQC(ctx, qc) {
		return nil
	}

	// in the "DiemBFT v4" pseudocode the process_certificate_qc first calls
	// leaderSelector.Update and after that pacemaker.AdvanceRound - we do it the
	// other way around as otherwise current leader goes out of sync with peers...
	if err := x.leaderSelector.Update(qc, x.pacemaker.GetCurrentRound(), x.blockStore().Block); errors.Is(err, leader.ErrNotConsecutive) {
		// a timed-out round precedes the QC: no election, the next leader is the round-robin fallback on every node
		x.log.DebugContext(ctx, "leader selector not updated", logger.Error(err))
	} else if err != nil {
		x.log.ErrorContext(ctx, "failed to update leader selector", logger.Error(err))
	}
	return nil
}

func shouldSendCertificateBatch(profile uint64, certs []*certification.CertificationResponse) bool {
	return len(certs) > 0 || profile != storage.ProfileHandoff
}

// admitTCParent processes the high QC of a carried timeout certificate before the certificate is used, and reports whether this root has a
// parent at least as new as it for a proposal in the round the certificate ends. A QC not newer than the high QC is not looked at (its
// block may be pruned). A newer one whose block is present goes through the normal QC path; one whose block is missing is not chased
// here: no recovery is started for it and the root does not propose on an older parent. The timeout vote is registered as ever, and the
// recovery of the outer high QC and the pacemaker timeouts bring the progress (#1210).
func (x *ConsensusManager) admitTCParent(ctx context.Context, tc *drctypes.TimeoutCert) (parentKnown bool, _ error) {
	if tc == nil || tc.Timeout == nil || tc.Timeout.HighQc == nil {
		return true, nil
	}
	nested := tc.Timeout.HighQc
	if cur := x.blockStore().GetHighQc(); cur != nil && nested.GetRound() <= cur.GetRound() {
		return true, nil
	}
	if _, err := x.blockStore().Block(nested.GetRound()); err != nil {
		return false, nil
	}
	if err := x.processQC(ctx, nested); err != nil {
		return false, fmt.Errorf("timeout certificate high QC: %w", err)
	}
	return true, nil
}

// processTC - handles timeout certificate. It reports whether the round was advanced by it and the certificate is durable: only then may
// this root act as the leader of the entered round (a proposal signed on a round entry that a restart would forget could be followed by
// another one for the same round, #1210). The round is advanced regardless of a failed write, as before.
func (x *ConsensusManager) processTC(ctx context.Context, tc *drctypes.TimeoutCert) (entered bool) {
	_, span := x.tracer.Start(ctx, "ConsensusManager.processTC")
	defer span.End()
	defer x.step.Phase("certificate")()
	if tc == nil {
		return false
	}
	if x.validateTimeoutCert(tc) != nil {
		return false
	}
	durable := true
	if err := x.blockStore().ProcessTc(tc); err != nil {
		// the TC is used anyway, only storing it failed
		durable = false
		x.log.WarnContext(ctx, "processing timeout certificate", logger.Error(err))
	}
	if x.pacemaker.AdvanceRoundTC(ctx, tc) {
		if !durable {
			x.log.WarnContext(ctx, "not proposing on a round entered by a timeout certificate that was not stored", "round", x.pacemaker.GetCurrentRound())
		}
		return durable
	}
	return false
}

/*
sendCertificates reads UCs produced by processing QC and makes them available for
validator via certResultCh chan (returned by CertificationResult method).
The idea is not to block CM until validator consumes the certificates, ie to
send the UCs in an async fashion.
*/
func (x *ConsensusManager) sendCertificates(ctx context.Context) error {
	return x.sendCertificatesUntil(ctx, nil)
}

// certificateDrainBound bounds how long a stopping worker spends delivering the certificates it still holds (#1086).
const certificateDrainBound = time.Second

// sendCertificatesUntil is sendCertificates that also ends when drain is closed: the worker stops at an in-process epoch switch
// (#1086). It then delivers what it holds, the certificates of the commit that ended the epoch among them, within a bound, and
// returns nil; a restart would lose them, the switch need not.
func (x *ConsensusManager) sendCertificatesUntil(ctx context.Context, drain <-chan struct{}) error {
	// pending certificates, to be consumed by the validator.
	// access to it is "serialized" ie we either update it with
	// new certs sent by CM or we feed it's content to validator
	certs := make(map[types.PartitionShardID]*certification.CertificationResponse)

	feedValidator := func(ctx context.Context) chan struct{} {
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			for key, uc := range certs {
				select {
				case x.certResultCh <- uc:
					delete(certs, key)
				case <-ctx.Done():
					return
				}
			}
		}()
		return stopped
	}

	stopFeed := func() { /* init to NOP */ }
	for {
		select {
		case nm := <-x.ucSink:
			stopFeed()
			// NB! if previous UC for given system hasn't been consumed yet we'll overwrite it!
			// this means that the validator sees newer UC than expected and goes into recovery,
			// rolling back pending block proposal?
			for _, uc := range nm {
				certs[types.PartitionShardID{PartitionID: uc.Partition, ShardID: uc.Shard.Key()}] = uc
			}
			feedCtx, cancel := context.WithCancel(ctx) // #nosec G118 cancel is called via stopFeed closure
			stopped := feedValidator(feedCtx)
			stopFeed = func() {
				cancel()
				<-stopped
			}
		case <-drain:
			stopFeed()
			select {
			case nm := <-x.ucSink: // the batch of the last commit, if the loop handed it over just before it stopped
				for _, uc := range nm {
					certs[types.PartitionShardID{PartitionID: uc.Partition, ShardID: uc.Shard.Key()}] = uc
				}
			default:
			}
			bound := time.NewTimer(certificateDrainBound)
			defer bound.Stop()
			for _, uc := range certs {
				select {
				case x.certResultCh <- uc:
				case <-bound.C:
					x.log.WarnContext(ctx, "certificates of the old epoch not delivered at the in-process epoch switch", "left", len(certs))
					return nil
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

/*
replayVoteBuffer processes buffered votes. When method returns the buffer should be empty.
*/
func (x *ConsensusManager) replayVoteBuffer(ctx context.Context) {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.replayVoteBuffer")
	defer span.End()

	voteCnt := len(x.voteBuffer)
	if voteCnt == 0 {
		return
	}

	// The votes are replayed from a detached snapshot: replaying (or the QC a vote carries) can start a new recovery,
	// whose trigger vote is buffered again, and that buffer must not be cleared together with the replayed votes.
	snapshot := make([]*abdrc.VoteMsg, 0, voteCnt)
	for _, v := range x.voteBuffer {
		snapshot = append(snapshot, v)
	}
	for _, v := range x.voteVariants {
		snapshot = append(snapshot, v)
	}
	clear(x.voteBuffer)
	clear(x.voteVariants)

	x.log.DebugContext(ctx, fmt.Sprintf("replaying %d buffered votes", voteCnt))
	var errs []error
	for _, v := range snapshot {
		if err := x.handleVote(ctx, v, true); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) > 0 {
		// log the error(s) rather than return them as failing to process buffered
		// votes is not critical from the callers POV, but we want to have this info
		// for debugging
		err := errors.Join(errs...)
		x.log.WarnContext(ctx, fmt.Sprintf("out of %d buffered votes %d caused error on replay", voteCnt, len(errs)), logger.Error(err))
		span.RecordError(err)
	}

	// votes for a round which is still in the future were buffered again by the replay: they are dropped as before
	// (votes are buffered for one round only), unless the replay started a recovery which they belong to
	if !x.recovery.InRecovery() {
		clear(x.voteBuffer)
		clear(x.voteVariants)
	}
}

// errRoundOverflow is returned when the successor of a round does not exist in uint64.
var errRoundOverflow = errors.New("round has no successor")

// proposalLeader uses the proposal QC (or the installed epoch anchor). A
// local proposal chooses its admissible HighQC before this lookup, also on TC.
func (x *ConsensusManager) proposalLeader(round uint64, qc *drctypes.QuorumCert) (peer.ID, error) {
	var parent *drctypes.RoundInfo
	if qc != nil {
		if qc.VoteInfo == nil {
			return "", drctypes.ErrLeaderState
		}
		parent = qc.VoteInfo
	}
	return x.leaderOn(round, parent, false)
}

// voteCollector routes using X as the prospective certified parent, even
// when its execution has made a newer consecutive pair than its own parent.
func (x *ConsensusManager) voteCollector(v *drctypes.RoundInfo) (peer.ID, error) {
	if v.RoundNumber == math.MaxUint64 {
		return "", errRoundOverflow
	}
	return x.leaderOn(v.RoundNumber+1, v, false)
}

func (x *ConsensusManager) leaderOn(round uint64, parent *drctypes.RoundInfo, predict bool) (peer.ID, error) {
	e, ok := x.leaderSelector.(*leader.EpochReputation)
	if !ok {
		return x.leaderSelector.GetLeaderForRound(round)
	}
	if parent == nil {
		if x.epochAnchor == nil {
			return "", ErrReputationProfile
		}
		return e.LeaderForParent(nil, round)
	}
	b, err := x.blockStore().Block(parent.RoundNumber)
	if err != nil {
		return "", err
	}
	if err = storage.CheckVoteOfBlock(parent, b); err != nil {
		return "", err
	}
	// Governed genesis has a pinned QC but no ordinary history yet.
	if b.ShardState.Leader == nil && (parent.RoundNumber != drctypes.GenesisRootRound || parent.Epoch != drctypes.GenesisRootEpoch) {
		return "", drctypes.ErrLeaderState
	}
	if predict && (b.ShardState.Control == nil || b.ShardState.Control.Phase != "committed") {
		return e.PredictCollector(b.ShardState.Leader, round)
	}
	return e.LeaderForParent(b.ShardState.Leader, round)
}

// A change of certified parent can change either ingress hint in place.
func (x *ConsensusManager) hintParent() *drctypes.QuorumCert {
	if _, ok := x.leaderSelector.(*leader.EpochReputation); ok {
		return x.blockStore().GetHighQc()
	}
	return nil
}

func (x *ConsensusManager) leaderAfter(round uint64) (peer.ID, error) {
	if round == math.MaxUint64 {
		return "", errRoundOverflow
	}
	var parent *drctypes.RoundInfo
	if qc := x.hintParent(); qc != nil {
		parent = qc.VoteInfo
	}
	return x.leaderOn(round+1, parent, true)
}

// recoveryRunStart reports the first slot of a recovery run, for a selector that has them.
func (x *ConsensusManager) recoveryRunStart(round uint64) bool {
	r, ok := x.leaderSelector.(interface{ RecoveryRunStart(round uint64) bool })
	return ok && r.RecoveryRunStart(round)
}

// Ingress hints expire when the parent, round or trust base changes.
// Recovery and epoch installation also clear them. Retry missing hints.
func (x *ConsensusManager) refreshProposers() {
	round, gen := x.pacemaker.GetCurrentRound(), x.trustBaseStore.VerifyGeneration() // the generation before the lookups that depend on it
	qc := x.hintParent()
	if p := x.proposers.Load(); p != nil && p.parent == qc && p.round == round && p.storeGen == gen && p.ids[0] != "" && p.ids[1] != "" {
		return
	}
	l, err := x.proposalLeader(round, qc)
	next, nextErr := x.leaderAfter(round)
	x.proposers.Store(&proposerSet{round: round, parent: qc, storeGen: gen, ids: [2]peer.ID{leaderIf(err == nil, l), leaderIf(nextErr == nil, next)}})
}

func (x *ConsensusManager) processNewRoundEvent(ctx context.Context) {
	if x.checkpointSilent() {
		x.holdBack(func(s *silencedRound) { s.propose = true })
		return
	}
	// A historical QC can advance the pacemaker between two join steps.
	if a := x.recovery.active; a != nil && a.state == nil && x.CurrentRound() <= x.recovery.ToRound() {
		return
	}
	trace, leading := x.step, false
	if !trace.Is("proposalBuild") { // else the collection's step, which began with the certificate, goes on
		var done func(context.Context, bool, ...slog.Attr)
		trace, done = x.beginStep("proposalBuild")
		defer func() { done(ctx, leading, slog.Uint64("round", x.pacemaker.GetCurrentRound())) }()
	}
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.processNewRoundEvent")
	defer span.End()
	round := x.pacemaker.GetCurrentRound()

	highQc := x.blockStore().GetHighQc()
	l, err := x.proposalLeader(round, highQc)
	if err != nil {
		x.log.WarnContext(ctx, "cannot establish proposal parent or leader", logger.Error(err))
		return
	}
	if l != x.id {
		x.log.InfoContext(ctx, fmt.Sprintf("new round start, not leader, awaiting proposal from %s", l.ShortString()))
		return
	}
	leading = true

	// Check before taking requests out of the buffer. The signing path reserves
	// the proposal atomically after constructing and validating its final payload.
	endRecord := trace.Phase("proposalRecordRead")
	prior, err := x.safety.proposalRecord()
	endRecord()
	if err != nil {
		x.log.WarnContext(ctx, "cannot read durable proposal record", "round", round, logger.Error(err))
		return
	}
	if prior.Covers(x.trustBase.Load().Epoch, round) {
		x.log.WarnContext(ctx, "not proposing, proposal slot already reserved", "round", round, "reservedEpoch", prior.Epoch, "reservedRound", prior.Round)
		return
	}

	x.leaderCnt.Add(ctx, 1)
	// x.log.InfoContext(ctx, "new round start, node is leader")

	// Extend the exact parent used for the leader check above.
	var branch uint64
	switch {
	case highQc != nil:
		branch = highQc.GetRound()
	case x.epochAnchor != nil:
		branch = x.epochAnchor.Slot
	}
	endShards := trace.Phase("shardStates")
	// find shards with T2 timeouts
	profile := x.params.NetworkProfileVersion
	if profile == 0 {
		profile = storage.ProfileLegacy
	}
	oldSuffix := false
	if profile == storage.ProfileHandoff && highQc != nil {
		oldSuffix, err = x.blockStore().SuffixParent(highQc.GetRound(), x.trustBase.Load().Epoch)
		if err != nil {
			x.log.WarnContext(ctx, "cannot establish parent control state", logger.Error(err))
			return
		}
	}
	// The shards whose configuration switches in this very block are computed from the exact proposal parent before any timeout or view
	// is resolved and before any payload is selected: they get neither a request nor a T2 timeout request (the executor refuses a block
	// that carries one), and a view of theirs is never asked for.
	var switching storage.ShardSet
	if !oldSuffix {
		if highQc != nil || x.epochAnchor != nil {
			if switching, err = x.blockStore().SwitchingShardsForBlock(branch, round); err != nil {
				x.log.WarnContext(ctx, "cannot establish the shards that switch configuration in the proposal", logger.Error(err))
				return
			}
			x.irReqBuffer.Drop(switching)
		}
	}
	// Requests and timeouts are selected on one snapshot: the exact parent and the certificate the proposal carries for it. Whatever this
	// root has committed besides that does not enter.
	parents, err := x.blockStore().RequestParents(branch, highQc)
	if err != nil {
		x.log.WarnContext(ctx, "cannot read the shard states of the proposal parent", logger.Error(err))
		return
	}
	resolver := x.resolver()
	if resolver != nil {
		resolver = resolver.ForParent(ProposalParents(parents))
	}
	var timedOutShards []*storage.ShardInfo
	// A recovery run's first proposal carries no T2 timeout requests (rev's binding note on #886): any stall has burned past T2, so it would
	// time out every shard, and a retained request reaching this leader for the next slot would lose to that pending change and wait for
	// the next live run. A leader-local choice of payload: validity does not change.
	if !oldSuffix && !x.recoveryRunStart(round) {
		if resolver != nil {
			timedOutShards, err = x.t2Timeouts.GetT2TimeoutsView(round, parents, resolver, switching)
		} else {
			timedOutShards, err = x.t2Timeouts.GetT2Timeouts(round, parents, switching)
		}
	}
	if err != nil {
		// error here is not fatal, still make a proposal, hopefully the next node will generate timeout
		// requests for partitions this node failed to query
		x.log.WarnContext(ctx, "failed to check timeouts for some partitions", logger.Error(err))
	}
	endShards()
	payload := &drctypes.Payload{}
	if profile == storage.ProfileHandoff {
		payload.Version = profile
	}
	parentQC := highQc
	var handoffRecords [][]byte
	if profile == storage.ProfileHandoff && !oldSuffix {
		source := func(round uint64, parentQC *drctypes.QuorumCert) ([][]byte, error) {
			return x.handoffRecordsForRoundCtx(ctx, round, parentQC)
		}
		if x.handoffSource != nil {
			source = x.handoffSource
		}
		endRecords := trace.Phase("handoffRecords")
		handoffRecords, err = source(round, parentQC)
		endRecords()
		if err != nil {
			if parent, perr := x.blockStore().Block(parentQC.GetRound()); perr == nil && parent != nil && storage.EndorsedHandoffExpired(parent.ShardState.Control, round) {
				x.logExpiryAbortFault(ctx, "cannot construct mandatory handoff Abort", round, parent.ShardState.Control, err)
				return
			}
			x.log.WarnContext(ctx, "cannot propose root handoff record", logger.Error(err))
			return
		}
		if err := ctx.Err(); err != nil {
			x.log.InfoContext(ctx, "proposal construction stopped", logger.Error(err))
			return
		}
		if h6HooksEnabled {
			if hold, _ := h6CommitGate(handoffRecords); hold {
				handoffRecords = nil
			}
		}
	}
	var parentAnchor *drctypes.EpochAnchor
	if x.epochAnchor != nil && parentQC == nil {
		parentAnchor = x.epochAnchor
	}
	// the parent of the epoch's first block is its anchor, which has no QC: the closure duty starts exactly there
	var parentRound uint64
	switch {
	case parentAnchor != nil:
		parentRound = parentAnchor.Slot
	case parentQC != nil:
		parentRound = parentQC.GetRound()
	}
	endPayload := trace.Phase("payload")
	var closures []drctypes.PosControl
	if profile == storage.ProfileHandoff && !oldSuffix && (parentQC != nil || parentAnchor != nil) {
		// a closed epoch's CloseLiability is mandatory in the first ordinary block after its freeze, and in every block until it is in
		closures, err = x.blockStore().ClosureControls(parentRound, x.trustBase.Load().Epoch, round)
		if err != nil {
			x.log.WarnContext(ctx, "cannot build the mandatory closure of the proposal", logger.Error(err))
			return
		}
	}
	parent, err := x.blockStore().Block(parentRound)
	if err != nil {
		x.log.WarnContext(ctx, "cannot read proposal parent timestamp", logger.Error(err))
		return
	}
	timestamp := proposalTimestamp(x.safety.now(), parent.EarliestChildTime())
	if oldSuffix && x.blockStore().DerivedRules() { // the time stands still from the final handoff record on (storage.ErrHandoffSuffixTime)
		timestamp = parent.BlockData.Timestamp
	}
	block := &drctypes.BlockData{
		Version:   types.Version(profile),
		Author:    x.id.String(),
		Round:     round,
		Epoch:     x.trustBase.Load().Epoch,
		Timestamp: timestamp,
		Payload:   payload,
		Qc:        parentQC,
		Anchor:    parentAnchor,
	}
	mustAbort := !oldSuffix && storage.EndorsedHandoffExpired(parent.ShardState.Control, round)
	if mustAbort && len(handoffRecords) == 0 {
		x.logExpiryAbortFault(ctx, "cannot propose mandatory handoff Abort", round, parent.ShardState.Control, storage.ErrHandoffExpiryRequired)
		return
	}
	if len(handoffRecords) != 0 {
		// A handoff record is ordered only if this root's own executor admits the block (#1306): every root refuses a block whose record its
		// rules refuse, so re-proposing it would time out every round. A refused record is left out and the block is an ordinary one.
		payload.HandoffRecords = handoffRecords
		payload.PosControls = slices.Clone(closures)
		endTrial := trace.Phase("handoffTrial")
		if mustAbort {
			err := x.admitOwnHandoff(ctx, block)
			endTrial()
			if err != nil {
				x.logExpiryAbortFault(ctx, "mandatory handoff Abort refused by local trial", round, parent.ShardState.Control, err)
				return
			}
		} else if x.refusedHandoff(handoffRecords, round) || x.admitOwnHandoff(ctx, block) != nil {
			payload.HandoffRecords, payload.PosControls = nil, nil
			handoffRecords = nil
		}
		endTrial()
	}
	var leftOut []*drctypes.IRChangeReq
	ordinary := false // a turn that request_misses.go counts
	if len(handoffRecords) == 0 && !oldSuffix {
		var ok, frozen bool
		if payload, frozen, ok = x.ordinaryPayload(ctx, round, parents, timedOutShards, resolver, profile, parentQC); !ok {
			return
		}
		leftOut, ordinary = x.irReqBuffer.Waiting(), !frozen
		payload.PosControls = append(slices.Clone(closures), payload.PosControls...)
		block.Payload = payload
	}
	proposalMsg := &abdrc.ProposalMsg{
		Block:       block,
		LastRoundTc: x.pacemaker.LastRoundTC(),
	}
	// every root refuses a proposal frame over abdrc.MaxProposalFrame before reading it (#1113): the change requests that do not fit are
	// left out, before the controls are ordered, since a control is placed only if the block it joins executes (a request in the block can
	// change what a control finds), so the requests the controls were judged with are the ones the block carries
	dropped, err := fitProposal(proposalMsg, abdrc.MaxProposalFrame-proposalSignatureRoom-proposalControlRoom, timedOutShards)
	for _, r := range dropped {
		x.log.WarnContext(ctx, "change request left out of the proposal: the proposal frame limit", logger.Shard(r.Partition, r.Shard))
	}
	if err != nil {
		x.log.WarnContext(ctx, "cannot propose within the proposal frame limit", logger.Error(err))
		return
	}
	if profile == storage.ProfileHandoff && !oldSuffix && parentQC != nil && len(payload.PosControls) < drctypes.MaxPosControls {
		x.orderRejection(ctx, block, parentRound)
		x.orderSubmittedControl(ctx, block)
		x.orderRetirements(ctx, block, parentRound)
		x.orderPoPRequest(ctx, block)
		x.orderHandoffView(ctx, block)
	}
	if size, err := encodedSize(proposalMsg); err != nil || size > abdrc.MaxProposalFrame-proposalSignatureRoom {
		x.log.WarnContext(ctx, "cannot propose within the proposal frame limit: the ordered controls do not fit", "size", size, logger.Error(err))
		return
	}
	// a stopped worker signs nothing: the construction may have waited (an evidence fetch, #1381 review)
	if err := ctx.Err(); err != nil {
		x.log.InfoContext(ctx, "proposal construction stopped before signing", logger.Error(err))
		return
	}
	if err := x.blockStore().PinProposal(block); err != nil {
		x.log.WarnContext(ctx, "cannot serve proposal witnesses", logger.Error(err))
		return
	}
	endPayload()
	// Safety validates and reserves the exact proposal before signing.
	endSign := trace.Phase("proposalSign")
	err = x.safety.Sign(proposalMsg.Block.Epoch, proposalMsg)
	endSign()
	if err != nil {
		x.log.WarnContext(ctx, "failed to send proposal message, signing failed", logger.Error(err))
		return
	}
	// broadcast proposal message (also to self)
	span.AddEvent(proposalMsg.Block.String())
	if len(payload.HandoffRecords) != 0 {
		x.log.InfoContext(ctx, "broadcasting handoff proposal", "epoch", block.Epoch, "round", block.Round, "records", len(payload.HandoffRecords))
	}
	x.log.LogAttrs(ctx, slog.LevelDebug, "broadcast proposal", logger.Data(proposalMsg.Block.String()))

	defer trace.Phase("proposalSend")()
	sendTo := make(map[peer.ID]struct{})
	addAll(sendTo, x.Validators())
	// the roots of the staged successor follow the committed chain from the intent's derivation on (a joiner derives the handoff intent from
	// committed state itself, VT-09): they are sent the proposals too, and sign nothing
	addAll(sendTo, x.stagedRootPeers())
	if err = x.net.Send(network.WithSendWatch(ctx, &x.sends), proposalMsg, slices.Collect(maps.Keys(sendTo))...); err != nil {
		x.log.WarnContext(ctx, "error on broadcasting proposal message", logger.Error(err))
	} else {
		x.noteProposal() // signed and sent (unicity_root_proposals_total)
	}
	if ordinary {
		x.noteRequests(time.Now(), x.certifiedShardRound, proposalMsg.Block.Payload.Requests, append(leftOut, dropped...))
	}
	for _, cr := range proposalMsg.Block.Payload.Requests {
		x.proposedCR.Add(ctx, 1, observability.Shard(cr.Partition, cr.Shard, attribute.String("reason", cr.CertReason.String())))
	}
}

// ordinaryPayload is the payload of a proposal that orders no handoff record: the buffered change requests and the T2 timeouts, without
// the stale ones and, while the EVM is frozen, without the EVM shard's. ok is false when it cannot be built (logged).
func (x *ConsensusManager) ordinaryPayload(ctx context.Context, round uint64, parents *storage.RequestParents, timedOutShards []*storage.ShardInfo,
	resolver ViewResolver, profile uint64, parentQC *drctypes.QuorumCert) (_ *drctypes.Payload, evmFrozen, ok bool) {
	var payload *drctypes.Payload
	x.irReqBuffer.choose = x.requestChoice(round, parentQC)
	if resolver != nil {
		var perr error
		if payload, perr = x.irReqBuffer.GeneratePayloadView(round, timedOutShards, resolver, x.irReqVerifier); perr != nil {
			x.log.WarnContext(ctx, "cannot resolve the request views of the proposal", logger.Error(perr))
			return nil, false, false
		}
	} else {
		// buffered requests were verified against the state at the time they arrived, a commit since then can have made them
		// stale - leave out the requests the validators (this node included) would reject
		payload = x.irReqBuffer.GeneratePayload(timedOutShards, func(r *drctypes.IRChangeReq) error { return x.requestStillValid(round, parents, r) })
	}
	if profile == storage.ProfileHandoff {
		payload.Version = profile
		if parentQC != nil {
			frozen, active, err := x.blockStore().FrozenShardForBlock(parentQC.GetRound(), round)
			if err != nil {
				x.log.WarnContext(ctx, "cannot establish frozen EVM shard", logger.Error(err))
				return nil, false, false
			}
			evmFrozen = active
			if active {
				kept := payload.Requests[:0]
				for _, req := range payload.Requests {
					if req != nil && frozen == (types.PartitionShardID{PartitionID: req.Partition, ShardID: req.Shard.Key()}) {
						continue
					}
					kept = append(kept, req)
				}
				payload.Requests = kept
			}
		}
	}
	return payload, evmFrozen, true
}

func (x *ConsensusManager) onStateReq(ctx context.Context, req *abdrc.StateRequestMsg) error {
	// A root that only looks for the block of its own lock answers: two such roots can hold what the other one needs.
	if target := x.recovery.currentTarget(); target.qc != nil && !target.lock {
		return fmt.Errorf("node is in recovery: %s", x.recovery)
	}
	peerID, err := peer.Decode(req.NodeId)
	if err != nil {
		return fmt.Errorf("invalid receiver identifier %q: %w", req.NodeId, err)
	}
	stateMsg, err := x.blockStore().RecoveryAnswer(req.Round)
	if err != nil {
		return fmt.Errorf("creating state message: %w", err)
	}
	if err = x.net.Send(ctx, stateMsg, peerID); err != nil {
		return fmt.Errorf("failed to send state response message: %w", err)
	}
	return nil
}

// A reply can name an anchor we have already left. In that case the
// checkpoint in the reply is discarded. Only the installed epoch identity
// matters. A checkpoint that can become the replay base still has to pass
// the full snapshot verification.
type recoverySource struct{ manager *ConsensusManager }

func (s recoverySource) RootAnchor() *drctypes.EpochAnchor { return s.manager.epochAnchor }

func (s recoverySource) VerifyRecoveryAnchor(h *abdrc.CommittedBlock) error {
	store := s.manager.blockStore()
	if h.GetRound() < store.CommittedRound() && s.manager.matchesInstalledAnchor(h.Anchor) {
		return nil
	}
	return store.VerifyRecoveryAnchor(h)
}

// Locally retained votes are restored synchronously before the loop starts.
func (x *ConsensusManager) onStateResponse(ctx context.Context, rsp *abdrc.StateMsg) error {
	return x.acceptAnswer(ctx, &recoveryAnswer{state: rsp})
}

func (x *ConsensusManager) acceptAnswer(ctx context.Context, a *recoveryAnswer) (rErr error) {
	rsp := a.state
	defer x.recovery.finishRequests()
	defer x.handover.arrivesFrom(certificateRecovery)()
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.onStateResponse")
	defer span.End()
	x.log.LogAttrs(ctx, logger.LevelTrace, "received state response; recoveryState: "+x.recovery.String())
	_, done := x.beginStep("recovery")
	defer func() { done(ctx, true, slog.Uint64("round", x.pacemaker.GetCurrentRound())) }()
	target := x.recovery.currentTarget()
	if target.qc == nil {
		// we do send out multiple state recovery request so do not return error when we ignore the ones after successful recovery...
		return nil
	}
	if a.rank == 0 {
		if x.epochAnchor != nil && !x.recoveryProfile2 {
			return fmt.Errorf("recovery response verification failed: %w", abdrc.ErrRecoveryEpoch)
		}
		var verifyErr error
		if x.recoveryProfile2 {
			if x.recoveryHistory == nil {
				return fmt.Errorf("recovery response verification failed: %w", abdrc.ErrHistoricalTrustBase)
			}
			verifyErr = rsp.VerifyWithAnchorSigning(x.params.HashAlgorithm, x.trustBase.Load(), x.stateHistory(), recoverySource{x}, x.trustBaseStore, x.trustBaseStore.GenesisPin())
		} else {
			verifyErr = rsp.VerifySigning(x.params.HashAlgorithm, x.trustBase.Load(), x.trustBaseStore, x.trustBaseStore.GenesisPin())
		}
		if err := verifyErr; err != nil {
			return fmt.Errorf("recovery response verification failed: %w", err)
		}
		// every certificate of the verified state is judged before anything is installed or signed: a jump carries this root over rounds whose
		// certificates it never processes live, and they are where a copy of its custody home sees the votes its original made after the copy
		if err := x.noteOwnState(rsp); err != nil {
			return fmt.Errorf("recovery state held: %w", err)
		}
		a.rank = a.ahead()
	}
	// Verify and account for the complete reply above, but install only
	// the replay selected against our own committed position.
	goal, step := x.recoveryGoal(target, rsp)
	replay, err := x.blockStore().PrepareRecovery(rsp, goal.GetRound())
	if err != nil {
		return fmt.Errorf("recovery head: %w", err)
	}
	if step {
		replay.AdvanceFrom = x.blockStore().CommittedRound()
	}
	rsp = replay.State
	if active := x.recovery.active; active != nil {
		if a.rank > active.rank && (x.recovery.waiting == nil || a.rank > x.recovery.waiting.rank) {
			x.recovery.waiting = a
		}
		return nil
	}
	a.batch = x.recovery.cached
	a.batch.store = x.blockStore()
	pull, err := x.preparePull(a, replay)
	if err != nil {
		return err
	}
	if pull != nil {
		if a.localOnly {
			return errRecoveryNeedsPeer
		}
		if a.done != nil {
			worker, cancel := context.WithCancel(ctx)
			a.cancel = cancel
			x.recovery.active = a
			go func() { a.done <- pull(worker) }()
			return nil
		}
		if err := pull(ctx); err != nil {
			return err
		}
	}
	replay.Witnesses, replay.Companion = a.batch.data, a.companion
	evidence := x.checkedEvidence(ctx, a.evidence)
	if x.stageRecovery != nil {
		err = x.stageRecovery(replay, goal)
	} else {
		err = x.validateRecoveryState(replay, goal, evidence)
	}
	if err != nil {
		return fmt.Errorf("recovery state validation failed: %w", err)
	}
	recoveryWriteStarted := true
	defer func() {
		if !recoveryWriteStarted || rErr == nil {
			return
		}
		rErr = x.recoveryWriteError(rErr)
	}()
	var blockStore *storage.BlockStore
	// The head commits a source log this root may not retain in full (the records committed while it was away): complete it from the
	// other roots before the head replaces the root, while the store is still untouched, or the first record past the head finds a gap.
	if rsp.CommittedHead.Anchor == nil {
		if err := x.blockStore().EnsureRecordPrefix(ctx, rsp.CommittedHead); err != nil {
			recoveryWriteStarted = false
			return fmt.Errorf("recovery, source log of the committed head: %w", err)
		}
	}
	// the staging authenticated the head that names the evidence: it is bound to its body id now, before the head is replaced and the replay
	// reads it. A failed promotion replaces nothing (the evidence writes are content-checked and idempotent: no uncertain state to latch).
	if err := x.promoteRecoveryEvidence(evidence); err != nil {
		recoveryWriteStarted = false
		return err
	}
	// The round this store stands at before the head replaces it: the head's install commits it together with the fact that a head above
	// below+1 was reached over rounds this store never executed, so a crash cannot separate the two and a restart cannot claim a jump was
	// replayed. A failed write writes neither, and the recovery fails closed.
	_, below := x.blockStore().CommittedPosition()
	checkpointBefore := x.checkpointJumpPosition()
	// The voting gate opens again once the new store is in place, or if the state is refused before any write. After a failed write it stays
	// closed: the store in memory is no longer the one on disk, and the process ends.
	x.voting.setInstalling(true)
	blockStore, err = x.blockStore().InstallReplay(replay, below)
	if err != nil {
		if errors.Is(err, storage.ErrRefusedBeforeWrite) {
			// The state was refused before the first write: the store is untouched, so there is no uncertainty to latch.
			recoveryWriteStarted = false
			x.voting.setInstalling(false)
		}
		return fmt.Errorf("recovery, new block store init failed: %w", err)
	}
	if x.params.NetworkProfileVersion == storage.ProfileHandoff {
		if err := configureHandoffAuthorities(blockStore, x.trustBase.Load(), x.epochAnchor, x.q3, x.recoveryHistory); err != nil {
			return fmt.Errorf("recovery: %w", err)
		}
	}
	// create new verifier; it executes the recovery blocks below, so it must already select the view-aware branch (a weighted EVM assignment has no unit
	// request context on its ShardInfo: under the legacy dispatch every change request of that shard is refused, and the recovering node never catches up)
	reqVerifier, err := x.recoveryVerifier(blockStore)
	if err != nil {
		return fmt.Errorf("verifier construction failed: %w", err)
	}
	// the replacement store executes the recovery blocks and then the live ones: it needs the control collaborators of the one it replaces
	blockStore.SetPosServices(x.blockStore().PosServices())
	if x.vr != nil {
		blockStore.CopyObserversFrom(x.blockStore())
	}
	blockStore.SetLeaderInputs(x.blockStore().LeaderInputs())
	blockStore.SetLockRound(x.safety.storage.GetHighestQcRound)
	if err := blockStore.ValidateQualityReplay(); err != nil {
		return err
	}
	blockStore.SetSuccessorRequestHistory(x.blockStore().SuccessorRequestHistory())
	if x.utbPrevious != nil {
		blockStore.SetUTBBinding(utbBindingFor(x.utbSigningConfig(), blockStore, x.utbPrevious, x.utbProfile))
		blockStore.SetUTBRetention(timedUTBRetention(func() *ConsensusManager { return x },
			utbRetentionFor(x.utbSigningConfig(), x.trustBaseStore, blockStore, x.utbStore, x.log)))
	}
	x.replayStore = blockStore
	defer func() { x.replayStore = nil }()
	recoveryRound := blockStore.GetHighQc().GetRound()
	if a := blockStore.RootAnchor(); a != nil && recoveryRound < a.Slot {
		recoveryRound = a.Slot
	}
	// A running root can already be in a later round, entered by a timeout certificate or the certificate of the round before. It stays there
	// with the votes it has collected: it must not propose in a round it has left. The certificates of the replay below move it on. At a start,
	// also that of the next epoch, it is in no round yet.
	if x.pacemaker.GetCurrentRound() <= recoveryRound {
		x.pacemaker.Reset(ctx, recoveryRound, nil, nil)
	}

	for i, block := range rsp.Pending {
		// if received block has QC then process it first as with a block received normally
		if block.Qc != nil {
			if _, err = blockStore.ProcessQc(block.Qc); err != nil {
				if i != 0 || !errors.Is(err, storage.ErrCommitFailed) {
					// since history is only kept until the last committed round it is not possible to commit a previous round
					return fmt.Errorf("block %d for round %v add qc failed: %w", i, block.GetRound(), err)
				}
				x.log.DebugContext(ctx, "processing QC from recovery block", logger.Error(err))
			}
			x.pacemaker.AdvanceRoundQC(ctx, block.Qc)
		}
		if _, err = blockStore.AddReplay(block, reqVerifier, replay.Own, replay.Witnesses); err != nil {
			return fmt.Errorf("failed to add recovery block %d: %w", i, err)
		}
		if first := replay.First; first != nil && block.GetRound() == first.CommitQc.GetRound() {
			if _, err := blockStore.ProcessQc(first.CommitQc); err != nil {
				return fmt.Errorf("recovery, first successor commit: %w", err)
			}
			x.pacemaker.AdvanceRoundQC(ctx, first.CommitQc)
		}
	}
	if step {
		if _, err := blockStore.ProcessQc(goal); err != nil {
			return fmt.Errorf("recovery step: %w", err)
		}
		x.pacemaker.AdvanceRoundQC(ctx, goal)
	}
	if replay.Own != nil {
		if _, err := blockStore.ProcessQc(replay.Own); err != nil {
			return fmt.Errorf("recovery, own highest certificate: %w", err)
		}
		x.pacemaker.AdvanceRoundQC(ctx, replay.Own)
	}
	t2TimeoutGen, err := NewT2TimeoutGenerator(x.params)
	if err != nil {
		return fmt.Errorf("recovery T2 timeout generator init failed: %w", err)
	}
	if hook := x.recoveryBeforeSwap.Load(); hook != nil {
		if err := (*hook)(); err != nil {
			return err
		}
	}
	// all ok
	x.storeRef.Store(blockStore)
	x.replayStore = nil
	if x.epochAnchor != nil {
		x.syncClosurePreparation(ctx)
	}
	x.voting.setInstalling(false)
	x.irReqVerifier = reqVerifier
	x.t2Timeouts = t2TimeoutGen
	x.logCheckpointJump(ctx, checkpointBefore)
	// A checkpoint follower that was carried over committed rounds reconstructs the observer's history for them. The install is in place at this
	// point, so the range is bounded by what this root has now committed, and naming it costs nothing: the fetch, the certificate checks and the
	// staging happen in the worker, and the observer's queue holds back the rounds above the gap's start until they are reconstructed
	// (observationReachTx), so the order the head arrived in cannot make its history wrong.
	installedEpoch, installedRound := blockStore.CommittedPosition()
	x.requestBackfill(ctx, installedEpoch, installedRound, rsp.CommittedHead)
	x.observeVR() // a recovered root re-learns its committed opening now
	// nothing derived from the request history before the recovery is served after it without being derived again
	if inv, ok := reqVerifier.RequestHistory().(interface{ Invalidate() }); ok {
		inv.Invalidate()
	}
	// Keep the target and buffered votes while the reply falls short.
	// in the "DiemBFT v4" pseudocode the process_certificate_qc first calls
	// leaderSelector.Update and after that pacemaker.AdvanceRound - we do it the
	// other way around as otherwise current leader goes out of sync with peers...
	if err = x.leaderSelector.Update(x.blockStore().GetHighQc(), x.pacemaker.GetCurrentRound(), x.blockStore().Block); errors.Is(err, leader.ErrNotConsecutive) {
		// not a fault: see the live path, the round-robin fallback applies
		x.log.DebugContext(ctx, "leader selector not updated", logger.Error(err))
	} else if err != nil {
		x.log.ErrorContext(ctx, "failed to update leader selector", logger.Error(err))
		if x.frontier != nil {
			x.frontier.latchFault(fmt.Errorf("leader selector after recovery: %w", err))
		}
	}
	// the recovered state and the updated selector can name other leaders for the same round: they are published afresh (#1113)
	x.proposers.Store(nil)
	defer x.resetLeaderActivity() // include any advance by the trigger and buffered votes
	// Replay is complete. From here on only a write marked as uncertain latches (finishInstalled).
	recoveryWriteStarted = false
	if len(x.recovery.proposals) != 0 && !target.lock {
		return x.startJoin(ctx, a)
	}
	if step {
		x.recovery.cached = witnessBatch{}
		// Let the loop handle a waiting answer in its own turn.
		if next := x.recovery.waiting; next != nil {
			x.recovery.active, x.recovery.waiting = next, nil
			next.done <- nil
		}
		x.dropStaleBufferedVotes()
		return x.sendRecoveryBatch(ctx, x.recovery.retry(x.recovery.tick()))
	}
	return x.finishInstalled(ctx, target.trigger, replay.Witnesses)
}

func (x *ConsensusManager) finishInstalled(ctx context.Context, triggerMsg any, witnesses storage.Witnesses) error {
	x.log.DebugContext(ctx, "completed recovery")
	x.recovery.Clear()
	// Once the validated state is installed, the buffer housekeeping is not skipped by whatever the trigger handling ends with (identity, leader,
	// safety or send error): the error is returned, the votes are still replayed.
	admitted, err := x.completeRecovery(ctx, triggerMsg, witnesses)
	// Only a write whose outcome isn't known is a fault: a proposal which is refused or does not execute is not.
	if admitted && (errors.Is(err, storage.ErrPersistenceUncertain) || errors.Is(err, signerjournal.ErrWriteUncertain)) {
		err = x.recoveryWriteError(err)
	}
	if x.recovery.InRecovery() {
		// the handling of the trigger started a new recovery: its trigger and the votes buffered for it stay. The votes which are already stale cannot
		// belong to it (a replay would refuse them), they are dropped so that they do not count toward the "votes but no proposal" recovery trigger.
		x.dropStaleBufferedVotes()
		return err
	}
	x.replayVoteBuffer(ctx)
	return err
}

func (x *ConsensusManager) recoveryWriteError(err error) error {
	if x.frontier != nil {
		x.frontier.latchFault(fmt.Errorf("recovery failed after its first write: %w", err))
	}
	return errors.Join(errRecoveryWrite, err)
}

// dropStaleBufferedVotes removes the buffered votes of rounds before the current one.
func (x *ConsensusManager) dropStaleBufferedVotes() {
	current := x.pacemaker.GetCurrentRound()
	for author, v := range x.voteBuffer {
		if v.VoteInfo == nil || v.VoteInfo.RoundNumber < current {
			delete(x.voteBuffer, author)
		}
	}
	for author, v := range x.voteVariants {
		if v.VoteInfo.RoundNumber < current {
			delete(x.voteVariants, author)
		}
	}
}

// completeRecovery handles the message which triggered the recovery on top of the installed state. admitted reports that a proposal passed its
// admission and was handled on (so a failure after it may follow a write).
func (x *ConsensusManager) completeRecovery(ctx context.Context, triggerMsg any, witnesses ...storage.Witnesses) (admitted bool, _ error) {
	if prop, ok := triggerMsg.(*abdrc.ProposalMsg); ok {
		err := x.voteAfterRecovery(ctx, prop, witnesses...)
		var refused recoveryAdmissionRefused
		return !errors.As(err, &refused), err
	}
	if tmo, ok := triggerMsg.(*abdrc.TimeoutMsg); ok {
		// the recovery state carries the blocks but not the QC of a block without a child, the high
		// QC of the timeout vote might be such QC - process it as onTimeoutMsg does
		if err := x.processQC(ctx, tmo.Timeout.HighQc); err != nil {
			return false, fmt.Errorf("timeout vote high QC after recovery: %w", err)
		}
		// timeout vote carries last round TC, if not nil, use it to advance pacemaker to correct round
		// todo: timeout votes are not buffered
		parentKnown, err := x.admitTCParent(ctx, tmo.LastTC)
		if err != nil {
			return false, fmt.Errorf("timeout certificate high QC after recovery: %w", err)
		}
		if x.processTC(ctx, tmo.LastTC) && parentKnown {
			// the lagging leader of the round the certificate ended proposes now (#1210): a retransmission carries a stale certificate
			x.processNewRoundEvent(ctx)
		}
	}
	if qc, ok := triggerMsg.(*drctypes.QuorumCert); ok {
		// the QC which failed to be processed, its block should be there now
		if err := x.processQC(ctx, qc); err != nil {
			return false, fmt.Errorf("QC after recovery: %w: %w", errTriggerQCNotAccepted, err)
		}
		// Non-governed genesis still uses a local election for QC+1 that recovery can miss.
		// Only the table can resume the collector's turn from the certified block alone.
		if _, ok := x.leaderSelector.(*leader.EpochReputation); ok && qc.GetRound() != math.MaxUint64 && qc.GetRound()+1 == x.pacemaker.GetCurrentRound() {
			x.processNewRoundEvent(ctx)
		}
	}
	if vote, ok := triggerMsg.(*abdrc.VoteMsg); ok {
		// same as for timeout vote, without the high QC of the vote the buffered votes would be
		// replayed as votes for a future round
		if err := x.processQC(ctx, vote.HighQc); err != nil {
			return false, fmt.Errorf("vote high QC after recovery: %w", err)
		}
	}
	return false, nil
}

// errTriggerQCNotAccepted marks a recovery whose state was installed but whose trigger QC was not accepted on top of it.
var errTriggerQCNotAccepted = errors.New("the QC which triggered the recovery is not accepted")

// requestStillValid is the verification a buffered request must still pass when a proposal on the given parent is made: the one the validators
// will apply to the block.
func (x *ConsensusManager) requestStillValid(round uint64, parents *storage.RequestParents, r *drctypes.IRChangeReq) error {
	if x.proposalRequestCheck != nil {
		return x.proposalRequestCheck(round, r)
	}
	si, _ := parents.Shard(r.Partition, r.Shard)
	_, err := x.irReqVerifier.VerifyIRChangeReq(round, si, r)
	return err
}

// recoveryAdmissionRefused marks the refusals of a proposal that triggered a recovery that come before anything is executed or signed: they are not
// uncertain writes, so they do not latch the frontier fault.
type recoveryAdmissionRefused struct{ err error }

func (e recoveryAdmissionRefused) Error() string { return e.err.Error() }
func (e recoveryAdmissionRefused) Unwrap() error { return e.err }

func admissionRefused(err error) error { return recoveryAdmissionRefused{err} }

// voteAfterRecovery executes and votes on the proposal which triggered the recovery, with the admission rules of an ordinary proposal: it is not
// stale, it is made by the leader of its round, its QC is authenticated against the executed parent and its time is admissible now.
func (x *ConsensusManager) voteAfterRecovery(ctx context.Context, prop *abdrc.ProposalMsg, witnesses ...storage.Witnesses) error {
	// the proposal was verified (signature, membership) when it was received. That does not make its author the leader of the round: the leader is
	// checked as in onProposalMsg, with the round of the proposal, before the proposal is executed or any vote state is touched. A lookup error
	// means no vote either.
	if prop.Block.Round < x.pacemaker.GetCurrentRound() {
		return admissionRefused(fmt.Errorf("stale proposal for round %d from %s after recovery", prop.Block.Round, prop.Block.Author))
	}
	// Authenticate the trigger QC against its executed parent before live time admission.
	if prop.Block.Qc != nil {
		if err := x.checkRecoveryNeeded(prop.Block.Qc); err != nil {
			err = fmt.Errorf("recovery trigger parent: %w", err)
			// the installed state does not carry the parent the proposal's QC certifies: recover again, as onProposalMsg does
			if e := x.sendRecoveryRequests(ctx, prop); e != nil {
				err = errors.Join(err, fmt.Errorf("sending recovery requests failed: %w", e))
			}
			return admissionRefused(err)
		}
	}
	l, err := x.proposalLeader(prop.Block.Round, prop.Block.Qc)
	if err != nil {
		return admissionRefused(fmt.Errorf("could not determine leader for round %d to verify the proposal after recovery: %w", prop.Block.Round, err))
	}
	if l.String() != prop.Block.Author {
		return admissionRefused(fmt.Errorf("expected %s to be leader of the round %d but got proposal from %s, no vote after recovery", l, prop.Block.Round, prop.Block.Author))
	}
	// Recheck after recovery with the current store and current clock.
	if err := x.safety.validateVoteTimestamp(prop.Block); err != nil {
		return admissionRefused(fmt.Errorf("recovery proposal timestamp: %w", err))
	}
	// A handoff's evidence this root lacks is fetched for the proposal, stored tip or not, and unavailable evidence refuses the proposal here,
	// before anything is written (#1381 review): the candidate a Commit's endorsed parent binds, and the successor body a committing vote
	// derives its entry from. The node waits for the timeout or the next proposal and asks again, never latching the frontier fault for it.
	budget := outsideRoundFetchBudget
	if len(witnesses) != 0 {
		budget = 0
		for _, c := range prop.Block.Payload.PosControls {
			if c.CarriesWitness() && witnesses[0][c.WitnessHash] == nil && !x.blockStore().HasWitness(c.WitnessHash) {
				return admissionRefused(storage.ErrWitnessUnavailable)
			}
		}
	}
	if err := x.ensureBlockEvidence(ctx, x.blockStore(), prop.Block, budget); err != nil {
		return admissionRefused(fmt.Errorf("recovery proposal evidence: %w", err))
	}
	if err := x.safety.CommittingEntryReady(prop.Block); err != nil {
		return admissionRefused(fmt.Errorf("recovery proposal evidence: %w", err))
	}
	// Live execution and signing can write again. Preserve conservative fault handling for failures after admission, including the recovered vote path.
	// Every proposal must carry a QC or TC for previous round
	// Process QC first, update round
	if err = x.processQC(ctx, prop.Block.Qc); err != nil {
		return fmt.Errorf("proposal QC after recovery: %w", err)
	}
	x.processTC(ctx, prop.LastRoundTc)
	// The last block of the recovered state (the tip) is not certified by the state message, so the state hash of a stored block is used only if it
	// is the proposed block: Add compares the hashes of the complete blocks if the round exists, returns the stored root for the same block,
	// executes the proposal if the round is not there, and fails otherwise. In case of failure the node does not vote (the vote state is not
	// touched) and waits for the timeout or the next proposal, as the node cannot sign the proposal with a state it did not compute for it.
	var data storage.Witnesses
	if len(witnesses) != 0 {
		data = witnesses[0]
	}
	stateHash, err := x.blockStore().AddTimed(prop.Block, x.irReqVerifier, nil, data)
	if err != nil {
		return fmt.Errorf("recovery failed to execute proposal: %w", err)
	}
	if x.checkpointSilent() {
		x.holdBack(func(s *silencedRound) { s.vote = &deferredVote{block: prop.Block, stateID: stateHash} })
		return nil
	}
	// the residence rule applies after recovery as well; a recovered root re-learns the view at its re-learning time
	if deferred, err := x.residenceDefers(prop.Block, stateHash); deferred || err != nil {
		if err != nil {
			return fmt.Errorf("vote after recovery withheld: %w", err)
		}
		return nil
	}
	// send a vote message to next leader
	if err := x.stageVote(prop.Block); err != nil {
		return fmt.Errorf("vote after recovery withheld: %w", err)
	}
	voteMsg, err := x.safety.MakeVote(prop.Block, stateHash, x.blockStore().GetHighQc(), x.pacemaker.LastRoundTC())
	if err != nil {
		// wait for timeout, if others make progress this node will need to recover
		return fmt.Errorf("failed to sign vote: %w", err)
	}
	// the vote is stored like any other before it is sent (a vote that cannot be stored is not sent: the last vote restores the pacemaker after a
	// restart, and the vote-store-before-send rule holds on the recovery path too). Upstream warns here and sends: MakeVote has advanced the voting
	// rounds durably before it signed, so this node does not sign the round twice either way; ours keeps the stricter rule.
	if err = x.blockStore().StoreLastVote(voteMsg); err != nil {
		return storage.PersistenceUncertain(fmt.Errorf("vote not sent after recovery: storing it failed: %w", err))
	}
	x.pacemaker.SetVoted(voteMsg)
	// send vote to the next leader
	nextLeader, err := x.voteCollector(voteMsg.VoteInfo)
	if err != nil {
		return fmt.Errorf("could not determine next leader to send vote after recovery: %w", err)
	}
	x.log.LogAttrs(ctx, logger.LevelTrace, fmt.Sprintf("sending block %d vote after recovery to next leader %s", prop.Block.Round, nextLeader.String()))
	if err = x.sendVote(ctx, voteMsg, nextLeader); err != nil {
		return fmt.Errorf("failed to send vote to next leader: %w", err)
	}
	return nil
}

func (x *ConsensusManager) sendRecoveryRequests(ctx context.Context, triggerMsg any) error {
	return x.requestRecovery(ctx, triggerMsg, false)
}

func (x *ConsensusManager) requestRecovery(ctx context.Context, triggerMsg any, lock bool) error {
	ctx, span := x.tracer.Start(ctx, "ConsensusManager.sendRecoveryRequests")
	defer span.End()

	qc, err := recoveryQC(triggerMsg)
	if err != nil {
		return fmt.Errorf("failed to extract recovery info: %w", err)
	}
	if qc.VoteInfo.Epoch != x.trustBase.Load().Epoch {
		return fmt.Errorf("recovery QC is outside the installed epoch: %w", ErrVoteEpoch)
	}
	current := x.recovery.currentTarget()
	if qc.GetRound() < x.blockStore().CommittedRound() {
		return nil
	}
	if err := qc.VerifyWith(x.trustBaseStore); err != nil {
		return fmt.Errorf("verifying recovery QC: %w", err)
	}
	if p, ok := triggerMsg.(*abdrc.ProposalMsg); ok {
		if err := x.recovery.buffer(p, len(x.Validators())); err != nil {
			return err
		}
		triggerMsg = nil
	}
	if !current.lock && qc.GetRound() <= current.qc.GetRound() {
		return nil
	}
	if !x.recovery.setTarget(recoveryTarget{qc: qc, trigger: triggerMsg, lock: lock}) {
		return nil
	}
	return x.sendRecoveryBatch(ctx, x.recovery.startRequests(x.Validators(), x.id))
}

func (x *ConsensusManager) sendRecoveryBatch(ctx context.Context, peers []peer.ID) error {
	if len(peers) == 0 {
		return nil
	}
	x.recoveryReq.Add(ctx, 1)
	if err := x.askForState(ctx, peers); err != nil {
		return fmt.Errorf("failed to send recovery request: %w", err)
	}
	return nil
}

// IsShardValidator reports whether nodeID (the validator's node ID, a peer ID string in production) is a member of the shard's INSTALLED configuration: the one this root verifies the shard's requests
// under, which follows the assignment steps as they activate. A shard in recovery or unknown to the root has no members here.
func (x *ConsensusManager) IsShardValidator(partition types.PartitionID, shard types.ShardID, nodeID string) bool {
	si, err := x.ShardInfo(partition, shard)
	if err != nil {
		return false
	}
	return si.IsMember(nodeID)
}

// ShardValidators lists the validators of all shards: the members of the installed configurations, which IsShardValidator answers for one
// shard, and the validators of the candidate staged on this root (IsStagedValidator).
func (x *ConsensusManager) ShardValidators() (nodeIDs []string, err error) {
	if err := x.shardFacing(context.Background(), func() error {
		if x.recovery.InRecovery() {
			return fmt.Errorf("node is in recovery: %s", x.recovery)
		}
		nodeIDs = x.blockStore().ShardMembers()
		return nil
	}); err != nil {
		return nil, err
	}
	if staged := x.pendingStaged(); staged != nil {
		for id := range staged.ids {
			nodeIDs = append(nodeIDs, id)
		}
	}
	return nodeIDs, nil
}

// IsStagedValidator reports whether nodeID is an EVM validator of the successor assignment of the candidate staged on this root, while that
// candidate is still the next epoch (once the epoch is installed the installed configuration answers instead). A joiner that is behind
// needs the root's records to catch up before it can give readiness, which is before its assignment is installed.
func (x *ConsensusManager) IsStagedValidator(nodeID string) bool {
	staged := x.pendingStaged()
	if staged == nil {
		return false
	}
	_, ok := staged.ids[nodeID]
	return ok
}

// IsStagedRoot reports whether nodeID is a root of the successor committee of the candidate staged on this root, while that candidate is the
// next epoch: a joiner root that is not in the installed trust base yet fetches the source-log prefix it needs from the roots it follows.
func (x *ConsensusManager) IsStagedRoot(nodeID string) bool {
	staged := x.pendingStaged()
	if staged == nil {
		return false
	}
	_, ok := staged.roots[nodeID]
	return ok
}

// StagedCommittee is the root committee of the successor the candidate staged on this root names, while that candidate is the next
// epoch: its epoch and node identifiers (sorted); zero and nil otherwise. A joiner keeps it connected before the commit (#1086, #1082).
func (x *ConsensusManager) StagedCommittee() (uint64, []string) {
	staged := x.pendingStaged()
	if staged == nil {
		return 0, nil
	}
	out := make([]string, 0, len(staged.roots))
	for id := range staged.roots {
		out = append(out, id)
	}
	slices.Sort(out)
	return staged.epoch, out
}

// stagedRootPeers are the roots of the successor staged on this root, while it is the next epoch (without this root itself).
func (x *ConsensusManager) stagedRootPeers() []peer.ID {
	staged := x.pendingStaged()
	if staged == nil {
		return nil
	}
	var out []peer.ID
	for id := range staged.roots {
		if id == x.id.String() {
			continue
		}
		if p, err := peer.Decode(id); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// pendingStaged is the staged candidate's members while its epoch is the next one, nil otherwise.
func (x *ConsensusManager) pendingStaged() *stagedEVMMembers {
	staged := x.q3StagedEVM.Load()
	tb := x.trustBase.Load()
	if staged == nil || tb == nil || staged.epoch != tb.Epoch+1 {
		return nil
	}
	return staged
}

// blockStore is the current block store. A recovery installs a new one on the loop while shard-facing, operator and serving goroutines
// read it (ShardInfo, GetState, the frontier cut, the record and witness feeds), so it is published atomically (#1191).
func (x *ConsensusManager) blockStore() *storage.BlockStore { return x.storeRef.Load() }

func (x *ConsensusManager) ShardInfo(partition types.PartitionID, shard types.ShardID) (*storage.ShardInfo, error) {
	// the shard-facing node reads one published context, under the barrier's read side (#1086)
	var si *storage.ShardInfo
	if err := x.shardFacing(context.Background(), func() error {
		if x.recovery.InRecovery() {
			return fmt.Errorf("node is in recovery: %s", x.recovery)
		}
		si = x.blockStore().ShardInfo(partition, shard)
		return nil
	}); err != nil {
		return nil, err
	}
	if si == nil {
		return nil, fmt.Errorf("unknown partition %s shard %s", partition, shard.String())
	}
	return si, nil
}

/*
updateQCMetrics updates metrics about QC. Only leader should call it, so we get "per round" counts.
*/
func (x *ConsensusManager) updateQCMetrics(ctx context.Context, qc *drctypes.QuorumCert) {
	if qc == nil {
		return
	}

	x.qcSize.Add(ctx, int64(len(qc.Signatures)))

	// when node count gets big this is potentially bad metric (cardinality of the node id)
	// but have it for debugging for now?
	for nodeID := range qc.Signatures {
		x.qcVoters.Add(ctx, 1, metric.WithAttributeSet(attribute.NewSet(attribute.String("node.id", nodeID))))
	}
}

// CurrentRound reports the local pacemaker round without waiting on consensus or storage locks.
func (x *ConsensusManager) CurrentRound() uint64 { return x.pacemaker.GetCurrentRound() }

func (x *ConsensusManager) GetState() (*abdrc.StateMsg, error) {
	return x.blockStore().GetState()
}

// GetStatusState reads the published commit for the HTTP status handlers.
func (x *ConsensusManager) GetStatusState() (*abdrc.StateMsg, error) {
	return x.blockStore().GetStatusState()
}

func addAll(set map[peer.ID]struct{}, items peer.IDSlice) {
	for _, item := range items {
		set[item] = struct{}{}
	}
}

func toIDSlice(nodes []*types.NodeInfo, log *slog.Logger) peer.IDSlice {
	nodeIDs := make(peer.IDSlice, len(nodes))
	for idx, node := range nodes {
		nodeID, err := peer.Decode(node.NodeID)
		if err != nil {
			log.Error(fmt.Sprintf("failed to decode node ID %s", node.NodeID), logger.Error(err))
			continue
		}
		nodeIDs[idx] = nodeID
	}
	return nodeIDs
}

func (x *ConsensusManager) Validators() peer.IDSlice {
	return toIDSlice(x.trustBase.Load().RootNodes, x.log)
}

func (x *ConsensusManager) HandoffProfileEnabled() bool {
	return x.params.NetworkProfileVersion == storage.ProfileHandoff
}

// "constant" (ie without variable part) attribute sets for observability
var (
	attrSetQCVoteStale = metric.WithAttributeSet(attribute.NewSet(attribute.String("reason", "stale")))
	attrSetQCVoteEarly = metric.WithAttributeSet(attribute.NewSet(attribute.String("reason", "early")))

	attrSetVoteForQC = metric.WithAttributeSet(attribute.NewSet(attribute.String("reason", "proposal")))
	attrSetVoteForTC = metric.WithAttributeSet(attribute.NewSet(attribute.String("reason", "timeout")))
)

// timeoutMessageID identifies the exact statement a timeout vote is: the SHA-256 of its canonical encoding, signature included. The same
// recorded message recovered after a restart and broadcast again has the same identity; a different statement for the round has another.
func timeoutMessageID(msg *abdrc.TimeoutMsg) string { return messageID(msg) }

// voteMessageID is the identity of a signed vote: the SHA-256 of the exact message, like timeoutMessageID.
func voteMessageID(msg *abdrc.VoteMsg) string { return messageID(msg) }

// logRecoveredVote records, with its identity, the last vote the node signed before it stopped and now holds again (a vote or a timeout
// vote), so the lane can compare it with the identity logged when it was signed.
func logRecoveredVote(ctx context.Context, log *slog.Logger, last any) {
	switch v := last.(type) {
	case *abdrc.VoteMsg:
		if v != nil {
			log.InfoContext(ctx, "recovered last vote", "kind", "vote", "round", v.VoteInfo.RoundNumber, "messageID", voteMessageID(v))
		}
	case *abdrc.TimeoutMsg:
		if v != nil {
			log.InfoContext(ctx, "recovered last vote", "kind", "timeout", "round", v.Timeout.Round, "messageID", timeoutMessageID(v))
		}
	}
}

func messageID(msg any) string {
	raw, err := types.Cbor.Marshal(msg)
	if err != nil {
		return "unencodable"
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("%x", sum)
}

// A batch is private to the proposal or replay. It never writes to the store.
type witnessBatch struct {
	store *storage.BlockStore
	data  storage.Witnesses
	size  int
}

func (b *witnessBatch) HasWitness(hash [32]byte) bool {
	if b.data[hash] != nil {
		return true
	}
	if data := b.store.OfferedWitness(hash); data != nil {
		return b.StoreWitness(data) == nil
	}
	return b.store.HasWitness(hash)
}

func (b *witnessBatch) StoreWitness(data []byte) error {
	if b.size+len(data) > abdrc.MaxStateFrame {
		return storage.ErrWitnessUnavailable
	}
	b.size += len(data)
	if b.data == nil {
		b.data = make(storage.Witnesses)
	}
	b.data[sha256.Sum256(data)] = data
	return nil
}

type witnessHolder interface {
	HasWitness(hash [32]byte) bool
	StoreWitness(data []byte) error
}

// A block shares one deadline across its controls. An unavailable witness
// prevents execution until it can be obtained.
func (x *ConsensusManager) fetchWitnesses(ctx context.Context, store witnessHolder, block *drctypes.BlockData) error {
	return x.fetchWitnessesWithin(ctx, store, block, x.witnessFetchBudget())
}

func (x *ConsensusManager) fetchWitnessesWithin(ctx context.Context, store witnessHolder, block *drctypes.BlockData, budget time.Duration) error {
	if block == nil || block.Payload == nil || len(block.Payload.PosControls) == 0 {
		return nil
	}
	if x.witnesses == nil && x.closure.active.Load() == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var peers []peer.ID
	for _, c := range block.Payload.PosControls {
		if err := x.checkControlEnvelope(c, block); err != nil {
			return err
		}
		// a root-only VR control (HandoffView, RuleSupport) carries no witness: its zero hash must not be asked of the peers, or every
		// block ordering a handoff view beyond view 0 would be refused as "witness unavailable" by every voter, the author included
		if !c.CarriesWitness() || store.HasWitness(c.WitnessHash) {
			continue
		}
		if c.Op == drctypes.OpCloseLiability {
			data, miss := x.closure.lookup(ctx, block.Epoch, c.WitnessHash)
			if data != nil {
				if err := store.StoreWitness(data); err != nil {
					return err
				}
				continue
			}
			x.log.InfoContext(ctx, "closure witness cache miss", "epoch", block.Epoch, "round", block.Round, "reason", miss)
			if err := ctx.Err(); err != nil {
				return errors.Join(storage.ErrWitnessUnavailable, err)
			}
		}
		if x.witnesses == nil {
			continue
		}
		if peers == nil {
			peers = x.witnessPeers(block)
		}
		if c.Op == drctypes.OpCloseLiability {
			if err := pullClosure(ctx, x.witnesses, store, c, peers); err != nil {
				return err
			}
			continue
		}
		if err := pullWitness(ctx, x.witnesses, store, c, peers); err != nil {
			return err
		}
	}
	return nil
}

func pullWitness(ctx context.Context, fetch WitnessFetcher, store witnessHolder, c drctypes.PosControl, peers []peer.ID) error {
	limit := storage.WitnessBound(c.Op)
	data, err := fetch(ctx, c.WitnessHash, peers, limit)
	if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
		return errors.Join(storage.ErrWitnessUnavailable, context.DeadlineExceeded)
	}
	if err != nil {
		return errors.Join(storage.ErrWitnessUnavailable, err)
	}
	if len(data) == 0 || len(data) > limit || sha256.Sum256(data) != c.WitnessHash {
		return fmt.Errorf("%w: invalid witness", storage.ErrWitnessUnavailable)
	}
	return store.StoreWitness(data)
}

// checkControlEnvelope is the part of a control's validity that needs neither its witness nor the root state.
func (x *ConsensusManager) checkControlEnvelope(c drctypes.PosControl, block *drctypes.BlockData) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.OrderingEpoch != block.Epoch || c.OrderingRound != block.Round {
		return fmt.Errorf("%w: a control names another ordering position than its block", storage.ErrPosControlRefused)
	}
	var svc *storage.PosServices
	if x.blockStore() != nil {
		svc = x.blockStore().PosServices()
	}
	if svc != nil &&
		(c.Network != svc.Deployment.RootNetwork || c.ChainID != svc.Deployment.ChainID || c.Custody != svc.Deployment.Custody) {
		return fmt.Errorf("%w: a control names another deployment", storage.ErrPosControlRefused)
	}
	return nil
}

// witnessPeers are the root nodes of the block's epoch other than this node, the block's author first.
func (x *ConsensusManager) witnessPeers(block *drctypes.BlockData) []peer.ID {
	tb := x.trustBase.Load()
	if x.trustBaseStore != nil {
		if stored, err := x.trustBaseStore.GetByEpoch(block.Epoch); err == nil {
			tb = stored
		}
	}
	var author, rest []peer.ID
	for _, id := range toIDSlice(tb.RootNodes, x.log) {
		switch {
		case id == "" || id == x.id:
		case id.String() == block.Author:
			author = append(author, id)
		default:
			rest = append(rest, id)
		}
	}
	return append(author, rest...)
}

// committeeMembership is the module's membership gate over the authenticated trust base store: this node is a member of an epoch exactly
// when the epoch's trust base names it as a root node. An epoch the store does not hold fails closed.
type committeeMembership struct {
	store *trustbase.TrustBaseStore
	id    string
}

func (c committeeMembership) Member(epoch uint64) error {
	tb, err := c.store.GetByEpoch(epoch)
	if err != nil {
		return fmt.Errorf("%w: epoch %d: %w", ErrNotAMember, epoch, err)
	}
	for _, n := range tb.RootNodes {
		if n.NodeID == c.id {
			return nil
		}
	}
	return fmt.Errorf("%w: epoch %d", ErrNotAMember, epoch)
}

// utbSigningConfig is where the binding reads an epoch's signing configuration from.
func (x *ConsensusManager) utbSigningConfig() func(uint64) (votesig.Config, error) {
	if x.utbConfig != nil {
		return x.utbConfig
	}
	return x.trustBaseStore.SigningConfig
}

// validateRecoveryState stages the recovery in memory with the collaborators the real one installs (the handoff authority of the committee the
// root runs in, the control services, the UTB binding without its durable retention): the head and every pending block must execute and be
// certified as the state message says before anything is written.
func (x *ConsensusManager) validateRecoveryState(replay *storage.RecoveryReplay, target *drctypes.QuorumCert, evidence storage.StagedEvidence) error {
	return x.blockStore().StageReplay(replay, target, evidence,
		func(bs *storage.BlockStore) (storage.IRChangeReqVerifier, error) {
			if x.params.NetworkProfileVersion == storage.ProfileHandoff {
				if err := configureHandoffAuthorities(bs, x.trustBase.Load(), x.epochAnchor, x.q3, x.recoveryHistory); err != nil {
					return nil, fmt.Errorf("recovery: %w", err)
				}
			}
			bs.SetPosServices(x.blockStore().PosServices())
			bs.SetLeaderInputs(x.blockStore().LeaderInputs())
			if err := bs.ValidateQualityReplay(); err != nil {
				return nil, err
			}
			bs.SetSuccessorRequestHistory(x.blockStore().SuccessorRequestHistory())
			if x.utbPrevious != nil {
				bs.SetUTBBinding(utbBindingFor(x.utbSigningConfig(), bs, x.utbPrevious, x.utbProfile))
			}
			return x.recoveryVerifier(bs)
		})
}

// checkpointSigningConfig refuses a checkpoint-started root any signing that does not pass its voting gate: a key of its own, frontier
// signing, or automatic recovery without signer custody. A root with signer custody takes part in automatic exact recovery: the recovery's
// proposals and votes are the ordinary ones, signed through the same gate as every other.
func checkpointSigningConfig(signer abcrypto.Signer, optional *Optional) error {
	if signer != nil || optional.FrontierSigning || (optional.VRAutoRecoveryAfter != 0 && optional.Custody == nil) {
		return ErrCheckpointSigningDisabled
	}
	return nil
}
