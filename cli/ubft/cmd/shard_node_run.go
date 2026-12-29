package cmd

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ainvaltin/httpsrv"
	"github.com/ethereum/go-ethereum/common"
	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	libp2ppeerstore "github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/core/archive"
	"github.com/unicitynetwork/bft-core/core/archive/frontier"
	"github.com/unicitynetwork/bft-core/core/archive/policy"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	observation "github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/epoch/shard"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier"
	"github.com/unicitynetwork/bft-core/core/rootrecords/feed"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/core/shardnode/executortest"
	"github.com/unicitynetwork/bft-core/core/signingauthority"
	"github.com/unicitynetwork/bft-core/core/trustbase/mirror"
	"github.com/unicitynetwork/bft-core/core/trustbase/profile"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-core/evm/admission/configured"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/archive"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-core/evm/assignment/bundle"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/certifiedrecords/store"
	"github.com/unicitynetwork/bft-core/evm/engineapi"
	"github.com/unicitynetwork/bft-core/evm/registry/genesis"
	"github.com/unicitynetwork/bft-core/evm/registry/pairedadmission"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/evm/registry/proof"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-core/monitoring"
	"github.com/unicitynetwork/bft-go-base/types"
	"golang.org/x/sync/errgroup"
)

const lucStoreFileName = "shard-node-luc.json"

// ErrRestoreTrustAnchorEpoch is returned when a restore is started with a --trust-base whose epoch is not the genesis root epoch. The
// restore replays every archived block from block 1, so it must verify forward from the genesis-epoch trust base through every missed
// handoff; a later anchor leaves the earlier epochs' trust, assignment transitions and shard configurations uninstalled.
var ErrRestoreTrustAnchorEpoch = errors.New("restore trust anchor is not the genesis root epoch")

// Local time is diagnostic only. A lagging validator can already have an
// authenticated observation without having a certified execution head.
func monitorGenesisClock(cfg *b1paired.Config, log *slog.Logger, now func() time.Time) {
	start := cfg.Profile.GenesisUCTime
	var mu sync.Mutex
	var last time.Time
	warn := func(ucTime uint64) {
		mu.Lock()
		defer mu.Unlock()
		t := now()
		if !last.IsZero() && t.Sub(last) < time.Minute {
			return
		}
		last = t
		fields := []any{"genesisUnix", start, "nodeUnix", t.Unix()}
		if ucTime != 0 {
			fields = append(fields, "importUCUnix", ucTime)
		}
		log.Warn("future certified genesis start can delay the first records import. Check the genesis generator clock and this node's clock", fields...)
	}
	cfg.OnImportBeforeGenesis = warn
	if local := uint64(now().Unix()); start > local && start-local > uint64(consensus.MaxClockSkew/time.Second) {
		warn(0)
	}
}

// requireRestoreTrustAnchor refuses a restore whose CLI trust base is not at the genesis root epoch. It reads only the checked origin and
// the trust epoch, so it can run before anything is constructed or written. Ordinary runs are not restricted: a later trust base remains
// valid for a node that has its own history. A restore without a checked origin is refused later by the journal requirements.
func requireRestoreTrustAnchor(restore bool, origin registrygenesis.GenesisOrigin, trustEpoch uint64) error {
	if !restore || !origin.Valid() {
		return nil
	}
	if genesisEpoch := origin.Record().RootEpoch; trustEpoch != genesisEpoch {
		return fmt.Errorf("%w: --trust-base is at root epoch %d but the genesis was generated at root epoch %d; supply the genesis-epoch trust base to --trust-base (the current trust base is pinned separately by --trust-body-id)",
			ErrRestoreTrustAnchorEpoch, trustEpoch, genesisEpoch)
	}
	return nil
}

type handoffTerminalCertificate struct {
	uc *types.UnicityCertificate
	tr *certification.TechnicalRecord
}

type handoffObservationBackfiller interface {
	BackfillJournalObservation(context.Context, configuredprogress.Context, configuredprogress.JournalLimits, *types.UnicityCertificate, *certification.TechnicalRecord) error
}

type handoffDischargeReader interface {
	LoadTerminalDischarge(context.Context, configuredprogress.Context, configuredprogress.JournalLimits) (configuredprogress.TerminalDischarge, error)
}

type handoffArchiveReader interface {
	Get(archive.Request) (*archive.Record, error)
}

type handoffHistoricalCandidateWriter interface {
	PutHistoricalCertifiedJournalCandidate(context.Context, configuredprogress.Context, configuredprogress.JournalLimits,
		configuredprogress.JournalCandidate, *types.UnicityCertificate, *certification.TechnicalRecord) error
}

// runProfile2JournalStartup is the startup boundary for proof-aware journal
// replay. Keep the verified lineage restore ahead of Initialize: Initialize
// replays observations using the active epoch from that lineage.
func runProfile2JournalStartup(ctx context.Context, restore, initialize, enable, repair func(context.Context) error) error {
	if restore != nil {
		if err := restore(ctx); err != nil {
			return fmt.Errorf("restoring handoff lineage: %w", err)
		}
	}
	if err := initialize(ctx); err != nil {
		return fmt.Errorf("initializing execution journal: %w", err)
	}
	if err := enable(ctx); err != nil {
		return fmt.Errorf("activating execution journal: %w", err)
	}
	if repair != nil {
		if err := repair(ctx); err != nil {
			return fmt.Errorf("repairing saved handoff observations: %w", err)
		}
	}
	return nil
}

// handoffArchiveRefusal names an archive replica's refusal of this node (it has not installed the assignment step that admits it yet)
// as the follower's retryable sentinel; every other error passes through unchanged.
func handoffArchiveRefusal(err error) error {
	if errors.Is(err, archivewiring.ErrPeerNotAllowed) {
		return fmt.Errorf("%w: %w", shardnode.ErrHandoffPeerNotReady, err)
	}
	return err
}

// runProfile2ArchiveRestore keeps verified handoff installation ahead of
// archive replay, then repairs any terminal observations saved during catch-up. The catch-up step also validates the configured archive
// replicas against the installed set; the archive setup (frontier enablement) follows it and precedes the replay.
func runProfile2ArchiveRestore(ctx context.Context, catchUp, setupArchive, restore, repair func(context.Context) error) error {
	if catchUp != nil {
		if err := catchUp(ctx); err != nil {
			return fmt.Errorf("restoring handoff history: %w", err)
		}
	}
	if setupArchive != nil {
		if err := setupArchive(ctx); err != nil {
			return fmt.Errorf("setting up the archive: %w", err)
		}
	}
	if restore != nil {
		if err := restore(ctx); err != nil {
			return fmt.Errorf("restoring from certified archive: %w", err)
		}
	}
	if repair != nil {
		if err := repair(ctx); err != nil {
			return fmt.Errorf("repairing restored handoff observations: %w", err)
		}
	}
	return nil
}

// undischargedHandoffTerminals drops every replayed terminal that the authenticated journal already discharges: covered by the
// persisted frontier (at or below its pruned floor or anchor) or by the verified restore base. Re-inserting such a body would only
// resurrect history that was pruned or restored from the archive, and could exhaust the hot journal before startup completes. It
// reads the frontier and restore base through LoadJournal, so the frontier must be enabled first; a terminal the discharge does not
// cover is kept for repair, unchanged.
func undischargedHandoffTerminals(ctx context.Context, reader handoffDischargeReader, journalCtx configuredprogress.Context,
	limits configuredprogress.JournalLimits, terminals []handoffTerminalCertificate) ([]handoffTerminalCertificate, error) {
	if len(terminals) == 0 {
		return nil, nil
	}
	discharge, err := reader.LoadTerminalDischarge(ctx, journalCtx, limits)
	if err != nil {
		return nil, fmt.Errorf("reading the discharged handoff history: %w", err)
	}
	pending := make([]handoffTerminalCertificate, 0, len(terminals))
	for _, terminal := range terminals {
		if terminal.uc != nil && terminal.tr != nil && discharge.Covers(terminal.uc) {
			continue
		}
		pending = append(pending, terminal)
	}
	return pending, nil
}

// repairUndischargedHandoffTerminals is the production terminal repair: the discharged prefix is skipped, the rest is repaired
// (backfilled, recovering a pruned body from the local archive).
func repairUndischargedHandoffTerminals(ctx context.Context, journal interface {
	handoffDischargeReader
	handoffObservationBackfiller
	handoffHistoricalCandidateWriter
}, localArchive handoffArchiveReader, archiveContext archive.Context, journalCtx configuredprogress.Context,
	limits configuredprogress.JournalLimits, terminals []handoffTerminalCertificate) error {
	pending, err := undischargedHandoffTerminals(ctx, journal, journalCtx, limits, terminals)
	if err != nil {
		return err
	}
	return reapplyHandoffTerminalCertificatesWithArchive(ctx, journal, journal, localArchive, archiveContext, journalCtx, limits, pending)
}

func reapplyHandoffTerminalCertificates(ctx context.Context, store handoffObservationBackfiller, journalCtx configuredprogress.Context,
	limits configuredprogress.JournalLimits, terminals []handoffTerminalCertificate) error {
	for _, terminal := range terminals {
		if terminal.uc == nil || terminal.tr == nil {
			return configuredprogress.ErrUntrusted
		}
		if err := store.BackfillJournalObservation(ctx, journalCtx, limits, terminal.uc, terminal.tr); err != nil {
			return fmt.Errorf("backfilling handoff terminal certificate at root epoch %d round %d: %w",
				terminal.uc.GetRootEpoch(), terminal.uc.GetRoundNumber(), err)
		}
	}
	return nil
}

func reapplyHandoffTerminalCertificatesWithArchive(ctx context.Context, store handoffObservationBackfiller,
	candidateWriter handoffHistoricalCandidateWriter, localArchive handoffArchiveReader, archiveContext archive.Context,
	journalCtx configuredprogress.Context, limits configuredprogress.JournalLimits, terminals []handoffTerminalCertificate) error {
	for _, terminal := range terminals {
		if terminal.uc == nil || terminal.tr == nil || terminal.uc.InputRecord == nil || len(terminal.uc.InputRecord.BlockHash) != 32 ||
			len(terminal.uc.InputRecord.PreviousHash) != 32 {
			return configuredprogress.ErrUntrusted
		}
		err := store.BackfillJournalObservation(ctx, journalCtx, limits, terminal.uc, terminal.tr)
		if err == nil {
			continue
		}
		if !errors.Is(err, configuredprogress.ErrUnavailable) || localArchive == nil || candidateWriter == nil {
			return fmt.Errorf("backfilling handoff terminal certificate at root epoch %d round %d: %w",
				terminal.uc.GetRootEpoch(), terminal.uc.GetRoundNumber(), err)
		}
		var q archive.Request
		q.Context = archiveContext
		copy(q.BlockHash[:], terminal.uc.InputRecord.BlockHash)
		// The base representation is read here on purpose (bft-core#876): the record is authenticated below and nothing compares it with a journal-derived manifest; a selected variant certifies the same input record.
		retained := false
		retain := func(record *archive.Record) error {
			return archivewiring.RetainTerminalCandidate(ctx, candidateWriter, journalCtx, limits, q, record, terminal.uc)
		}
		reader := localArchive
		if fallback, ok := localArchive.(remoteFallbackArchive); ok {
			fallback.accept = func(record *archive.Record) error {
				err := retain(record)
				retained = err == nil
				return err
			}
			reader = fallback
		}
		record, archiveErr := reader.Get(q)
		if errors.Is(archiveErr, archive.ErrUnavailable) {
			return fmt.Errorf("%w: handoff terminal body %x is unavailable in both journal and archive",
				configuredprogress.ErrUnavailable, q.BlockHash)
		}
		if archiveErr != nil {
			return fmt.Errorf("loading handoff terminal body %x from archive: %w", q.BlockHash, archiveErr)
		}
		if !retained {
			if err := retain(record); err != nil {
				return err
			}
		}
		if err := store.BackfillJournalObservation(ctx, journalCtx, limits, terminal.uc, terminal.tr); err != nil {
			return fmt.Errorf("backfilling handoff terminal certificate at root epoch %d round %d after archive recovery: %w",
				terminal.uc.GetRootEpoch(), terminal.uc.GetRoundNumber(), err)
		}
	}
	return nil
}

type shardNodeRunFlags struct {
	*baseFlags
	keyConfFlags
	trustBaseFlags
	shardConfFlags
	p2pFlags

	Executor string // "fake" or "engine-api"

	// engine-api executor only — see engineapi.Config.
	EngineURL string
	EthURL    string
	// ActivationSourceURL is the optional VR endpoint of the activation schedule's fence (newActivationGate).
	ActivationSourceURL string
	JWTSecret           string
	EngineFeeCollector  string
	ExpectedGenesisHash string

	// The two files `ubft engine-api genesis` emits. They are required together: when given, the node
	// runs on the full shard configuration and configures a checked genesis origin plus its bootstrap
	// snapshot for the v2 derivation. Without them, the v2 build path refuses to derive.
	GenesisFile            string
	FullShardConf          string
	ExpectedOriginIdentity string
	EVMTransitionFile      string
	// RegistryLayout is the layout of the deployment's SealRegistry (1 or 2); it must be the one the genesis
	// was generated with, because G commits to it.
	RegistryLayout uint64
	// B1Profile enables the fresh-B1 deployment (registry layout 3): the profile `ubft engine-api b1-profile` derived. The genesis, the
	// node's Update admission and the paired client's bindings are all checked against it.
	B1Profile                string
	QualityGenesisIdentities string

	LUCStoreFile         string
	ExecutionJournal     string
	JournalCandidates    int
	JournalObservations  int
	JournalBytes         int64
	ArchiveStore         string
	ArchiveReplicas      []string
	ArchivePublicReads   bool // serve archive reads to non-validators under a separate budget
	SnapshotSource       bool // serve installed activations and signed history to a local publisher
	UCRelayAfter         time.Duration
	BlockInterval        time.Duration // best-effort minimum interval between blocks (bft-core#1167); 0 = one per certification round trip
	FollowSources        []string      // non-root bootstrap peers; set, roots are refused while this node is not active
	ArchivePrune         bool
	TrustHistoryProfile2 bool
	UTBGenesisFile       string // enables the signed trust-base entry (UTB) profile: the canonical genesis entry (trust-base utb-genesis)
	UTBGenesisID         string // its EntryID, the pin
	UTBEntriesDBFile     string
	UTBProtocolConfigID  string      // the pinned identity of the deployment's protocol tuple (pinnedProtocol)
	UTBPin               utbPinFlags // start the UTB history from a pinned recent entry (shard nodes and followers only)
	PairedActivationRPC  string
	Q3Lane               bool // the Q3 acceptance lane: this node's own verified V3 runtime from the pinned genesis
	Q3JournalDB          string
	Restore              bool
	RestoreTipUC         string
	RestoreTipTR         string
	RestoreTrustBodyID   string
	CertifiedBase        bool
	CheckpointSeed       string // the checked catalog directory for a certified-base restore
	CheckpointDutyRPC    string
	CheckpointVoter      bool // a completed certified base, admitted by the validator supervisor with an independent signer
	RestorePinPolicy     checkpointFetchPolicy

	RequireCertifiedBlockIntervalV1 bool

	// CertifiedRecordStore enables the certified-block record store (#14) at this path. Empty, the default,
	// constructs nothing, and the node runs exactly as before. See startCertifiedRecord.
	CertifiedRecordStore  string
	CertifiedRecordRetain int
	// CertifiedRecordGate withholds leadership and the signature while the durable record cannot prove
	// readiness for the held certificate's child (#14 W3b-1). It requires CertifiedRecordStore; set alone
	// it stops startup. Off by default so asking for a store does not silently change voting.
	CertifiedRecordGate bool
	// CertifiedRecordCaptureTimeout bounds one witness acquisition over --eth-url.
	CertifiedRecordCaptureTimeout time.Duration
	// The EVM genesis parameters the SealRegistry deployment was generated with, used only with
	// CertifiedRecordStore.
	RegistryEVMGasLimit  uint64
	RegistryEVMCoinbase  string
	RegistryEVMExtraData string

	HandshakeNodes           int
	CertNodes                int
	HeartbeatInterval        time.Duration
	StartupHandshakeInterval time.Duration
	InactivityTimeout        time.Duration

	// EvidenceServe / EvidenceRecover switch the two halves of authenticated-evidence anchor
	// recovery (#92) independently — see the flag help and shardnode.RecoveryOptions.
	EvidenceServe   bool
	EvidenceRecover bool

	RPCServerAddress string // exposes /api/v1/metrics and /api/v1/health when set
	// OperatorAllowedSources lists the addresses and CIDR prefixes whose requests the operator endpoints answer (default loopback only)
	OperatorAllowedSources string
	// OperatorAllowedHosts are the host names, besides IP literals and localhost, the operator endpoints accept in a request's Host header
	OperatorAllowedHosts string

	shardNodeSigningFlags
}

const requireCertifiedBlockIntervalV1Flag = "require-certified-block-interval-v1"

func shardNodeRunCmd(baseFlags *baseFlags) *cobra.Command {
	return shardNodeExecutionCmd(baseFlags, false)
}

func shardNodeRestoreCmd(baseFlags *baseFlags) *cobra.Command {
	return shardNodeExecutionCmd(baseFlags, true)
}

func shardNodeExecutionCmd(baseFlags *baseFlags, restore bool) *cobra.Command {
	flags := &shardNodeRunFlags{baseFlags: baseFlags}
	flags.Restore = restore
	cmd := &cobra.Command{
		Use:   "run",
		Short: "Run a shard node",
		Long: `Run a shard node: an Engine API adapter or other executor, certifying state-root
transitions against the BFT Core root chain. See docs/shard-protocol.md for the round
protocol and docs/engine-api-adapter-plan.md for how this command's pieces fit together.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return shardNodeRun(cmd.Context(), flags, cmd.Flags().Changed)
		},
	}
	if restore {
		cmd.Use = "restore"
		cmd.Short = "Restore an empty shard node from certified archive records and verified handoffs, then run"
		cmd.Flags().StringVar(&flags.RestoreTipUC, "tip-uc", "", "canonical CBOR file containing the operator-pinned latest certified UC")
		cmd.Flags().StringVar(&flags.RestoreTipTR, "tip-tr", "", "canonical CBOR file containing that UC's technical record")
		cmd.Flags().StringVar(&flags.RestoreTrustBodyID, "trust-body-id", "", "0x-prefixed BodyID of the pinned current trust base")
		cmd.Flags().BoolVar(&flags.CertifiedBase, "certified-base", false, "start at the pinned block instead of replaying from genesis: the execution client must "+
			"hold the imported state of exactly that block as its head and finality. The node has no history below the block and follows by default")
		cmd.Flags().StringVar(&flags.CheckpointSeed, "checkpoint-seed", "", "use the activation history from this downloaded checkpoint directory with --certified-base")
		flags.RestorePinPolicy.addPinFlags(cmd)
	}

	cmd.Flags().BoolVar(&flags.CheckpointVoter, "checkpoint-voter", false,
		"resume a completed certified base with a signing authority after the validator readiness check")
	cmd.Flags().StringVar(&flags.CheckpointDutyRPC, "checkpoint-duty-rpc", "", "loopback validator supervisor serving the live checkpoint authority admission")

	flags.addKeyConfFlags(cmd, false)
	flags.addTrustBaseFlags(cmd)
	flags.addShardConfFlags(cmd, false)
	flags.addP2PFlags(cmd)

	cmd.Flags().StringVar(&flags.Executor, "executor", "fake",
		"which Executor to run: \"fake\" (deterministic in-memory, no external process) or \"engine-api\" (drives an Ethereum execution client)")
	cmd.Flags().StringVar(&flags.ActivationSourceURL, "activation-source-url", "", activationSourceUsage)
	cmd.Flags().StringVar(&flags.EngineURL, "engine-url", "http://127.0.0.1:8551",
		"engine-api executor only: URL of the execution client's authenticated Engine API endpoint")
	cmd.Flags().StringVar(&flags.EthURL, "eth-url", "http://127.0.0.1:8545",
		"engine-api executor only: URL of the execution client's plain eth_* JSON-RPC endpoint")
	cmd.Flags().StringVar(&flags.EngineFeeCollector, "engine-fee-collector", "0x0000000000000000000000000000000000000000",
		"engine-api executor only: configured fee collector address, which must match the execution client's --unicity.fee-collector")
	cmd.Flags().StringVar(&flags.ExpectedGenesisHash, "expected-genesis-hash", "",
		"engine-api executor only: the execution client's expected genesis block hash (0x-prefixed). "+
			"Operator-configured; when set it is verified before the node can vote. A chain id does not "+
			"establish genesis identity, and a matching genesis does not establish agreement on future forks")
	cmd.Flags().StringVar(&flags.EVMTransitionFile, "engine-epoch-transition", "",
		"engine-api executor only: path to the canonical transition emitted by the installed root handoff; sent while the authenticated parent is in the old epoch")
	cmd.Flags().StringVar(&flags.GenesisFile, "genesis", "",
		"path to the finalized genesis JSON emitted by `ubft engine-api genesis`; with --full-shard-conf it "+
			"configures a checked genesis origin and bootstrap snapshot, and the client's block 0 is required to match it")
	cmd.Flags().StringVar(&flags.FullShardConf, "full-shard-conf", "",
		"path to the full shard configuration emitted by `ubft engine-api genesis` (the base conf plus "+
			"seal_registry_genesis). The node runs on this configuration, because the v2 derivation requires the "+
			"observation's shard configuration hash to equal the genesis origin's full configuration hash")
	cmd.Flags().Uint64Var(&flags.RegistryLayout, "registry-layout", 1,
		"SealRegistry layout the genesis was generated with: 1 (sealRegistry/v1) or 2 (assignment-aware sealRegistry/v2)")
	cmd.Flags().StringVar(&flags.B1Profile, "b1-profile", "",
		"fresh-B1 deployment: the profile `ubft engine-api b1-profile` derived. Selects registry layout 3, admits the registry's committed Updates "+
			"under it and requires --genesis, --full-shard-conf, --execution-journal and --trust-history-profile-2")
	cmd.Flags().StringVar(&flags.QualityGenesisIdentities, "quality-genesis-identities", "", "genesis validator identities bound by the governed shard configuration's quality assignment digest")
	cmd.Flags().StringVar(&flags.ExpectedOriginIdentity, "expected-origin-identity", "",
		"optional 0x-prefixed 32-byte expected genesis origin identity; when set, startup refuses a mismatch")
	cmd.Flags().StringVar(&flags.JWTSecret, "jwt-secret", "",
		"engine-api executor only: path to the 32-byte hex JWT secret shared with the execution client (default: $UBFT_HOME/jwt.hex)")
	cmd.Flags().StringVar(&flags.LUCStoreFile, "luc-store", "",
		fmt.Sprintf("path to the last-certificate store, for restart recovery (default: %s)", filepath.Join("$UBFT_HOME", lucStoreFileName)))
	cmd.Flags().StringVar(&flags.ExecutionJournal, "execution-journal", "",
		"path to the configured-origin v2 full-history proposal and certification journal (fresh D2 lane state required)")
	cmd.Flags().IntVar(&flags.JournalCandidates, "journal-candidates", 256,
		"maximum retained candidate bodies with --execution-journal; admission stops at capacity")
	cmd.Flags().IntVar(&flags.JournalObservations, "journal-observations", 512,
		"maximum retained certificate observations with --execution-journal; admission stops at capacity")
	cmd.Flags().Int64Var(&flags.JournalBytes, "journal-bytes", defaultJournalBytes,
		fmt.Sprintf("maximum retained hot journal bytes with --execution-journal, at least %d; pruning requires --archive-prune", configuredprogress.MinValidatorJournalBytes))
	cmd.Flags().StringVar(&flags.ArchiveStore, "archive-store", "",
		"local certified archive directory; requires --execution-journal. Replicas are derived from the shard's validators (the next three after this node in peer-ID order, any two sufficing) unless exactly two --archive-replica peer IDs are given")
	cmd.Flags().DurationVar(&flags.UCRelayAfter, "uc-relay-after", time.Second,
		"with no adopted certificate for this long, ask two active shard peers for the certificate they hold (verified like a root's response); 0 disables")
	cmd.Flags().DurationVar(&flags.BlockInterval, "target-block-interval", 0,
		"only for a network without a timing record in its registry; with a record this flag has no effect and does not stop the start, because the record sets the interval. "+
			"Best-effort minimum interval between this validator's blocks: the leader delays building until it has passed since its previous block, and a follower waits that much longer for it. "+
			"Not part of block validity; peers and replay never check it. 0 (the default) builds one block per certification round trip. Without a record, the shard conf's T2 must cover it (see 'shard-node doctor')")
	cmd.Flags().BoolVar(&flags.RequireCertifiedBlockIntervalV1, requireCertifiedBlockIntervalV1Flag, false,
		"require a positive certified block interval and support for its v1 signing policy")
	cmd.Flags().BoolVar(&flags.ArchivePublicReads, "archive-public-reads", false,
		"serve archive reads (never writes) to peers that are not validators, such as root-free followers, under a separate bounded budget")
	cmd.Flags().BoolVar(&flags.SnapshotSource, "snapshot-source", false,
		"serve the full-history follower's signed UTB and installed Q3 activations on its loopback operator RPC for seed publish")
	cmd.Flags().StringSliceVar(&flags.FollowSources, "follow-source", nil,
		"libp2p multiaddress of a non-root peer (shard validator or archive replica) to bootstrap from while this node is not an active validator; with it set, root connections are refused until activation")
	cmd.Flags().StringSliceVar(&flags.ArchiveReplicas, "archive-replica", nil,
		"explicit replica peer ID; set exactly twice with --archive-store to replace the derived replica set with this fixed pair (both required)")
	cmd.Flags().BoolVar(&flags.ArchivePrune, "archive-prune", false,
		"advance the certified frontier and prune acknowledged journal history; requires --archive-store")
	cmd.Flags().BoolVar(&flags.TrustHistoryProfile2, "trust-history-profile-2", false,
		"verify old-set handoff commit proofs before admitting successor trust epochs; requires --execution-journal")
	cmd.Flags().StringVar(&flags.PairedActivationRPC, "paired-activation-rpc", "", "receive verified-activation availability hints from the paired loopback root")
	cmd.Flags().BoolVar(&flags.Q3Lane, "q3-lane", false,
		"run the Q3 acceptance lane: follow V3 root epochs through this node's own verified runtime (requires --trust-history-profile-2)")
	cmd.Flags().StringVar(&flags.Q3JournalDB, "q3-journal-db", "",
		fmt.Sprintf("Q3 install journal database (default: %s)", filepath.Join("$UBFT_HOME", q3JournalDBFileName)))
	_ = cmd.Flags().MarkHidden("q3-lane")
	_ = cmd.Flags().MarkHidden("q3-journal-db")
	cmd.Flags().StringVar(&flags.CertifiedRecordStore, "certified-record-store", "",
		"path of the certified-block record store (#14); empty leaves it off. Requires --executor engine-api and a SealRegistry shard configuration. The record is reloaded and reported at startup, and the witness of every block the round commits is captured over --eth-url and published; none of it changes voting")
	cmd.Flags().IntVar(&flags.CertifiedRecordRetain, "certified-record-retain", defaultCertifiedRecordRetain,
		"non-genesis certified records to retain, counting the newest")
	cmd.Flags().BoolVar(&flags.CertifiedRecordGate, "certified-record-gate", false,
		"withhold leadership and the signature while the certified-block record cannot prove readiness for the held certificate's child (#14 W3b-1); requires --certified-record-store")
	cmd.Flags().DurationVar(&flags.CertifiedRecordCaptureTimeout, "certified-record-capture-timeout", recordwiringDefaultAcquireTimeout,
		"bound on one witness acquisition over --eth-url (with --certified-record-store)")
	cmd.Flags().Uint64Var(&flags.RegistryEVMGasLimit, "registry-evm-gas-limit", defaultGasLimit,
		"EVM genesis gas limit the SealRegistry deployment was generated with (with --certified-record-store)")
	cmd.Flags().StringVar(&flags.RegistryEVMCoinbase, "registry-evm-coinbase", "0x0000000000000000000000000000000000000000",
		"EVM genesis coinbase the SealRegistry deployment was generated with (with --certified-record-store)")
	cmd.Flags().StringVar(&flags.RegistryEVMExtraData, "registry-evm-extra-data", "0x",
		"EVM genesis extraData the SealRegistry deployment was generated with, 0x-prefixed hex (with --certified-record-store)")
	cmd.Flags().StringVar(&flags.UTBGenesisFile, "utb-genesis", "", "enable the signed trust-base entry (UTB) profile: the canonical genesis entry file (see: trust-base utb-genesis); requires --utb-genesis-id")
	cmd.Flags().StringVar(&flags.UTBGenesisID, "utb-genesis-id", "", "the EntryID of the UTB genesis entry (0x-prefixed SHA-256): the pin the genesis file must match")
	cmd.Flags().StringVar(&flags.UTBEntriesDBFile, "utb-entries-db", "", fmt.Sprintf("UTB finalized entries database (default: %s)", filepath.Join("$UBFT_HOME", shardUTBEntriesDBFileName)))
	cmd.Flags().StringVar(&flags.UTBProtocolConfigID, "utb-protocol-config-id", "", utbProtocolPinUsage)
	flags.UTBPin.add(cmd)
	cmd.Flags().IntVar(&flags.HandshakeNodes, "handshake-nodes", shardnode.DefaultBFTClientOptions.HandshakeNodes, "number of root nodes to handshake with")
	cmd.Flags().IntVar(&flags.CertNodes, "cert-nodes", shardnode.DefaultBFTClientOptions.CertNodes, "number of root nodes to submit each certification request to")
	cmd.Flags().DurationVar(&flags.HeartbeatInterval, "heartbeat-interval", shardnode.DefaultBFTClientOptions.HeartbeatInterval, "how often to check for root-chain inactivity")
	cmd.Flags().DurationVar(&flags.StartupHandshakeInterval, "startup-handshake-interval", shardnode.DefaultBFTClientOptions.StartupHandshakeInterval, "re-send the handshake this often (with backoff, capped at the inactivity timeout) until the first certificate arrives; zero disables")
	cmd.Flags().DurationVar(&flags.InactivityTimeout, "inactivity-timeout", shardnode.DefaultBFTClientOptions.InactivityTimeout, "re-handshake if no certificate has been received for this long")
	cmd.Flags().BoolVar(&flags.EvidenceServe, "evidence-serve", true,
		"retain observed certificates and answer other validators' requests for anchor evidence (#92)")
	cmd.Flags().BoolVar(&flags.EvidenceRecover, "evidence-recover", false,
		"obtain and apply authenticated evidence for this node's own missing execution anchor (#92); off by default — it depends on peers answering and ends in a finality-changing executor call")
	cmd.Flags().StringVar(&flags.RPCServerAddress, "rpc-server-address", "",
		`address for the metrics/health HTTP server, in the form "host:port". Not started if empty.`)
	cmd.Flags().StringVar(&flags.OperatorAllowedSources, "operator-allowed-sources", defaultOperatorSources, operatorSourcesUsage)
	cmd.Flags().StringVar(&flags.OperatorAllowedHosts, "operator-allowed-hosts", "", operatorHostsUsage)
	flags.addSigningAuthorityFlags(cmd)

	return cmd
}

// defaultJournalBytes holds seven blocks of the largest size with their certificates.
const defaultJournalBytes = 64 << 20

// A fresh invocation may create stores only in fresh paths. Only a journal
// bearing this exact request's checkpoint can reopen existing restore paths.
// anchor is the recovery anchor of a journal whose archive restore has already
// completed (nil otherwise); restoreStartup decides what such a journal starts as.
func checkRestorePaths(flags *shardNodeRunFlags) (checkpoint configuredprogress.RestoreCheckpoint, anchor *configuredprogress.RestoreAnchor, err error) {
	checkpoint, anchor, err = configuredprogress.ReadArchiveRestoreState(flags.ExecutionJournal)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return checkpoint, nil, fmt.Errorf("restore requires a fresh BFT data directory or a matching checkpoint at %s: %w", flags.ExecutionJournal, err)
	case anchor != nil:
		return checkpoint, anchor, nil
	case checkpoint == (configuredprogress.RestoreCheckpoint{}):
		return checkpoint, nil, fmt.Errorf("restore requires a fresh BFT data directory or a matching checkpoint: %s already exists", flags.ExecutionJournal)
	}
	paths := []string{flags.PathWithDefault(flags.LUCStoreFile, lucStoreFileName)}
	if checkpoint == (configuredprogress.RestoreCheckpoint{}) {
		paths = append(paths, flags.ExecutionJournal+".trust")
	}
	if checkpoint == (configuredprogress.RestoreCheckpoint{}) || !flags.TrustHistoryProfile2 {
		paths = append(paths, flags.ExecutionJournal+".handoffs")
	}
	for _, path := range paths {
		if _, err := os.Lstat(path); err == nil {
			return checkpoint, nil, fmt.Errorf("restore requires a fresh BFT data directory: %s already exists", path)
		} else if !errors.Is(err, fs.ErrNotExist) {
			return checkpoint, nil, fmt.Errorf("checking fresh BFT path %s: %w", path, err)
		}
	}
	if checkpoint != (configuredprogress.RestoreCheckpoint{}) {
		return checkpoint, nil, nil
	}
	entries, err := os.ReadDir(flags.ArchiveStore)
	if err == nil && len(entries) != 0 {
		return checkpoint, nil, fmt.Errorf("restore archive directory %s is not empty; supply a fresh directory", flags.ArchiveStore)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return checkpoint, nil, fmt.Errorf("checking restore archive directory: %w", err)
	}
	return checkpoint, nil, nil
}

func initializeCrossEpochRestore(ctx context.Context, path string, c configuredprogress.Context, uc *types.UnicityCertificate,
	tr *certification.TechnicalRecord, scope [32]byte) (configuredprogress.RestoreCheckpoint, error) {
	intent, err := archivewiring.CrossEpochRestoreIntent(uc, tr, scope)
	if err != nil {
		return intent, err
	}
	return configuredprogress.CreateCrossEpochRestore(ctx, path, configuredprogress.Settings{Retain: 128}, c, intent)
}

// restoreStart is how `shard-node restore` starts. A fresh or interrupted restore restores from the pin (the effective flags are the
// caller's). A journal whose restore has completed under THIS pin (its checkpoint's pin ID covers the UC, the TR, the trust BodyID and the
// paths, and the checkpoint names the installed anchor) starts as `shard-node run` (effective flags with Restore false, no pin): its
// stores have been an ordinary node's since, possibly into later root epochs, and replaying the old pin would authenticate it under the
// node's current epoch (the restart of bft-core#1309: "certificate root epoch 1, current 3"). A supervisor may therefore repeat the same
// restore command on every start, as the validator container does until its node is active. A legacy cross-epoch restore without a
// checkpoint cannot be matched to this pin and is started with `shard-node run` by the operator.
type restoreStartup struct {
	flags      *shardNodeRunFlags
	checkpoint configuredprogress.RestoreCheckpoint
	uc         *types.UnicityCertificate
	tr         *certification.TechnicalRecord
	scope      [32]byte
	completed  bool
}

// certifiedBaseWithoutSigner opts out only for a fresh verified base request or a
// persisted certified base. A replay still requires its surviving authority.
func certifiedBaseWithoutSigner(flags *shardNodeRunFlags, checkpoint configuredprogress.RestoreCheckpoint) (bool, error) {
	if flags.SigningAuthoritySocket != "" || flags.SigningAuthorityCredential != "" || flags.SigningAuthorityTimeout != 0 || !flags.Q3Lane {
		return false, nil
	}
	if flags.Restore {
		return flags.CertifiedBase, nil
	}
	if !checkpoint.CertifiedBase && flags.ExecutionJournal != "" {
		var err error
		checkpoint, _, err = configuredprogress.ReadArchiveRestoreState(flags.ExecutionJournal)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return false, fmt.Errorf("checking the journal before configuring signing: %w", err)
		}
	}
	return checkpoint.CertifiedBase, nil
}

func restoreStart(flags *shardNodeRunFlags) (restoreStartup, error) {
	out := restoreStartup{flags: flags}
	if flags.Executor != "engine-api" || flags.ExecutionJournal == "" || flags.ArchiveStore == "" || !flags.ArchivePrune ||
		(!flags.CertifiedBase && flags.SigningAuthoritySocket == "") || flags.RestoreTipUC == "" || flags.RestoreTipTR == "" || flags.RestoreTrustBodyID == "" {
		return out, errors.New("restore requires --executor engine-api, --execution-journal, --archive-store, --archive-prune, a surviving --signing-authority-socket, --tip-uc, --tip-tr and --trust-body-id; local-key restore is refused")
	}
	if flags.CertifiedBase && !flags.Q3Lane {
		return out, errors.New("--certified-base requires --q3-lane: the pin and the execution client's head are checked against the verified activation history")
	}
	if flags.CheckpointSeed != "" && !flags.CertifiedBase {
		return out, errors.New("--checkpoint-seed requires --certified-base")
	}
	checkpoint, anchor, err := checkRestorePaths(flags)
	if err != nil {
		return out, err
	}
	if anchor != nil {
		if checkpoint == (configuredprogress.RestoreCheckpoint{}) {
			return out, fmt.Errorf("the archive restore of %s completed without a restore checkpoint (legacy later-epoch restore), "+
				"so this pin cannot be matched to it: start the node with `shard-node run`", flags.ExecutionJournal)
		}
		if !checkpoint.Finalizing || checkpoint.Target != anchor.Hash || checkpoint.VerifiedHeight != anchor.Height {
			return out, fmt.Errorf("the restore checkpoint of %s does not name its installed restore anchor", flags.ExecutionJournal)
		}
	}
	if checkpoint != (configuredprogress.RestoreCheckpoint{}) {
		uc, tr, err := loadRestorePin(flags.RestoreTipUC, flags.RestoreTipTR)
		if err != nil {
			return out, err
		}
		scope, err := restoreResumeScope(flags)
		if err != nil {
			return out, err
		}
		var request configuredprogress.RestoreCheckpoint
		switch {
		case flags.CertifiedBase:
			request, err = archivewiring.CertifiedBaseIntent(uc, tr, scope)
		case checkpoint.CrossEpoch():
			request, err = archivewiring.CrossEpochRestoreIntent(uc, tr, scope)
		default:
			request.Pin, err = archivewiring.RestorePinID(uc, tr, scope)
		}
		if err != nil || !checkpoint.MatchesRequest(request) {
			return out, restoreRequestMismatch(flags, checkpoint)
		}
		out.checkpoint, out.uc, out.tr, out.scope = checkpoint, uc, tr, scope
	}
	if anchor != nil {
		run := *flags
		run.Restore = false
		return restoreStartup{flags: &run, completed: true}, nil
	}
	return out, nil
}

func shardNodeRun(ctx context.Context, flags *shardNodeRunFlags, changed func(string) bool) error {
	operatorLog := slog.Default() // (a unit test drives this function with no base flags)
	if flags.baseFlags != nil {
		operatorLog = operatorLogger(flags.observe)
	}
	if err := configureOperatorSources(operatorLog, flags.OperatorAllowedSources); err != nil {
		return err
	}
	if err := configureOperatorHosts(flags.OperatorAllowedHosts); err != nil {
		return err
	}
	if flags.baseFlags != nil { // (a unit test drives this function with none)
		if err := utbprofile.Check(utbprofile.Inputs{Role: utbprofile.Shard, GenesisFile: flags.UTBGenesisFile, GenesisID: flags.UTBGenesisID,
			EntriesDB: flags.PathWithDefault(flags.UTBEntriesDBFile, shardUTBEntriesDBFileName)}); err != nil {
			return err
		}
	}
	var restoreCheckpoint configuredprogress.RestoreCheckpoint
	var restoreScope [32]byte
	var restoreUC *types.UnicityCertificate
	var restoreTR *certification.TechnicalRecord
	var readOperatorStatus func(context.Context) (archivewiring.OperatorStatus, error)
	// Before any journal is opened: until this start has succeeded, nothing on disk says that this validator's shard node can vote.
	if err := withdrawShardReplayed(flags.SigningAuthoritySocket); err != nil {
		return err
	}
	if flags.Restore {
		start, err := restoreStart(flags)
		if err != nil {
			return err
		}
		if start.completed {
			operatorLog.Info("the archive restore of this BFT data directory is complete: starting it as `shard-node run`",
				"executionJournal", flags.ExecutionJournal)
		}
		flags, restoreCheckpoint, restoreUC, restoreTR, restoreScope = start.flags, start.checkpoint, start.uc, start.tr, start.scope
	}
	if flags.TrustHistoryProfile2 && flags.ExecutionJournal == "" {
		return errors.New("--trust-history-profile-2 requires --execution-journal")
	}
	if flags.PairedActivationRPC != "" {
		if !flags.Q3Lane {
			return errors.New("--paired-activation-rpc requires --q3-lane")
		}
		if err := validatePairedActivationOrigin(flags.PairedActivationRPC); err != nil {
			return err
		}
	}
	if flags.Q3Lane && !flags.TrustHistoryProfile2 {
		return errors.New("--q3-lane requires --trust-history-profile-2")
	}
	if flags.SnapshotSource {
		if flags.Restore || len(flags.FollowSources) == 0 || !flags.Q3Lane || flags.UTBGenesisFile == "" || !flags.ArchivePrune {
			return errors.New("--snapshot-source requires a full-history follower with --follow-source, --q3-lane, --utb-genesis and --archive-prune")
		}
		if err := validatePairedActivationOrigin("http://" + flags.RPCServerAddress); err != nil {
			return fmt.Errorf("--snapshot-source requires a loopback --rpc-server-address: %w", err)
		}
	}
	if err := validateB1RunFlags(flags); err != nil {
		return err
	}
	if flags.EVMTransitionFile != "" && flags.Executor != "engine-api" {
		return errors.New("--engine-epoch-transition requires --executor=engine-api")
	}
	if !archiveFlagsValid(flags.ArchiveStore, flags.ExecutionJournal, flags.ArchiveReplicas) {
		return archivewiring.ErrConfig
	}
	if flags.ArchivePrune && flags.ArchiveStore == "" {
		return archivewiring.ErrConfig
	}
	if flags.ExecutionJournal != "" && flags.EvidenceRecover {
		return errors.New("--evidence-recover cannot be combined with --execution-journal: evidence recovery bypasses durable journal admission")
	}
	if err := validateJournalLimits(flags); err != nil {
		return err
	}
	// The record gate needs the store it reads. Checked before anything is built so the refusal is the
	// operator's configuration, not a downstream symptom of a node running without the record it was
	// asked to consult.
	if err := validateCertifiedRecordFlags(flags.CertifiedRecordStore, flags.CertifiedRecordGate); err != nil {
		return err
	}

	keyConf, err := flags.loadKeyConf(flags.baseFlags, false)
	if err != nil {
		return fmt.Errorf("loading key configuration: %w", err)
	}
	authKeyPair, err := keyConf.AuthKeyPair()
	if err != nil {
		return fmt.Errorf("creating auth key pair: %w", err)
	}

	shardConf, err := loadRunShardConf(flags, changed)
	if err != nil {
		return err
	}
	minCertifiedBlockInterval, err := shardnode.MinCertifiedBlockInterval(shardConf)
	if err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	if flags.RequireCertifiedBlockIntervalV1 && minCertifiedBlockInterval == 0 {
		return fmt.Errorf("--%s needs a positive %s in the shard configuration", requireCertifiedBlockIntervalV1Flag, shardnode.MinCertifiedBlockIntervalParam)
	}
	pace, err := certification.PaceOf(shardConf)
	if err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	rootBlockRate := consensus.ShardRootBlockRate(pace)
	if ignored, err := ignoredIntervalFlag(flags.Executor, shardConf, flags.BlockInterval); err != nil {
		return err
	} else if ignored != nil {
		flags.observe.Logger().Warn("--target-block-interval has no effect: "+intervalFromRecord, "flag", flags.BlockInterval, "reason", ignored.Error())
		flags.BlockInterval = 0
	}
	if err := shardnode.CheckCertifiedBlockInterval(minCertifiedBlockInterval, flags.BlockInterval, pace.T2, rootBlockRate); err != nil {
		return fmt.Errorf("invalid shard configuration: %w", err)
	}
	// A block interval the shard's T2 cannot cover turns every paced round into a root-chain timeout: refuse it before anything starts.
	if err := shardnode.CheckBlockInterval(flags.BlockInterval, pace.T2, rootBlockRate); err != nil {
		return fmt.Errorf("--target-block-interval: %w (regenerate the shard conf with a larger --t2-timeout, or lower the interval)", err)
	}
	if err := checkEVMPace(shardConf, pace); err != nil {
		return err
	}
	if err := shardnode.CheckInactivityMargin(flags.BlockInterval, pace.T2, rootBlockRate, flags.InactivityTimeout); err != nil {
		flags.observe.Logger().Warn("--target-block-interval is close to --inactivity-timeout", "reason", err.Error())
	}

	// How certification requests are signed is decided once, here, before anything is built: with the
	// key configuration's signing key as before, or through a signing authority when one is configured
	// (#105). In the second case no local signer is kept or passed to the round.
	var checkCheckpointDuty func(context.Context) (checkpointDutyReport, error)
	var installedCheckpointEpoch func() uint64
	var checkpointConf atomic.Pointer[types.PartitionDescriptionRecord]
	var checkpointConfByRoot sync.Map // activated root epoch to its verified shard configuration
	if flags.CheckpointVoter {
		if err := validateCheckpointDutyURL(flags.CheckpointDutyRPC); err != nil {
			return err
		}
	}
	if flags.CheckpointVoter && (!flags.Q3Lane || !flags.TrustHistoryProfile2 || flags.ExecutionJournal == "" ||
		flags.Restore || flags.UTBGenesisFile == "" || flags.SigningAuthoritySocket == "" || flags.SigningAuthorityCredential == "") {
		return errors.New("checkpoint voting needs a completed certified-base journal, Q3 with pinned UTB, and signing authority credentials")
	}
	withoutSigner, err := certifiedBaseWithoutSigner(flags, restoreCheckpoint)
	if err != nil {
		return err
	}
	signing := &certificationSigning{followOnly: true, close: func() {}, describe: "certified-base follower without a signer"}
	if !withoutSigner {
		signing, err = buildCertificationSigning(&flags.shardNodeSigningFlags, keyConf, shardConf, flags.Restore || flags.TrustHistoryProfile2)
	}
	if err != nil {
		return fmt.Errorf("configuring certification signing: %w", err)
	}
	defer signing.close()
	if flags.Restore && !withoutSigner {
		guard, ok := signing.authority.(interface {
			RestoreReadiness(context.Context, uint64) error
		})
		if !ok {
			return errors.New("restore requires a signing authority with a surviving high-water record")
		}
		if err := guard.RestoreReadiness(ctx, 0); err != nil {
			return fmt.Errorf("restore signing authority is not ready: %w", err)
		}
	}

	trustBases, err := flags.loadTrustBases(flags.baseFlags)
	if err != nil {
		return fmt.Errorf("loading trust base: %w", err)
	}
	if len(trustBases) != 1 {
		return fmt.Errorf("shard-node run requires exactly one --trust-base, got %d", len(trustBases))
	}
	if flags.Restore && !flags.TrustHistoryProfile2 {
		expected, parseErr := hexToHash(flags.RestoreTrustBodyID)
		actual, hashErr := trustBases[0].Hash(crypto.SHA256)
		if parseErr != nil || hashErr != nil || !bytes.Equal(expected, actual) {
			return fmt.Errorf("restore trust BodyID differs from configured trust base: parse=%v hash=%v", parseErr, hashErr)
		}
	}
	initialTrustStore, err := shardnode.NewFileTrustBaseStore(trustBases[0], flags.observe.Logger())
	if err != nil {
		return fmt.Errorf("creating trust base store: %w", err)
	}
	protocol, err := pinnedProtocol(trustBases[0], flags.UTBGenesisFile != "", flags.Q3Lane, flags.UTBProtocolConfigID)
	if err != nil {
		return err
	}
	if shardConf.PartitionTypeID == epochtrust.EVMPartitionTypeID {
		if err := checkGenesisQualityProfile(protocol, shardConf); err != nil {
			return err
		}
	}
	utbEntries, closeUTB, err := openShardUTBStore(flags, trustBases[0], operatorLog)
	if err != nil {
		return err
	}
	defer closeUTB()
	var trustBaseStore shardnode.TrustBaseStore = initialTrustStore
	var historicalTrust *shardnode.HistoricalTrustBaseStore

	bootNodes, err := getBootStrapNodes(flags.BootstrapAddresses)
	if err != nil {
		return fmt.Errorf("boot nodes parameter error: %w", err)
	}
	bootstrapConnectRetry := &network.BootstrapConnectRetry{
		Count: flags.BootstrapConnectRetryCount,
		Delay: flags.BootstrapConnectRetryDelay,
	}
	followSources, err := getBootStrapNodes(flags.FollowSources)
	if err != nil {
		return fmt.Errorf("follow sources parameter error: %w", err)
	}
	// A root-free follower bootstraps from its follow sources only and keeps every known root closed while it is not active (the role is
	// read on each connection: activation opens the roots without a restart). The roots' addresses are still learned, for that moment.
	follower := newRootFreeRole(len(followSources) != 0, trustBases)
	if utbEntries != nil {
		// every authenticated UTB entry retained before a restart names a root committee, whether or not its activation followed: learned
		// here, before any follower networking opens (OnEntry fires only for entries appended from now on)
		if err := seedRootsFromUTB(follower, utbEntries); err != nil {
			return err
		}
	}

	peerBoot := bootNodes
	if follower.enabled {
		peerBoot = followSources
	}
	peerConf, err := network.NewPeerConfiguration(flags.Address, flags.AnnounceAddresses, authKeyPair, peerBoot, bootstrapConnectRetry)
	if err != nil {
		return fmt.Errorf("creating peer configuration: %w", err)
	}
	peerConf.MaxConnectionsPerIP = flags.MaxConnectionsPerIP
	peerConf.Gater = &network.RoleGater{Deny: follower.deny}
	peer, err := network.NewPeer(ctx, peerConf, flags.observe.Logger(), flags.observe.PrometheusRegisterer())
	if err != nil {
		return fmt.Errorf("creating peer: %w", err)
	}
	if utbEntries != nil {
		peer.RegisterProtocolHandler(utbmirror.Protocol, utbmirror.NewServer(utbEntries).Handler)
	}
	follower.setRevoke(func() { peer.RevokeDenied() })
	if follower.enabled {
		for _, root := range bootNodes {
			peer.Network().Peerstore().AddAddrs(root.ID, root.Addrs, libp2ppeerstore.PermanentAddrTTL)
		}
	}

	shardNet, err := network.NewShardNetwork(peer, flags.observe, network.DefaultShardNetworkOptions)
	if err != nil {
		return fmt.Errorf("creating shard network: %w", err)
	}

	// The configuration THIS node was started with, hashed the way certificates commit to it. Every
	// certificate this node accepts — live, restored from disk, or recovered as evidence — must name
	// it (#134), so it is computed once here, for every deployment, not only when recovery is on.
	//
	// Computed BEFORE the executor so the engine-api adapter can take it as part of its derivation
	// context: a seal build derives the canonical root input from a certificate authenticated
	// against THIS node's configuration, never the certificate's own (F2c §3). It used to be
	// computed after buildExecutor, which would have meant either recomputing it or deriving against
	// an unauthenticated configuration.
	confHash, err := shardConf.Hash(crypto.SHA256)
	if err != nil {
		return fmt.Errorf("hashing the shard configuration: %w", err)
	}

	// The checked genesis origin and its bootstrap snapshot, when the node was configured with the two
	// artifacts `ubft engine-api genesis` emits. The origin is re-derived from the finalized JSON
	// against this node's own full shard configuration and pinned artifact, so it is this node's only
	// chance to notice it was handed the wrong genesis; the operator's expected identity, when set, is
	// checked against it. The adapter uses this snapshot for v2 block-1 derivation.
	var origin registrygenesis.GenesisOrigin
	var bootstrap registryproof.Snapshot
	var b1Profile b1state.Profile
	var b1History *q3format.History
	if flags.GenesisFile != "" {
		// M1 pins one root epoch from trustBases[0]. H1/H2 multi-epoch trust bases must
		// select the epoch bound to the genesis record instead of assuming the first.
		if flags.B1Profile != "" {
			if b1Profile, b1History, err = loadB1Deployment(flags.B1Profile, trustBases[0], shardConf); err != nil {
				return err
			}
			origin, bootstrap, err = loadB1GenesisOrigin(shardConf, b1Profile, b1History, flags.GenesisFile, flags.ExpectedOriginIdentity)
		} else {
			origin, bootstrap, err = loadGenesisOriginLayout(shardConf, flags.GenesisFile, flags.ExpectedOriginIdentity, trustBases[0].GetEpoch(), flags.RegistryLayout)
		}
		if err != nil {
			return err
		}
	}
	if err := requireRestoreTrustAnchor(flags.Restore, origin, trustBases[0].GetEpoch()); err != nil {
		return err
	}
	if err := validateExecutionJournalFlags(flags, origin); err != nil {
		return err
	}
	evmTransition, err := loadEngineEpochTransition(flags.EVMTransitionFile, trustBases[0].GetEpoch())
	if err != nil {
		return err
	}

	verifierContext := &engineapi.VerifierContext{
		NetworkID:     shardConf.NetworkID,
		PartitionID:   shardConf.PartitionID,
		ShardID:       shardConf.ShardID,
		ShardConfHash: confHash,
		RootEpoch:     trustBases[0].GetEpoch(),
		TrustBases:    trustBaseStore,
		Transition:    evmTransition,
		// Kept for compatibility with callers of the former v1 adapter. The live v2 path reads the
		// applied root round from the verified parent registry snapshot instead.
		Cursor: engineapi.CursorNotActivated(),

		// The checked execution genesis and its bootstrap snapshot, when configured. They are
		// verifier-owned and consumed by the v2 bootstrap derivation.
		GenesisOrigin:     origin,
		BootstrapSnapshot: bootstrap,
	}
	executor, err := buildExecutor(ctx, flags, shardConf, verifierContext)
	if err != nil {
		return err
	}
	if closer, ok := executor.(interface{ Close() }); ok {
		defer closer.Close()
	}
	// On a VR generation (the b1 profile carries the VR hook measurement) the fence is mandatory and reads the shard's own execution
	// client, checked against the profile's pinned registry code hash; --activation-source-url may name another endpoint.
	fenceGen := vrFence{}
	sourceURL := flags.ActivationSourceURL
	if flags.B1Profile != "" {
		_, pf, perr := readB1ProfileFile(flags.B1Profile)
		if perr != nil {
			return perr
		}
		if pf.VRHookMeasurement != nil {
			fenceGen = vrFence{VR: true, CodeHash: &pf.VRHookMeasurement.RegistryCodeHash}
			switch { // the generation: the verified genesis origin's block 0, or the operator's pinned genesis hash
			case origin.Valid():
				gh := [32]byte(origin.BlockHash())
				fenceGen.GenesisHash = &gh
			case flags.ExpectedGenesisHash != "":
				h, herr := hexToHash(flags.ExpectedGenesisHash)
				if herr != nil {
					return herr
				}
				gh := [32]byte(h)
				fenceGen.GenesisHash = &gh
			}
			// the read is made at this node's own certified, committed EVM block (the engine's finalized block, which Commit moves only for a
			// block a UC certified), never the engine's `latest` and never whatever head the endpoint serves
			fenceGen.Anchor = func(ctx context.Context) ([32]byte, uint64, error) { return committedAnchor(ctx, executor) }

			if sourceURL == "" {
				sourceURL = flags.EthURL
			}
		}
	}
	activationGate, closeGate, err := newActivationGate(ctx, operatorLog, sourceURL, fenceGen)
	if err != nil {
		return err
	}
	defer closeGate()
	var executionID [32]byte
	var journalCtx configuredprogress.Context
	var handoffFollower *shardnode.HandoffFollower
	var q3rt *q3active.Runtime
	var q3Admit headAdmitter
	var q3Trust *q3shard.Q3TrustStore
	var q3Follower *q3shard.Q3Follower
	var checkpointActivations *baseActivations
	var epochTrust shardEpochTrust
	var catcher shardCatchUp
	var bootstrapConnected bool
	if flags.ExecutionJournal != "" {
		adapter, ok := executor.(*engineapi.Adapter)
		if !ok || !origin.Valid() {
			return errors.New("execution journal requires a checked engine-api executor and genesis origin")
		}
		executionID, err = adapter.CheckedExecutionConfigIdentity(ctx, [32]byte(origin.ExecutionConfigIdentity()))
		if err != nil {
			return fmt.Errorf("binding checked companion execution identity: %w", err)
		}
		journalCtx = configuredprogress.Context{
			Origin: origin, ExecutionConfigV2: executionID,
			Observation: observation.ObservationContextV2{NetworkID: shardConf.NetworkID, PartitionID: shardConf.PartitionID,
				ShardID: shardConf.ShardID, ShardConfHash: confHash, RootEpoch: trustBases[0].GetEpoch(), TrustBases: initialTrustStore},
			Record: certifiedstore.Context{NetworkID: shardConf.NetworkID, PartitionID: shardConf.PartitionID,
				ShardID: shardConf.ShardID, FullShardConfHash: confHash, Registry: origin.ProofContext(), TrustBases: initialTrustStore},
		}
		if restoreCheckpoint.CrossEpoch() {
			if err := restoreCheckpoint.CheckDescriptor(journalCtx); err != nil {
				return fmt.Errorf("checking cross-epoch restore descriptor: %w", err)
			}
		}
		freshRestore := flags.Restore && restoreUC == nil
		if freshRestore && flags.TrustHistoryProfile2 {
			restoreUC, restoreTR, err = loadRestorePin(flags.RestoreTipUC, flags.RestoreTipTR)
			if err != nil {
				return err
			}
			restoreScope, err = restoreResumeScope(flags)
			if err != nil {
				return err
			}
		}
		if flags.Restore && flags.CheckpointSeed != "" {
			genesisID, err := seed.ParseGenesisID(flags.UTBGenesisID)
			if err != nil {
				return err
			}
			opt := seed.CheckpointOptions{Pins: seed.Pins{GenesisID: genesisID, ShardConf: shardConf}, Genesis: trustBases[0], Protocol: protocol}
			checkpointActivations, err = loadBaseActivations(flags.CheckpointSeed, opt, restoreUC, restoreTR, flags.RestoreTrustBodyID)
			if err != nil {
				return err
			}
			operatorLog.Info("verified certified-base activation history from checkpoint seed", "rootEpoch", restoreUC.GetRootEpoch())
		}
		if freshRestore && flags.TrustHistoryProfile2 {
			if flags.CertifiedBase {
				// checked completely first: a request that this node's own verification refuses must never take the journal's place
				restoreCheckpoint, err = requestCertifiedBase(ctx, flags.ExecutionJournal, flags.SigningAuthoritySocket, journalCtx, restoreUC, restoreTR, restoreScope, func(ctx context.Context) error {
					// all of them: the restore's catch-up asks each source only once and doesn't connect again
					if err := peer.BootstrapConnectAll(ctx, flags.observe.Logger()); err != nil {
						return fmt.Errorf("certified base bootstrap connect: %w", err)
					}
					bootstrapConnected = true
					shard, err := archivewiring.PinShardOf(shardConf)
					if err != nil {
						return err
					}
					return checkCertifiedBasePin(ctx, basePinCheck{Genesis: trustBases[0], Protocol: protocol, Shard: shard, UC: restoreUC, TR: restoreTR,
						BodyID: flags.RestoreTrustBodyID, Limits: archivewiring.PinLimits{MemberCeiling: q3MemberCeiling(flags), Fence: gateCheckpoint(activationGate)}, Client: adapter, Origin: [32]byte(origin.BlockHash()),
						Self: peer.ID(), Boot: bootNodes, Sources: baseHistorySources(followSources, flags.ArchiveReplicas), PinPolicy: flags.RestorePinPolicy, Seed: checkpointActivations,
						Fetch: func(ctx context.Context, id libp2ppeer.ID, epoch uint64) (q3active.Bundle, error) {
							return q3delivery.Request(ctx, peer, id, epoch)
						}, Log: flags.observe.Logger()})
				})
				if err != nil {
					return err
				}
			} else if restoreUC.GetRootEpoch() > journalCtx.Observation.RootEpoch {
				restoreCheckpoint, err = initializeCrossEpochRestore(ctx, flags.ExecutionJournal, journalCtx, restoreUC, restoreTR, restoreScope)
				if err != nil {
					return fmt.Errorf("recording cross-epoch restore intent: %w", err)
				}
			}
		}
		historyDB, openErr := boltdb.New(flags.ExecutionJournal + ".trust")
		if openErr != nil {
			return fmt.Errorf("opening historical trust store: %w", openErr)
		}
		defer historyDB.Close()
		var historyOpts []shardnode.HistoryOption
		historyOpts = append(historyOpts, shardnode.WithFence(gateCheckpoint(activationGate)))
		if flags.UTBGenesisFile != "" { // the V2 handoffs this shard follows were committed by a UTB root: their certificates are version 3, also when the store reopens
			historyOpts = append(historyOpts, shardnode.WithUTBProfile())
		}
		historical, openErr := shardnode.NewHistoricalTrustBaseStore(ctx, historyDB, trustBases[0], executionID, flags.TrustHistoryProfile2, historyOpts...)
		if openErr != nil {
			return fmt.Errorf("verifying historical trust store: %w", openErr)
		}
		trustBaseStore = historical
		historicalTrust = historical
		epochTrust = historical
		verifierContext.TrustBases = historical
		if flags.TrustHistoryProfile2 {
			verifierContext.EpochAuthority = historical
		}
		if flags.B1Profile != "" && !flags.Q3Lane {
			// The pair's Update admission reads the node's own verified root history; a fixed-base deployment has no activation to install,
			// so the runtime is not attached to a root and serves only the authenticated history of its pinned genesis.
			b1Journal, jErr := flags.initDB(flags.Q3JournalDB, q3JournalDBFileName)
			if jErr != nil {
				return jErr
			}
			if closer, ok := b1Journal.(io.Closer); ok {
				defer closer.Close()
			}
			b1rt, jErr := q3active.New(q3active.Config{DB: b1Journal, Genesis: trustBases[0], Protocol: protocol, MemberCeiling: assignment.B1MaxValidators})
			if jErr != nil {
				return fmt.Errorf("b1 authority runtime: %w", jErr)
			}
			if verifierContext.B1, jErr = newB1PairConfig(b1Profile, b1rt, flags.EthURL, 10*time.Second); jErr != nil {
				return jErr
			}
			if jErr = attachShardRecordsFeed(verifierContext.B1, peer, bootNodes, follower, flags.ExecutionJournal, flags.observe.Logger()); jErr != nil {
				return jErr
			}
			// The execution client is the paired ureth: every build and import carries the pair binding its own gate compares.
			if q3Admit, jErr = wireQ3Pair(executor, b1rt, uint64(shardConf.NetworkID), origin.Valid(), [32]byte(origin.BlockHash())); jErr != nil {
				return jErr
			}
		}
		if flags.Q3Lane {
			// The shard node (the EVM pair's Go) trusts its own verification from the pinned genesis: a verified Q3 history and install
			// journal of its own, and a trust store that serves a V3 epoch only once the journal completed it.
			journalDB, jErr := flags.initDB(flags.Q3JournalDB, q3JournalDBFileName)
			if jErr != nil {
				return jErr
			}
			if closer, ok := journalDB.(io.Closer); ok {
				defer closer.Close()
			}
			if q3rt, jErr = q3active.New(q3active.Config{DB: journalDB, Genesis: trustBases[0], Protocol: protocol, MemberCeiling: q3MemberCeiling(flags)}); jErr != nil {
				return fmt.Errorf("q3 runtime: %w", jErr)
			}
			if activationGate != nil {
				q3rt.SetFence(gateCheckpoint(activationGate))
			}
			if q3Admit, jErr = wireQ3Pair(executor, q3rt, uint64(shardConf.NetworkID), origin.Valid(), [32]byte(origin.BlockHash())); jErr != nil {
				return jErr
			}
			q3Trust = q3shard.NewQ3TrustStore(ctx, historical, q3rt)
			trustBaseStore, epochTrust = q3Trust, q3Trust
			verifierContext.TrustBases = q3Trust
			verifierContext.EpochAuthority = q3Trust
			if flags.B1Profile != "" {
				if verifierContext.B1, jErr = newB1PairConfig(b1Profile, q3rt, flags.EthURL, 10*time.Second); jErr != nil {
					return jErr
				}
				if jErr = attachShardRecordsFeed(verifierContext.B1, peer, bootNodes, follower, flags.ExecutionJournal, flags.observe.Logger()); jErr != nil {
					return jErr
				}
			}
		}
	}
	if origin.Valid() && flags.Executor == "engine-api" {
		// The agreed genesis hash: buildExecutor has just required the paired client's block 0 to equal
		// origin.BlockHash(), so this line reports a value the configuration and the client agree on.
		flags.observe.Logger().Info("configured genesis origin",
			"originIdentity", origin.Identity().Hex(),
			"genesisBlockHash", origin.BlockHash().Hex(),
			"stateRoot", origin.StateRoot().Hex(),
			"fullShardConfHash", origin.FullShardConfHash().Hex())
	}

	activePeers, err := shardnode.NewActivePeers(peer.ID(), shardConf.Validators)
	if err != nil {
		return fmt.Errorf("deriving the shard peers: %w", err)
	}
	checkpointConf.Store(shardConf)
	checkpointConfByRoot.Store(trustBases[0].GetEpoch(), shardConf)
	// the published role: active only once the activation naming this node has completed; revoked at once by an assignment without it
	var runtimeEpoch func() uint64
	if q3rt != nil {
		runtimeEpoch = q3rt.ActiveEpoch
	}
	role := newShardRole(trustBases[0].GetEpoch(), activePeers.Member(), runtimeEpoch)
	role.checkpointHeld = flags.CheckpointVoter
	follower.setRole(role.active)
	role.subscribe(follower.changed)
	// prewarmed member channels (phase 2): the shard peers of the installed and the staged assignment are kept connected; once the role is
	// active, the current root committee too. A non-active node never dials a root (the gater refuses it), so roots are warmed at promotion.
	// Each set is reconciled whole (astra on #1054): members of a dropped assignment or committee are unprotected.
	warm := newMemberPrewarm(peer)
	warm.shard(ctx, activePeers.Peers())
	activePeers.OnStage(func([]libp2ppeer.ID) { warm.shard(ctx, append(activePeers.Peers(), activePeers.StagedPeers()...)) }) // the successor's peers, before its activation
	role.subscribe(func() {
		var committee *types.RootTrustBaseV1
		if role.active() && q3rt != nil && q3Trust != nil {
			if tb, err := q3Trust.Verified().GetByEpoch(ctx, max(trustBases[0].GetEpoch(), q3rt.ActiveEpoch())); err == nil {
				committee = tb
			}
		}
		warm.roots(ctx, committee) // the active epoch's committee once active; none (all unprotected) otherwise
	})
	follower.setMirrors(q3MirrorPeers(activePeers, followSourceIDs(followSources)))
	var utbFollower *utbmirror.Follower
	var onTrustBaseGap func(uint64, uint64)
	if utbEntries != nil {
		utbFollower, onTrustBaseGap = newShardHistory(utbEntries, peer, follower, role, bootNodes, shardConf.NetworkID, operatorLog)
	}
	var headFollower *archivewiring.HeadFollower
	// Every shard-membership consumer (block dissemination, the archive and journal servers, the journal suffix and evidence providers)
	// follows this set: the genesis validators until a verified assignment step is installed, then the active assignment's.
	disseminator, err := buildDisseminator(peer, flags.observe, shardConf.Validators, activePeers, flags.TrustHistoryProfile2)
	if err != nil {
		return fmt.Errorf("creating dissemination transport: %w", err)
	}

	lucStorePath := flags.PathWithDefault(flags.LUCStoreFile, lucStoreFileName)
	store := shardnode.NewFileStore(lucStorePath)
	if flags.ExecutionJournal != "" {
		if flags.Executor != "engine-api" || !origin.Valid() {
			return errors.New("--execution-journal requires --executor engine-api and a checked --genesis/--full-shard-conf origin")
		}
		if flags.CertifiedRecordStore != "" {
			return errors.New("--execution-journal cannot share authority with the legacy --certified-record-store; v2 record/readiness wiring belongs to D2-B")
		}
		if _, statErr := os.Stat(lucStorePath); statErr == nil {
			return fmt.Errorf("execution journal requires fresh D2 lane state: legacy LUC checkpoint exists at %s; no automatic migration", lucStorePath)
		} else if !errors.Is(statErr, fs.ErrNotExist) {
			return fmt.Errorf("checking legacy LUC checkpoint: %w", statErr)
		}
		store = nil
	}

	if flags.TrustHistoryProfile2 && flags.ExecutionJournal != "" {
		// The archive server authorizes peers from this set. It is created from the genesis validators and rebuilt from the persisted
		// verified assignment steps further down (handoff follower Restore, or CatchUp for a restoring node); until that is done it
		// authorizes nobody instead of a genesis set that a persisted step may have retired. Released right after the replay.
		activePeers.Hold()
	}
	qualityHistory, err := newShardQualityHistory(shardConf, trustBases[0], flags.QualityGenesisIdentities, q3rt)
	if err != nil {
		return fmt.Errorf("governed shard quality history: %w", err)
	}
	var qualityVerifier certification.QualityVerifier
	var qualityLookup func(context.Context, *types.UnicityCertificate, *certification.TechnicalRecord) ([]byte, error)
	if qualityHistory != nil {
		if flags.ExecutionJournal == "" {
			return errors.New("governed shard requires an execution journal")
		}
		qualityVerifier = qualityHistory.verify
		journalCtx.Observation.QualityVerifier = qualityVerifier
		verifierContext.QualityVerifier = qualityVerifier
		if verifierContext.B1 != nil {
			if records, ok := verifierContext.B1.Records.(*recordsfeed.Source); ok {
				records.PreferRoot(qualityHistory.pairedRoot(peer.ID()))
			}
		}
	}
	node, err := shardnode.New(
		peer,
		shardNet,
		signing.local,
		shardConf.PartitionID,
		shardConf.ShardID,
		confHash,
		trustBaseStore,
		executor,
		disseminator,
		store,
		flags.observe.Logger(),
		shardnode.BFTClientOptions{
			HandshakeNodes:            flags.HandshakeNodes,
			CertNodes:                 flags.CertNodes,
			HeartbeatInterval:         flags.HeartbeatInterval,
			InactivityTimeout:         flags.InactivityTimeout,
			T2Timeout:                 shardConf.T2Timeout,
			MinCertifiedBlockInterval: minCertifiedBlockInterval,
			RootBlockRate:             rootBlockRate,
			StartupHandshakeInterval:  flags.StartupHandshakeInterval,
			UTBStore:                  utbEntries,
			OnTrustBaseGap:            onTrustBaseGap,
			QualityVerifier:           qualityVerifier,
			QualityLookup: func(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) ([]byte, error) {
				if qualityLookup == nil {
					return nil, quality.ErrMissing
				}
				return qualityLookup(ctx, uc, tr)
			},
		},
	)
	if err != nil {
		return fmt.Errorf("creating shard node: %w", err)
	}
	// the UC relay (phase 2): this node serves the pair it holds to its shard peers, and when the roots give no useful progress for
	// --uc-relay-after it asks two active peers for theirs; a relayed pair is verified and admitted exactly like a root's response
	peer.RegisterProtocolHandler(shardnode.UCRelayProtocol, shardnode.NewUCRelayServer(node.HeldPair, activePeers.Allowed).Handler)
	if flags.UCRelayAfter > 0 {
		// with a block interval, a certificate is not expected sooner than the interval after the previous one: the node adds it to this delay
		node.SetRelay(peer, activePeers.Peers, flags.UCRelayAfter)
	}
	if follower.enabled {
		// a root-free follower: while this node is not a validator of the installed assignment it takes certificates from its follow
		// sources only, executes what is certified, and never builds, signs or sends anything to a root
		if flags.ExecutionJournal == "" || flags.ArchiveStore == "" {
			return errors.New("--follow-source requires --execution-journal and --archive-store")
		}
	}
	if follower.enabled || q3rt != nil {
		node.SetRole(role)
		role.subscribe(node.RoleChanged) // a published promotion subscribes to the roots at once
		// the health role is the live lease, read at every report: a restart's replay completes the activation before the runtime has
		// completed its epoch, and the runtime's completion notifies nobody (bft-core#1061)
		node.Health().SetRoleSource(role.published)
	}
	// the evidence the health report is about (bft-core#1057): this node, its network and shard, the installed configuration and the verified
	// activation history, read at every report (never a stale notification, bft-core#1061)
	bindingSource := shardBindingSource{self: peer.ID(), shard: shardConf, installed: activePeers.Installed, confHash: node.ShardConfForEpoch}
	if q3rt != nil {
		bindingSource.history = q3rt.HistoryEntries
	}
	node.Health().SetBindingSource(bindingSource.binding)

	// The adapter authenticates certificates under the same per-epoch configuration set as the admission, not under a scan of every
	// installed assignment. Set before Run.
	verifierContext.SetConfForEpoch(node.ShardConfForEpoch)
	if signing.authority != nil {
		// Before Run, and before anything else is attached. P-id still applies ahead of this signer. A
		// node resumed from its checkpoint signs only through this signer's authority record; with the
		// local key it stays non-voting (#105 step 4).
		node.SetCertificationSigner(signing.authority)
	}
	var qualify func(context.Context) // leaves a full node's note for the root once the start has succeeded
	if flags.ExecutionJournal != "" {
		limits := configuredprogress.JournalLimits{Candidates: flags.JournalCandidates, Observations: flags.JournalObservations, Bytes: flags.JournalBytes}
		journalPath := flags.ExecutionJournal
		journalStore, openErr := configuredprogress.OpenConfiguredV2(journalPath, configuredprogress.Settings{Retain: 128})
		if openErr != nil {
			return fmt.Errorf("opening execution journal: %w", openErr)
		}
		defer journalStore.Close()
		if qualityHistory != nil {
			node.Health().EnableQualityPairHealth()
			fetcher := network.NewQualityPairFetcher(peer)
			qualityLookup = func(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) (pair []byte, lookupErr error) {
				var round uint64
				if uc != nil {
					round = uc.GetRootRoundNumber()
				}
				started := time.Now()
				defer func() { node.Health().RecordQualityPairLookup(round, time.Since(started), lookupErr) }()
				if uc == nil || len(uc.TRHash) != 32 || tr == nil {
					return nil, quality.ErrMissing
				}
				key := network.QualityPairKey{Network: shardConf.NetworkID, Partition: shardConf.PartitionID, Shard: shardConf.ShardID, TRHash: [32]byte(uc.TRHash)}
				verify := func(raw []byte) error { return qualityVerifier(ctx, uc, tr, raw) }
				if raw, err := journalStore.QualityPair(key); err == nil {
					// A retained preimage must pass its certified context. A
					// conflict is not a missing value that a peer can repair.
					if err := verify(raw); err != nil {
						return nil, err
					}
					return raw, nil
				} else if !errors.Is(err, quality.ErrMissing) {
					return nil, err
				}
				// Archive recovery can hold a verified native pair whose
				// journal preimage is missing. Restore it durably before
				// handing it to the Engine adapter, just like a peer fetch.
				if raw := tr.QualityPair; len(raw) != 0 && verify(raw) == nil {
					if err := journalStore.RememberQualityPair(ctx, journalCtx, uc, tr, raw); err != nil {
						return nil, err
					}
					return journalStore.QualityPair(key)
				}
				raw, err := fetcher.Fetch(ctx, key, peer.QualityPairPeers(activePeers.Peers()), verify)
				if err != nil {
					return nil, err
				}
				if err := journalStore.RememberQualityPair(ctx, journalCtx, uc, tr, raw); err != nil {
					return nil, err
				}
				return journalStore.QualityPair(key)
			}
			verifierContext.QualityLookup = qualityLookup
			peer.RegisterProtocolHandler(network.ProtocolQualityPair, network.NewQualityPairServer(func(key network.QualityPairKey) bool {
				return key.Network == shardConf.NetworkID && key.Partition == shardConf.PartitionID && key.Shard.Equal(shardConf.ShardID)
			}, journalStore.QualityPair).Handler)
			defer peer.RemoveProtocolHandler(network.ProtocolQualityPair)
		}
		if flags.Restore {
			checkpoint, err := journalStore.RestoreCheckpoint()
			if err != nil {
				return err
			}
			if checkpoint != restoreCheckpoint {
				return errors.New("BFT restore checkpoint changed during startup")
			}
		} else if err := journalStore.CheckArchiveRestoreComplete(); err != nil {
			return err
		}
		// Check the journal's startup provenance before replaying activations or enabling the node.
		certifiedBase, err := followCertifiedBase(journalStore, q3rt != nil, flags.CheckpointVoter, role, signing, node, flags.observe.Logger())
		if err != nil {
			return err
		}
		if certifiedBase {
			node.Health().SetCertifiedBase()
		}
		if withoutSigner && !certifiedBase {
			return errors.New("the execution journal has no certified base for the signerless follower")
		}
		if !certifiedBase {
			qualify = func(ctx context.Context) {
				publishShardReplayed(ctx, flags.SigningAuthoritySocket, shardReplayedOf(shardConf, confHash, peer.ID().String(), flags.ExecutionJournal),
					func() bool { return node.Health().Snapshot().ExecutionRecovery == "ready" }, journalStore.CheckArchiveRestoreComplete, time.Second, flags.observe.Logger())
			}
		}
		journalCtx.Observation.ConfForEpoch = node.ShardConfForEpoch
		journalCtx.Observation.TrustBases = trustBaseStore
		journalCtx.Record.TrustBases = trustBaseStore
		if flags.TrustHistoryProfile2 {
			journalCtx.Observation.EpochAuthority = epochTrust
			journalCtx.Record.EpochAuthority = epochTrust
		}
		var archiveLocal *archive.Store
		var archiveSubject archive.Context
		var archiveHost shardnode.EvidenceHost
		var archiveReplicas []libp2ppeer.ID
		var archiveDigest [32]byte // digest of the derived archive policy; zero with an explicit replica pair (legacy 2-of-2 records)
		var archivePolicyEncoded []byte
		// The versioned policy every archive consumer follows (bft-core#1030). Derived from the genesis set here; re-derived from the
		// installed assignment after the replay and on every activation (refreshArchivePolicy). An explicit pair never switches.
		var replicaPolicy *archivewiring.ReplicaPolicy
		var archivePolicyLive atomic.Bool
		var archiveAllowed []libp2ppeer.ID
		var publisher *archivewiring.Publisher
		var serves func(archive.Request, *archive.Record) bool // a base's record, until it is known to be ordinary history
		archiveTransportLimits := archivewiring.DefaultLimits()
		if flags.ArchiveStore != "" {
			adapter, ok := executor.(*engineapi.Adapter)
			if !ok || !origin.Valid() {
				return archivewiring.ErrConfig
			}
			identity, e := adapter.CheckedExecutionConfigBytes(ctx, [32]byte(origin.ExecutionConfigIdentity()))
			if e != nil {
				return fmt.Errorf("checking archive execution identity: %w", e)
			}
			archiveSubject, e = archivewiring.ContextFrom(journalCtx, identity)
			if e != nil {
				return fmt.Errorf("checking archive subject: %w", e)
			}
			archiveLocal, e = archive.OpenWithCoverage(flags.ArchiveStore, evmarchive.Coverage())
			if e != nil {
				return fmt.Errorf("opening archive: %w", e)
			}
			if certifiedBase {
				if e = archiveLocal.MarkPartialHistory(); e != nil { // at every start, before anything else is written to it, whichever directory the command names
					return fmt.Errorf("marking the archive %s as one without the full history: %w", flags.ArchiveStore, e)
				}
			}
			archiveAllowed, e = shardPeers(peer, shardConf.Validators)
			if e != nil {
				return e
			}
			// Structure only: membership is checked against the installed set after the replay (admitArchivePeers).
			archiveReplicas, archiveDigest, archivePolicyEncoded, e = archiveReplicaSet(flags.ArchiveReplicas, peer.ID(), archiveAllowed, trustBases[0].GetEpoch())
			if e != nil {
				return e
			}
			if replicaPolicy, e = archivewiring.NewReplicaPolicy(archiveReplicas, archiveDigest, archivePolicyEncoded, 0); e != nil {
				return e
			}
			if !flags.ArchivePrune {
				replicaPolicy.Untracked() // no frontier worker owns storage obligations: a switch grants no retired peer archive access
			}
			gatedHost, e := archivewiring.NewPeerGatedHost(peer, archiveTransportLimits.PerPeer)
			if e != nil {
				return e
			}
			gatedHost.SetPublicationAllowed(activePeers.Member)
			archiveHost = gatedHost
			monitoring.New(flags.observe.PrometheusRegisterer()).CounterFunc("unicity_archive_put_attempts_total",
				"Outbound archive record and bundle PUT frame write attempts.", func() float64 { return float64(gatedHost.PutAttempts()) })
			receiptSource, ok := executor.(*engineapi.Adapter)
			if !ok {
				return errors.New("receipt-complete archive requires an EVM adapter")
			}
			archiveServer, e := archivewiring.NewServer(archiveLocal, archiveSubject, archivewiring.ChainVerifiers(
				archivewiring.JournalVerifier(journalStore, journalCtx, limits, archiveSubject, receiptSource),
				// the verified historical import: another representation of a block this node holds authenticated (its restored history)
				archivewiring.HistoryVerifier(archiveLocal, archivewiring.CertifiedBinding{Context: journalCtx, Subject: archiveSubject})), archiveAllowed, archiveTransportLimits)
			if e != nil {
				return fmt.Errorf("starting archive replica: %w", e)
			}
			// the default read serves the representation the journal selected for a block (bft-core#876), else the block's own record; the reads that matter for promises ask by exact digest
			archiveServer.SetDefaultRepresentation(func(q archive.Request) ([32]byte, bool) {
				return journalStore.ArchiveDigestOf(ctx, journalCtx, limits, q.BlockHash)
			})
			if certifiedBase {
				serving := &archivewiring.BaseServing{Journal: journalStore, Context: journalCtx,
					Ended:    func(epoch uint64) bool { _, err := q3rt.History().ForEpoch(epoch + 1); return err == nil },
					Ordinary: func(epoch, round uint64) error { return q3rt.History().Ordinary(epoch, round) }}
				serves = func(q archive.Request, rec *archive.Record) bool { return serving.Serves(ctx, q, rec) }
				archiveServer.SetServes(serves)
			}
			if flags.TrustHistoryProfile2 {
				archiveServer.SetBundleVerifier(archivewiring.BundleAdmission(historicalTrust, node.ShardConfForEpoch))
			}
			// Who may fetch from and publish to this node's archive is the validator set of the ACTIVE assignment, not the genesis one:
			// a joiner must be able to restore before it can acknowledge, and a retired validator must not keep access. The one
			// exception is archive-only: a retired replica that still holds copies this node promised (a retained holder of the
			// replica policy) keeps this service until the current replicas hold them; it gets no journal, evidence or consensus access.
			archiveServer.SetPeerAuthorizer(func(id libp2ppeer.ID) bool { return activePeers.AllowedInstalled(id) || replicaPolicy.Holder(id) })
			archiveServer.SetReadOnlyAuthorizer(activePeers.AllowedStagedOnly) // a staged joiner fetches to catch up; it publishes nothing before its assignment installs
			archiveServer.SetLogger(flags.observe.Logger())
			if flags.ArchivePublicReads {
				// non-active followers read (never write) under their own budget, apart from the validators' slots
				if e := archiveServer.SetPublicReads(archivewiring.Limits{Deadline: archiveTransportLimits.Deadline, Pending: 4, PerPeer: 2}); e != nil {
					return fmt.Errorf("archive public reads: %w", e)
				}
			}
			archiveServer.Register(ctx, peer)
		}
		// refreshArchivePolicy re-derives the replicas from the installed assignment and switches the versioned policy when they changed.
		// It is in-memory only and never fails an activation: the frontier worker adopts a switch durably before it plans under it. Before
		// the persisted replay has finished (archivePolicyLive) the installed set is still being rebuilt, and it does nothing.
		refreshArchivePolicy := func() {
			if replicaPolicy == nil || len(flags.ArchiveReplicas) != 0 || !archivePolicyLive.Load() {
				return
			}
			epoch := activePeers.Epoch()
			derived, err := archivepolicy.Select(peer.ID(), append(activePeers.Peers(), peer.ID()), epoch)
			if err != nil {
				flags.observe.Logger().Warn("archive replica policy kept: the installed assignment derives none", "shardEpoch", epoch, "err", err)
				return
			}
			encoded, err := derived.Encode()
			if err != nil {
				flags.observe.Logger().Error("archive replica policy kept: encoding the derived policy", "err", err)
				return
			}
			switched, err := replicaPolicy.Switch(derived.Replicas, sha256.Sum256(encoded), encoded, epoch)
			if err != nil {
				flags.observe.Logger().Error("archive replica policy kept", "err", err)
				return
			}
			if switched {
				flags.observe.Logger().Info("archive replica policy switched to the installed assignment", "shardEpoch", epoch, "replicas", derived.Replicas)
			} else {
				kept := replicaPolicy.Snapshot()
				flags.observe.Logger().Debug("archive replica policy kept: the installed assignment derives the same replicas", "checkedShardEpoch", epoch,
					"policyShardEpoch", kept.Epoch, "version", kept.Version, "replicas", derived.Replicas)
			}
		}
		// seedArchivePolicy, after the journal is open and before the first refresh: a policy a previous run adopted keeps its digest.
		seedArchivePolicy := func(ctx context.Context) error {
			if replicaPolicy == nil || len(flags.ArchiveReplicas) != 0 || !flags.ArchivePrune {
				return nil
			}
			m, ok, err := journalStore.LoadArchiveMigration(ctx, journalCtx, limits)
			if err != nil || !ok {
				return err
			}
			persisted, err := archivepolicy.Decode(m.Policy)
			if err != nil || persisted.Writer != peer.ID() {
				return fmt.Errorf("%w: the persisted archive policy is not this node's", archivewiring.ErrConfig)
			}
			return replicaPolicy.Seed(persisted.Replicas, m.Digest, m.Policy, persisted.Epoch)
		}
		// An explicit pair is validated against the installed set; a derived policy is re-derived from it instead (deriveArchivePolicy, after
		// each admission), so a retired replica never refuses a restart.
		var explicitArchiveReplicas []libp2ppeer.ID
		if len(flags.ArchiveReplicas) != 0 {
			explicitArchiveReplicas = archiveReplicas
		}
		// deriveArchivePolicy runs after the admission ended the startup hold: it seeds a persisted policy and derives the installed one.
		deriveArchivePolicy := func(ctx context.Context) error {
			if err := seedArchivePolicy(ctx); err != nil {
				return err
			}
			archivePolicyLive.Store(true)
			refreshArchivePolicy()
			return nil
		}
		archiveFollower := followsArchiveHeads(follower.enabled, q3rt != nil, archiveLocal != nil)
		if archiveFollower {
			// the root-free certificate source: the newest verified archive head, offered while this node is not active. A Q3 node
			// that is not active never subscribes to the roots (its role lease makes it a follower), with or without --follow-source:
			// a joiner restored from a seed pin, or a validator the installed assignment no longer names, takes its certificates from
			// the shard's archive replicas and installed validators, verified against its own history from the pin (bft-core#1309:
			// without it, such a node advanced only to the terminal certificate of each handoff it installed)
			headFollower = &archivewiring.HeadFollower{Binding: archivewiring.CertifiedBinding{Context: journalCtx, Subject: archiveSubject},
				Host: archiveHost, Limits: archiveTransportLimits, QualityLookup: qualityLookup, Active: role.active, Offer: node.FollowCertificate, Accepted: node.Holds,
				// a fresh journal begins with the bootstrap certificate: taken from the sources' first record, never from a root quorum
				NeedsBootstrap: func() bool {
					st, _, err := journalStore.Load(ctx, journalCtx)
					if err != nil {
						return false
					}
					_, observed := st.Observed()
					return !observed
				}, Log: flags.observe.Logger(),
				Sources: func() []libp2ppeer.ID {
					return follower.nonRoot(append(append(followSourceIDs(followSources), readableArchiveReplicas(replicaPolicy, archiveReplicas)...), activePeers.Peers()...))
				}}
		}
		restoringHandoffHistory := flags.TrustHistoryProfile2
		var restoredHandoffTerminals []handoffTerminalCertificate
		if flags.TrustHistoryProfile2 && q3rt == nil {
			currentRoots := make([]libp2ppeer.ID, 0, len(bootNodes))
			for _, root := range bootNodes {
				currentRoots = append(currentRoots, root.ID)
			}
			handoffFollower = &shardnode.HandoffFollower{Host: peer, History: historicalTrust, Partition: shardConf.PartitionID, Shard: shardConf.ShardID,
				ConfHash: confHash, AnchorEpoch: trustBases[0].GetEpoch(), Directory: flags.ExecutionJournal + ".handoffs", CurrentRoots: currentRoots,
				ArchiveReplicas: archiveReplicas[:],
				OnInstalled: func(ctx context.Context, bundle handoffdelivery.Bundle, verified handoffdelivery.Verified) error {
					if err := checkTerminalCertificate(bundle, verified); err != nil {
						return err
					}
					// The terminal certificate belongs to the epoch this handoff ends, whose configuration is the one the
					// verified snapshot carries (checked against the followed assignment), not the genesis configuration. The store
					// stays bound to the genesis origin; the per-epoch resolver adds the certificate's own shard epoch to the installed set
					// (the store's other durable state sits at other epochs) and refuses a conflict with an installed configuration.
					terminalCtx, err := configuredprogress.TerminalContext(journalCtx, verified.Shard.ShardConfHash, verified.Shard.TR.Epoch)
					if err != nil {
						return fmt.Errorf("handoff terminal certificate context: %w", err)
					}
					terminal, err := rootinput.AuthenticateObservationV2(ctx, terminalCtx.Observation, verified.Shard.UC, verified.Shard.TR)
					if err != nil {
						return fmt.Errorf("authenticating handoff terminal certificate: %w", err)
					}
					if restoringHandoffHistory {
						uc := *verified.Shard.UC
						tr := *verified.Shard.TR
						restoredHandoffTerminals = append(restoredHandoffTerminals, handoffTerminalCertificate{uc: &uc, tr: &tr})
					} else {
						prepared, _, err := journalStore.PrepareObservation(ctx, terminalCtx, terminal)
						if err != nil {
							return fmt.Errorf("preparing handoff terminal certificate: %w", err)
						}
						if _, _, err := journalStore.CommitObservation(prepared); err != nil {
							return fmt.Errorf("persisting handoff terminal certificate: %w", err)
						}
					}
					if err := verifierContext.InstallHandoffTransition(bundle, verified); err != nil {
						return err
					}
					old, err := historicalTrust.GetByEpoch(ctx, bundle.Proof.Record.Epoch)
					if err != nil {
						return err
					}
					anchor := &rctypes.EpochAnchor{GenesisID: verified.Genesis.ID(), Epoch: verified.Genesis.Epoch,
						Slot: verified.Genesis.Start - 1, StateRoot: verified.Record.StateRoot[:]}
					step, err := assignmentbundle.AssignmentStepOf(bundle, verified)
					if err != nil {
						return err
					}
					// The step is verified (the bundle's candidate must replace the checkpoint's installed assignment): it is the only
					// source of the shard configuration hashes the client will accept per shard epoch. Installed before the handoff is
					// activated, so no certificate of the new root epoch can be verifiable while its configuration is still unknown; and
					// again from every persisted bundle on restart, which rebuilds the set from genesis plus the verified history.
					if err := installVerifiedAssignment(node, activePeers, bundle, step); err != nil {
						return err
					}
					if err := noteJoinerStep(signing, bundle, step, node.ShardConfForEpoch); err != nil {
						return err
					}
					// a staging-only joiner that this verified activation names becomes a signer now, not at its next restart
					if err := bindInstalledJoinerKey(signing); err != nil {
						return err
					}
					tr, err := verified.TransitionTechnicalRecord(step)
					if err != nil {
						return err
					}
					transition, err := handoff.TransitionFromInstalledAnchor(bundle.Proof, old, bundle.Body, anchor, tr, step)
					if err != nil {
						return err
					}
					rawTransition, err := transition.Encode()
					if err != nil {
						return err
					}
					if err := executor.(*engineapi.Adapter).InstallEpochTransition(rawTransition); err != nil {
						return err
					}
					if archiveLocal != nil {
						raw, err := handoffdelivery.EncodeBundle(bundle)
						if err != nil {
							return err
						}
						// The archive copy is availability for others: a second, conflicting or unverifiable copy never stops this node's own
						// activation (only a fault of the local store does).
						if err := archivewiring.RetainActivatedBundle(ctx, archiveLocal, archive.BundleRequest{Context: archiveSubject, Epoch: bundle.Body.Epoch}, raw,
							archivewiring.BundleAdmission(historicalTrust, node.ShardConfForEpoch), flags.observe.Logger()); err != nil {
							return err
						}
					}
					if err := historicalTrust.ActivateHandoff(bundle.Body.Epoch); err != nil {
						return err
					}
					flags.observe.Logger().Info("handoff activated", "rootEpoch", bundle.Body.Epoch, monitoring.Event(monitoring.EvShardHandoffActive))
					refreshArchivePolicy()
					return nil
				}}
			if archiveLocal != nil {
				handoffFollower.FetchArchive = func(ctx context.Context, id libp2ppeer.ID, epoch uint64) (handoffdelivery.Bundle, error) {
					raw, err := archivewiring.FetchBundle(ctx, archiveHost, id, archive.BundleRequest{Context: archiveSubject, Epoch: epoch}, archiveTransportLimits)
					err = handoffArchiveRefusal(err)
					var bundle handoffdelivery.Bundle
					if err == nil {
						bundle, err = handoffdelivery.DecodeBundle(raw)
					}
					return bundle, err
				}
			}
			catcher = v2CatchUp{handoffFollower}
		}
		if q3rt != nil {
			currentRoots := make([]libp2ppeer.ID, 0, len(bootNodes))
			for _, root := range bootNodes {
				currentRoots = append(currentRoots, root.ID)
			}
			// authenticateTerminal verifies the terminal certificate of a handoff and stores nothing. The certificate belongs to the epoch this handoff
			// ends: it is verified from the history, not from what the journal has admitted.
			authenticateTerminal := func(ctx context.Context, verified handoffdelivery.Verified) (configuredprogress.Context, rootinput.VerifiedObservationV2, error) {
				var terminal rootinput.VerifiedObservationV2
				terminalCtx, err := configuredprogress.TerminalContext(journalCtx, verified.Shard.ShardConfHash, verified.Shard.TR.Epoch)
				if err != nil {
					return terminalCtx, terminal, fmt.Errorf("handoff terminal certificate context: %w", err)
				}
				terminalCtx.Observation.TrustBases = q3Trust.Verified()
				terminalCtx.Record.TrustBases = q3Trust.Verified()
				if terminal, err = rootinput.AuthenticateObservationV2(ctx, terminalCtx.Observation, verified.Shard.UC, verified.Shard.TR); err != nil {
					return terminalCtx, terminal, fmt.Errorf("authenticating handoff terminal certificate: %w", err)
				}
				return terminalCtx, terminal, nil
			}
			installer := &shardQ3Installer{
				Partition: shardConf.PartitionID, Shard: shardConf.ShardID, AnchorEpoch: trustBases[0].GetEpoch(), AnchorConf: confHash,
				Trust:   q3Trust.Verified().GetByEpoch,
				Signing: q3rt.Signing,
				History: q3rt.History,
				CheckTerminal: func(ctx context.Context, verified handoffdelivery.Verified) error {
					if _, _, err := authenticateTerminal(ctx, verified); err != nil {
						return err
					}
					if !restoringHandoffHistory && headFollower != nil {
						return headFollower.CheckHandoff(ctx, journalStore)
					}
					return nil
				},
				Terminal: func(ctx context.Context, verified handoffdelivery.Verified) error {
					terminalCtx, terminal, err := authenticateTerminal(ctx, verified)
					if err != nil {
						return err
					}
					if restoringHandoffHistory {
						uc, tr := *verified.Shard.UC, *verified.Shard.TR
						restoredHandoffTerminals = append(restoredHandoffTerminals, handoffTerminalCertificate{uc: &uc, tr: &tr})
						return nil
					}
					prepared, _, err := journalStore.PrepareObservation(ctx, terminalCtx, terminal)
					if err != nil {
						return fmt.Errorf("preparing handoff terminal certificate: %w", err)
					}
					if _, _, err := journalStore.CommitObservation(prepared); err != nil {
						return fmt.Errorf("persisting handoff terminal certificate: %w", err)
					}
					return nil
				},
				Transition: verifierContext.InstallVerifiedTransition,
				InstallAssignment: func(view handoffdelivery.Bundle, step handoff.AssignmentStep) error {
					if err := installVerifiedAssignment(node, activePeers, view, step); err != nil {
						return err
					}
					if certifiedBase {
						conf, changed, err := assignmentbundle.AssignmentConf(view)
						if err != nil {
							return err
						}
						if changed {
							checkpointConf.Store(conf)
						}
					}
					role.assignmentInstalled(activePeers.Member())
					warm.shard(ctx, append(activePeers.Peers(), activePeers.StagedPeers()...)) // the install clears the staged set
					return nil
				},
				NoteJoiner: func(view handoffdelivery.Bundle, step handoff.AssignmentStep) error {
					if err := noteJoinerStep(signing, view, step, node.ShardConfForEpoch); err != nil {
						return err
					}
					// a staging-only joiner that this verified activation names becomes a signer now, not at its next restart
					return bindLiveJoinerKey(signing)
				},
				InstallEVMTransition: executor.(*engineapi.Adapter).InstallEpochTransition,
				Begin:                q3Trust.BeginQ3,
				Activate:             q3Trust.ActivateQ3,
				Log: func(epoch uint64) {
					if certifiedBase {
						checkpointConfByRoot.Store(epoch, checkpointConf.Load())
					}
					flags.observe.Logger().Info("handoff activated", "rootEpoch", epoch, "q3", true, monitoring.Event(monitoring.EvShardHandoffActive))
					if tb, tbErr := q3Trust.Verified().GetByEpoch(ctx, epoch); tbErr == nil {
						follower.addRoots(tb)
					}
					// the activation is complete: publish its role (it opens only once the runtime has completed the epoch too)
					role.activationCompleted(epoch, activePeers.Member())
					if signing.followOnly && activePeers.Member() {
						flags.observe.Logger().Warn("the shard configuration names this node as a validator, but it started from a certified base and does not vote: "+
							"the shard is one vote short until the node is restored by a replay", "rootEpoch", epoch)
					}
					refreshArchivePolicy()
				},
			}
			apply := installer.Apply
			sink := &shardQ3Sink{check: installer.Check, verify: apply, holds: func(epoch uint64) bool {
				current, ok := q3Trust.CurrentRootEpoch()
				return ok && current >= epoch
			}}
			if err := q3rt.Attach(q3active.Participants{Root: sink, Safety: q3rt.Trust(nil), Shard: q3Trust.Guarded(), Authority: q3rt.Trust(nil)}); err != nil {
				return fmt.Errorf("q3 runtime: %w", err)
			}
			// This node mirrors the activations its journal staged, for non-active parties that must not ask the roots (phase 1 follower).
			mirror, mirrorErr := q3delivery.NewServer(q3shard.MirrorProvider{Runtime: q3rt})
			if mirrorErr != nil {
				return fmt.Errorf("q3 activation mirror: %w", mirrorErr)
			}
			mirror.WithLogger(operatorLog).Register(peer)
			mirrorPeers := q3MirrorPeers(activePeers, append(followSourceIDs(followSources), archiveReplicas...))
			// a node whose published role is not active is a non-active party: mirrors only
			q3Follower = shardQ3Follower(notifyingActivator{Q3Activator: q3rt, role: role}, trustBases[0].GetEpoch(), currentRoots, mirrorPeers,
				func() bool { return !role.active() },
				knownRoots(trustBases[0].GetEpoch(), q3rt.ActiveEpoch, q3Trust.Verified().GetByEpoch),
				q3delivery.NewFetcher(peer, operatorLog))
			catcher = q3Follower
		}
		var restoreLineage func(context.Context) error
		if q3rt != nil {
			// the journal completes or restores every staged activation (re-applying the shard's volatile installs in epoch order) before
			// the journal admission opens
			restoreLineage = func(ctx context.Context) error {
				if err := q3rt.Recover(ctx); err != nil {
					return fmt.Errorf("q3 runtime recovery: %w", storedPackageAdvice(err, flags.PathWithDefault(flags.Q3JournalDB, q3JournalDBFileName)))
				}
				if !flags.Restore {
					restoringHandoffHistory = false
				}
				return nil
			}
		} else if handoffFollower != nil {
			restoreLineage = func(ctx context.Context) error {
				if err := handoffFollower.Restore(ctx); err != nil {
					return err
				}
				if !flags.Restore {
					restoringHandoffHistory = false
				}
				return nil
			}
		}
		if startupErr := runProfile2JournalStartup(ctx, restoreLineage,
			func(ctx context.Context) error {
				_, _, err := journalStore.Initialize(ctx, journalCtx)
				return err
			},
			func(ctx context.Context) error { return journalStore.EnableJournal(ctx, journalCtx, limits) },
			nil); startupErr != nil {
			flags.observe.Logger().Error("profile2 handoff terminal repair failed", "error", startupErr)
			return startupErr
		}
		// An unfinished base has a client at a block of an epoch this node has not installed yet: its head is admitted after the history is
		// caught up and before the base is written (installBase). Nothing is built or imported in between.
		pendingBase := flags.Restore && flags.CertifiedBase
		if pendingBase {
			catcher = certifiedBaseCatchUp{seed: checkpointActivations, follower: q3Follower}
		}
		if q3Admit != nil && !pendingBase {
			// everything the restart replayed is verified; the execution client's head is admitted from this node's own derivation
			if err := admitRestartedHead(ctx, q3Admit); err != nil {
				return err
			}
		}
		// A plain restart of a joiner: the persisted verified steps were replayed above; bind the key of the latest one that names this
		// node, or refuse. (A restore does the same after its catch-up, below.)
		if !flags.Restore {
			if err := finishJoinerKey(signing); err != nil {
				return err
			}
		}
		// Frontier enablement is part of the archive setup that follows the replica validation: it runs from this one action after the
		// persisted replay on a plain run, and after CatchUp and before the archive replay on a restore.
		// the terminal repair's archive: local, then (verified downstream) the node's non-root archive sources (#1050: a follower that
		// installed an epoch from its mirrors holds no terminal body of it)
		terminalArchive := func() handoffArchiveReader {
			if archiveLocal == nil {
				return nil
			}
			return remoteFallbackArchive{local: archiveLocal,
				sources: func() []libp2ppeer.ID {
					return follower.nonRoot(append(append(followSourceIDs(followSources), readableArchiveReplicas(replicaPolicy, archiveReplicas)...), activePeers.Peers()...))
				},
				fetch: func(id libp2ppeer.ID, q archive.Request) (*archive.Record, error) {
					return archivewiring.Fetch(ctx, archiveHost, id, q, archiveTransportLimits)
				}}
		}
		enableArchiveFrontier := func(ctx context.Context) error {
			if archiveLocal == nil || !flags.ArchivePrune {
				return nil
			}
			journalStore.SetLogger(flags.observe.Logger())
			if archiveDigest != ([32]byte{}) {
				// the derived policy of the installed assignment, adopted durably with its lineage before the frontier is authenticated
				if _, e := archivewiring.EnableDerivedFrontier(ctx, journalStore, journalCtx, limits, archiveSubject, archiveHost, archiveTransportLimits, replicaPolicy, replicaPolicy.Snapshot()); e != nil {
					return fmt.Errorf("authenticating certified frontier: %w", e)
				}
				return nil
			}
			policy := frontier.Policy{Context: archiveSubject, Binding: archivewiring.CertifiedBinding{Context: journalCtx, Subject: archiveSubject}, Availability: archivewiring.ReplicaAvailability{Context: ctx, Host: archiveHost, Replicas: archiveReplicas, Limits: archiveTransportLimits, ReadBacks: replicaPolicy.ReadBacks()}}
			if e := setFrontierReplicas(&policy, archiveReplicas, archiveDigest); e != nil {
				return e
			}
			if e := journalStore.EnableFrontier(ctx, journalCtx, limits, policy); e != nil {
				return fmt.Errorf("authenticating certified frontier: %w", e)
			}
			return nil
		}
		if !flags.Restore {
			// The persisted verified steps are replayed into the set (OnInstalled): the configured replicas are validated against the
			// rebuilt set, and only then may serving start (the hold ends) and the frontier use them.
			if err := admitArchivePeers(activePeers, explicitArchiveReplicas, archiveLocal != nil, flags.TrustHistoryProfile2); err != nil {
				return err
			}
			if err := deriveArchivePolicy(ctx); err != nil {
				return err
			}
			if err := enableArchiveFrontier(ctx); err != nil {
				return err
			}
			// The terminal repair runs only now, against the authenticated frontier and restore base: a terminal they already discharge
			// is skipped, not resurrected into the hot journal (the frontier cannot be enabled any earlier, as it needs the validated set).
			if len(restoredHandoffTerminals) > 0 && headFollower != nil {
				if err := headFollower.RepairBootstrap(ctx, journalStore, limits); err != nil {
					return fmt.Errorf("recovering bootstrap before saved handoff terminals: %w", err)
				}
			}
			if err := repairUndischargedHandoffTerminals(ctx, journalStore, terminalArchive(), archiveSubject, journalCtx, limits, restoredHandoffTerminals); err != nil {
				flags.observe.Logger().Error("profile2 handoff terminal repair failed", "error", err)
				return fmt.Errorf("repairing saved handoff observations: %w", err)
			}
		}
		if flags.Restore {
			if restoreUC == nil {
				var pinErr error
				restoreUC, restoreTR, pinErr = loadRestorePin(flags.RestoreTipUC, flags.RestoreTipTR)
				if pinErr != nil {
					return pinErr
				}
				restoreScope, pinErr = restoreResumeScope(flags)
				if pinErr != nil {
					return pinErr
				}
			}
			uc, tr := restoreUC, restoreTR
			catchUpHistory := func(ctx context.Context) error {
				if !flags.TrustHistoryProfile2 {
					// No handoff history to install: the installed set is the genesis one, and the replicas are validated against it
					// before the archive replay.
					if err := admitArchivePeers(activePeers, explicitArchiveReplicas, archiveLocal != nil, false); err != nil {
						return err
					}
					return deriveArchivePolicy(ctx)
				}
				if !bootstrapConnected {
					// the catch-up below asks each source only once: wait for all bootstrap peers up to their configured retries
					if err := peer.BootstrapConnectAll(ctx, flags.observe.Logger()); err != nil {
						return fmt.Errorf("restore bootstrap connect: %w", err)
					}
				}
				if err := catcher.CatchUp(ctx, uc.GetRootEpoch()); err != nil {
					return err
				}
				bodyID, err := hexToHash(flags.RestoreTrustBodyID)
				if err != nil {
					return err
				}
				if err := checkRestoreTrustBodyID(bodyID, epochTrust, uc.GetRootEpoch()); err != nil {
					return err
				}
				// Every step up to the pinned epoch is verified and installed: the set is rebuilt. The configured replicas are validated
				// against it before the hold ends; a failed catch-up or validation never releases the hold.
				if err := admitArchivePeers(activePeers, explicitArchiveReplicas, archiveLocal != nil, true); err != nil {
					return err
				}
				if err := deriveArchivePolicy(ctx); err != nil {
					return err
				}
				return finishJoinerKey(signing)
			}
			restoreArchive := func(ctx context.Context) error {
				genesis, genesisErr := executor.GenesisBlock(ctx)
				if genesisErr != nil {
					return fmt.Errorf("reading restore genesis identity: %w", genesisErr)
				}
				restorer := &archivewiring.ArchiveRestore{Journal: journalStore, Context: journalCtx, JournalLimits: limits,
					Archive: archiveLocal, Subject: archiveSubject, Replicas: readableArchiveReplicas(replicaPolicy, archiveReplicas), Host: archiveHost,
					Limits: archiveTransportLimits, Adapter: executor.(*engineapi.Adapter), Genesis: genesis, TipUC: uc, TipTR: tr,
					Log: flags.observe.Logger(), ResumeScope: restoreScope}
				if pendingBase {
					if q3Admit == nil || q3rt == nil || q3Follower == nil {
						return errors.New("a certified base needs the paired execution client")
					}
					intervals := rootIntervals(ctx, q3rt.History(), uc.GetRootEpoch(), func(rt q3shard.Q3Activator) *q3shard.Q3Follower {
						f := *q3Follower // the same sources, another activator: nothing is installed
						f.Runtime = rt
						return &f
					}, flags.observe.Logger())
					restorer.Base = &archivewiring.CertifiedBase{Executor: executor.(*engineapi.Adapter),
						Admit: q3Admit.AdmitHead, Ordinary: intervals.Ordinary}
				}
				return restorer.Restore(ctx)
			}
			var repairRestoredHandoffs func(context.Context) error
			if flags.TrustHistoryProfile2 {
				repairRestoredHandoffs = func(ctx context.Context) error {
					restoringHandoffHistory = false
					return repairUndischargedHandoffTerminals(ctx, journalStore, terminalArchive(),
						archiveSubject, journalCtx, limits, restoredHandoffTerminals)
				}
			}
			if restoreErr := runProfile2ArchiveRestore(ctx, catchUpHistory, enableArchiveFrontier, restoreArchive, repairRestoredHandoffs); restoreErr != nil {
				flags.observe.Logger().Error("profile2 archive restore failed", "error", restoreErr)
				return restoreErr
			}
		}
		journalImage, loadErr := journalStore.LoadJournal(ctx, journalCtx, limits)
		if loadErr != nil {
			return fmt.Errorf("verifying execution journal: %w", loadErr)
		}
		registerJournalMonitoring(monitoring.New(flags.observe.PrometheusRegisterer()), limits.Candidates, limits.Observations, limits.Bytes, journalStore.JournalUsage)
		progress, _, loadErr := journalStore.Load(ctx, journalCtx)
		if loadErr != nil {
			return fmt.Errorf("loading execution progress: %w", loadErr)
		}
		if observed, ok := progress.Observed(); ok {
			node.MarkJournalRestored(observed.Certificate().GetRoundNumber())
			cert := observed.Certificate()
			var height uint64
			for _, entry := range journalImage.Candidates {
				if entry.Certified && entry.ResultingUC != nil && entry.ResultingUC.GetRootRoundNumber() == cert.GetRootRoundNumber() && bytes.Equal(entry.Candidate.Hash, cert.InputRecord.BlockHash) {
					height = entry.Candidate.Number
					break
				}
			}
			flags.observe.Logger().Info("execution journal restored", "block", fmt.Sprintf("%x", cert.InputRecord.BlockHash), "height", height, "round", cert.GetRoundNumber(), "rootRound", cert.GetRootRoundNumber())
		}
		node.SetProposalJournal(configuredadmission.ProposalJournal{Store: journalStore, Context: journalCtx, Limits: limits})
		recoveryExecutor, ok := executor.(configuredadmission.RecoveryExecutor)
		if !ok {
			return errors.New("execution journal needs an executor with finalized identity and recovery forkchoice")
		}
		genesis, genesisErr := executor.GenesisBlock(ctx)
		if genesisErr != nil {
			return fmt.Errorf("reading recovery genesis identity: %w", genesisErr)
		}
		// Automatic root-quorum bootstrap freshness (F6f, #350) is part of default startup: a node
		// whose only known state is bootstrap stays unready until a live receipt exists, and a
		// store that already holds ordinary progress never needs one. The operator trust pin of
		// `shard-node restore` (D-M2-1) is unchanged and independent of it.
		frontierMode := weightvalidation.ModeUnit
		if q3rt != nil {
			frontierMode, err = q3rt.Mode(trustBases[0].GetEpoch())
			if err != nil {
				return fmt.Errorf("bootstrap freshness validation mode: %w", err)
			}
		}
		freshness := &configuredadmission.Freshness{Opener: peer, TrustBase: trustBases[0], Mode: frontierMode, Logger: flags.observe.Logger()}
		freshness.Signing = freshnessSigning(q3rt, flags.UTBGenesisFile != "", trustBases[0])
		// a node that follows the archive heads while non-active asks no root quorum for a bootstrap receipt then either
		if follower.enabled || archiveFollower {
			freshness.RootFree = func() bool { return !role.active() }
		}
		coordinator := &configuredadmission.ExecutionRecovery{Freshness: freshness, Store: journalStore, Context: journalCtx, JournalLimits: limits, Executor: recoveryExecutor, Gate: node.FinalityGate(), Log: flags.observe.Logger(), Genesis: genesis, Limits: configuredadmission.DefaultRecoveryLimits()}
		server, serverErr := shardnode.NewJournalServer(configuredadmission.JournalProvider{Store: journalStore, Context: journalCtx, Limits: limits}, shardnode.DefaultJournalTransportLimits())
		if serverErr != nil {
			return fmt.Errorf("starting journal suffix server: %w", serverErr)
		}
		// Who may fetch from this node's journal and whom it asks follow the active assignment (held until the persisted steps are replayed).
		server.SetPeerAuthorizer(activePeers.Allowed)
		server.Register(peer)
		coordinator.Host, coordinator.ProviderSource, coordinator.TransportLimits = peer, activePeers, shardnode.DefaultJournalTransportLimits()
		coordinator.Prefetch = recordsPrefetch(verifierContext)
		var archiveCatchUp *archivewiring.CatchUp // a gap longer than one recovery is paged in from the archive (#769) once the frontier worker exists
		if archiveLocal != nil {
			source := &archivewiring.RecoverySource{Context: journalCtx, Subject: archiveSubject, Local: archiveLocal, Host: archiveHost,
				Replicas: archiveReplicas, Policy: replicaPolicy, Limits: archiveTransportLimits, MaxBlocks: configuredadmission.DefaultRecoveryLimits().Blocks, Log: flags.observe.Logger()}
			if follower.enabled {
				source.Followed = func() []libp2ppeer.ID { return follower.nonRoot(followSourceIDs(followSources)) }
			} else if archiveFollower {
				// the blocks of a followed head come from the same non-root set the heads do (the installed validators after the replicas),
				// while this node is not active; an active node's recovery reads the replicas as before
				source.Followed = func() []libp2ppeer.ID {
					if role.active() {
						return nil
					}
					return follower.nonRoot(activePeers.Peers())
				}
			}
			archiveCatchUp = &archivewiring.CatchUp{Source: source}
			coordinator.FetchArchive = func(ctx context.Context, after shardnode.BlockRef, target []byte) ([]shardnode.JournalFetchEntry, error) {
				entries, fetchErr := source.FetchSuffix(ctx, after, target)
				if errors.Is(fetchErr, archivewiring.ErrArchiveSuffixTooLong) {
					// a valid chain longer than one recovery: the archive catch-up takes it page by page
					return nil, fmt.Errorf("%w: %w", configuredadmission.ErrRecoveryUnavailable, fetchErr)
				}
				if errors.Is(fetchErr, archivewiring.ErrArchiveRecoveryInvalid) {
					return nil, fmt.Errorf("%w: %w", configuredadmission.ErrRecoveryInvalid, fetchErr)
				}
				if errors.Is(fetchErr, archivewiring.ErrArchiveRecoveryUnavailable) {
					return nil, fmt.Errorf("%w: %w", configuredadmission.ErrRecoveryUnavailable, fetchErr)
				}
				return entries, fetchErr
			}
		}
		node.SetJournalRecovery(coordinator, coordinator)
		if openErr = node.SetJournalAdmission(configuredadmission.JournalFactory{Store: journalStore, Origin: origin, ExecutionConfigV2: executionID, Limits: limits, CatchUp: coordinator.AcquireForCertificate, OnStop: node.ReportJournalStop, Logger: flags.observe.Logger(), EpochAuthority: journalCtx.Observation.EpochAuthority, QualityVerifier: qualityVerifier, Freshness: freshness}); openErr != nil {
			return fmt.Errorf("enabling journal certification admission: %w", openErr)
		}
		flags.observe.Logger().Info("execution journal verified", "candidates", len(journalImage.Candidates), "observations", len(journalImage.Observations), "bytes", journalImage.Bytes)
		if flags.ArchiveStore != "" {
			metrics, e := archivewiring.NewMetrics(flags.observe.Meter("archive"))
			if e != nil {
				return e
			}
			publisher = &archivewiring.Publisher{Journal: journalStore, Context: journalCtx, JournalLimits: limits, Archive: archiveLocal, Subject: archiveSubject, Host: archiveHost, Replicas: archiveReplicas, Policy: replicaPolicy, Limits: archiveTransportLimits, Log: flags.observe.Logger(), Metrics: metrics, ReceiptSource: executor.(*engineapi.Adapter), Serves: serves}
			if flags.TrustHistoryProfile2 {
				publisher.BundleVerifier = archivewiring.BundleAdmission(historicalTrust, node.ShardConfForEpoch)
			}
			if e := publisher.Validate(); e != nil {
				_ = metrics.Close()
				return e
			}
			monitoring.New(flags.observe.PrometheusRegisterer()).GaugeFunc("unicity_archive_unverified_replicas",
				"Configured replicas with no verified publication read-back since startup or a failed latest publication attempt. Zero without an installed shard seat.",
				func() float64 {
					if !activePeers.Member() {
						return 0
					}
					return float64(publisher.UnverifiedReplicas())
				})
			archiveCtx, cancelArchive := context.WithCancel(ctx)
			archiveDone := make(chan struct{})
			go func() { defer close(archiveDone); _ = publisher.Run(archiveCtx) }()
			defer func() { cancelArchive(); <-archiveDone; _ = metrics.Close() }()
			migrationDone := make(chan struct{})
			go func() {
				defer close(migrationDone)
				_ = (&archivewiring.LayoutMigration{Archive: archiveLocal, Log: flags.observe.Logger()}).Run(archiveCtx)
			}()
			defer func() { cancelArchive(); <-migrationDone }()
			if flags.ArchivePrune {
				worker := &archivewiring.FrontierWorker{Journal: journalStore, Context: journalCtx, Limits: limits, Archive: archiveLocal, Subject: archiveSubject, Replicas: archiveReplicas, PolicyDigest: archiveDigest, Policy: replicaPolicy, Host: archiveHost, TransportLimits: archiveTransportLimits, Log: flags.observe.Logger(), Finalized: recoveryExecutor.Finalized}
				if flags.TrustHistoryProfile2 {
					worker.BundleVerifier = archivewiring.BundleAdmission(historicalTrust, node.ShardConfForEpoch)
				}
				if archiveCatchUp != nil {
					// without the frontier pruning the journal behind it, a catch-up would only fill the journal: it is wired only here
					archiveCatchUp.Frontier = worker
					coordinator.ArchiveCatchUp = archiveCatchUp
				}
				pruneDone := make(chan struct{})
				go func() { defer close(pruneDone); _ = worker.Run(archiveCtx) }()
				defer func() { cancelArchive(); <-pruneDone }()
			}
		}
		readOperatorStatus = func(statusCtx context.Context) (archivewiring.OperatorStatus, error) {
			rootEpoch := trustBases[0].GetEpoch()
			var activated []uint64
			if epochTrust != nil {
				if active, ok := epochTrust.CurrentRootEpoch(); ok && active >= rootEpoch {
					rootEpoch = active
					for epoch := trustBases[0].GetEpoch() + 1; epoch <= active; epoch++ {
						activated = append(activated, epoch)
						if epoch == ^uint64(0) {
							break
						}
					}
				}
			}
			var progress []archivewiring.ReplicaProgress
			if publisher != nil {
				progress = publisher.ReplicaProgress()
			}
			var authority *archivewiring.AuthorityReport
			if probe, ok := signing.authority.(interface {
				RestoreStatus(context.Context) (signingauthority.Status, error)
			}); ok {
				probeCtx, cancel := context.WithTimeout(statusCtx, 1500*time.Millisecond)
				defer cancel()
				status, statusErr := probe.RestoreStatus(probeCtx)
				authority = &archivewiring.AuthorityReport{Reachable: statusErr == nil, Error: errorString(statusErr)}
				if statusErr == nil {
					authority.RootEpoch, authority.ShardEpoch, authority.ReservedRound = status.RootEpoch, status.ShardEpoch, status.ReservedRound
					authority.Generation = status.Generation
					authority.SessionIssued = status.SessionIssued && !status.Faulted && !status.KeyLost && !status.Retired
				}
			}
			replicas := archiveReplicas
			var policyReport *archivewiring.PolicyReport
			if replicaPolicy != nil {
				snap := replicaPolicy.Snapshot()
				replicas, policyReport = snap.Replicas, archivewiring.PolicyReportOf(snap)
			}
			status, statusErr := archivewiring.ReadOperatorStatus(statusCtx, journalStore, journalCtx, limits,
				archiveLocal, archiveSubject, replicas, rootEpoch, activated, progress, authority)
			status.Policy = policyReport
			status.FollowOnly = signing.followOnly
			if tip := status.CertifiedTip; tip != nil && !status.CertifiedTipVerified {
				uc, tr := node.HeldPair()
				status.CertifiedTipVerified = uc != nil && uc.InputRecord != nil && tr != nil &&
					tr.HashMatches(uc.TRHash) == nil && uc.GetRootEpoch() <= rootEpoch &&
					fmt.Sprintf("0x%x", uc.InputRecord.BlockHash) == tip.Hash &&
					fmt.Sprintf("0x%x", uc.InputRecord.Hash) == tip.StateRoot
				if status.CertifiedTipVerified {
					tip.RootEpoch = uc.GetRootEpoch()
					inputEpoch := uc.InputRecord.Epoch
					tip.InputShardEpoch = &inputEpoch
				}
			}
			if utbEntries != nil {
				status.UTBEpoch = utbEntries.Tip().Epoch
				status.UTBSourceUnavailable = utbFollower.SourceUnavailable()
			}
			return status, statusErr
		}
		installedCheckpointEpoch = func() uint64 {
			return checkpointInstalledEpoch(q3rt, q3Trust, utbEntries, node.HeldPair)
		}
		if flags.CheckpointVoter {
			// Run the recovery worker while the role is held. The journal may have durably admitted
			// a certificate before the execution client's finality caught up on the previous start.
			checkCheckpointDuty = func(ctx context.Context) (checkpointDutyReport, error) {
				report, err := readCheckpointDuty(ctx, flags.CheckpointDutyRPC, bindingSource.binding, installedCheckpointEpoch)
				if err != nil || !role.checkpointStartPending() {
					return report, err
				}
				status, err := readOperatorStatus(ctx)
				if err != nil {
					return report, err
				}
				hash, height, err := committedAnchor(ctx, executor)
				if err != nil {
					return report, err
				}
				if err := checkCheckpointVoterHead(status, bindingSource.binding(), hash, height); err != nil {
					return report, err
				}
				if status.CurrentRootEpoch != report.RootEpoch || !role.admitCheckpointStart(report.RootEpoch) {
					return report, errCheckpointDuty
				}
				return report, nil
			}
		}
	}

	// The follower's wait for the leader's block comes from the shard's own T2, never from a
	// framework default: a budget longer than T2 makes this node consume certificates more slowly
	// than the root chain issues them, so a silent leader leaves it permanently behind instead of
	// costing it one round. See shardnode.AwaitTimeoutForT2 — nothing configured this before, so
	// every deployment ran the 5s default whatever its T2 was.
	awaitTimeout := shardnode.AwaitTimeoutForT2(shardConf.T2Timeout)
	node.SetAwaitTimeout(awaitTimeout)
	node.SetBlockInterval(flags.BlockInterval)
	// A registry with a timing record sets the interval, T2 and the waits for each block, instead of the configuration and the flag.
	if flags.Executor == "engine-api" {
		registry, registryCode, vr, err := vrstate.PinsFromPDR(shardConf)
		if err != nil {
			return err
		}
		if vr {
			node.SetPaceSource(vrPaceSource(engineapi.NewEthClient(flags.EthURL), registry, registryCode))
		}
	}

	// The certified-block record (#14): nothing is constructed unless a store path is configured, and then
	// the record is reloaded and reported without changing voting. See startCertifiedRecord.
	if flags.CertifiedRecordStore != "" {
		closeRecord, err := startCertifiedRecord(ctx, flags, shardConf, confHash, trustBaseStore, trustBases[0].GetEpoch(), executor, node)
		if err != nil {
			return err
		}
		defer closeRecord()
	}

	// Authenticated-evidence anchor recovery (#92, docs/design/f6b-quiet-tail-anchor-recovery.md).
	// Two switches, because they cost different things: serving retains certificates this node has
	// already authenticated and answers bounded requests from peers, taking no new dependency;
	// recovering depends on peers answering and ends in a finality-changing executor call.
	recoveryOpts := shardnode.DefaultRecoveryOptions()
	recoveryOpts.Serve = flags.EvidenceServe
	recoveryOpts.Recover = flags.EvidenceRecover
	if recoveryOpts.Recover {
		recoveryOpts.ProviderSource = activePeers
	}
	if err := node.EnableRecovery(recoveryOpts); err != nil {
		return fmt.Errorf("enabling anchor recovery: %w", err)
	}

	metrics, err := shardnode.NewMetrics(flags.observe.Meter("shardnode"))
	if err != nil {
		return fmt.Errorf("creating metrics: %w", err)
	}
	node.SetMetrics(metrics)
	if activationGate != nil {
		if flags.baseFlags != nil {
			if err := activationGate.RegisterMetric(flags.observe.Meter("shardnode")); err != nil {
				return fmt.Errorf("creating the upgrade metric: %w", err)
			}
		}
		go activationGate.Watch(ctx, activationWatchInterval, func() uint64 {
			if q3rt != nil {
				return max(trustBases[0].GetEpoch(), q3rt.ActiveEpoch())
			}
			return trustBases[0].GetEpoch()
		})
	}
	shardLinks := registerShardMonitoring(ctx, flags, flags.observe.Logger(), peer, node, executor, func() []libp2ppeer.ID { return activePeers.Peers() }, nil)

	if err := peer.BootstrapConnect(ctx, flags.observe.Logger()); err != nil {
		return fmt.Errorf("bootstrap connect: %w", err)
	}

	flags.observe.Logger().Info("shard node starting",
		"nodeID", peer.ID().String(), "partitionID", shardConf.PartitionID, "executor", flags.Executor,
		"t2Timeout", shardConf.T2Timeout, "leaderAwaitTimeout", awaitTimeout, "blockInterval", flags.BlockInterval, "certificationSigning", signing.describe)

	g, gctx := errgroup.WithContext(ctx)
	g.Go(func() error { return node.Run(gctx) })
	if qualify != nil {
		g.Go(func() error { qualify(gctx); return nil })
	}
	var laneEndpoints []func(*http.ServeMux)
	certifiedBase := node.Health().Snapshot().CertifiedBase
	if flags.SnapshotSource {
		if certifiedBase || q3rt == nil || utbEntries == nil {
			return errors.New("--snapshot-source requires full history and an installed Q3 runtime")
		}
		history := newUTBBundleServer("", utbEntries, flags.observe).Handler
		laneEndpoints = append(laneEndpoints, func(mux *http.ServeMux) {
			mux.Handle("GET /api/v1/utb/bundle", history)
		})
	}
	if certifiedBase || flags.SnapshotSource {
		laneEndpoints = append(laneEndpoints, func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/v1/q3/bundle", installedCheckpointBundle(q3rt))
		})
	}
	if certifiedBase {
		laneEndpoints = append(laneEndpoints, func(mux *http.ServeMux) {
			mux.HandleFunc("POST /api/v1/checkpoint-installed-trust", checkpointInstalledTrust(installedCheckpointEpoch, q3Trust.Verified().GetByEpoch))
			mux.HandleFunc("POST /api/v1/q3/shard-conf", checkpointShardConfiguration(checkpointConf.Load, bindingSource.binding))
			mux.HandleFunc("POST /api/v1/checkpoint-installed-conf", checkpointInstalledConfiguration(installedCheckpointEpoch,
				func(epoch uint64) *types.PartitionDescriptionRecord {
					value, _ := checkpointConfByRoot.Load(epoch)
					conf, _ := value.(*types.PartitionDescriptionRecord)
					return conf
				}, node.ShardConfForEpoch))
		})
	}
	if checkCheckpointDuty != nil {
		laneEndpoints = append(laneEndpoints, func(mux *http.ServeMux) {
			mux.HandleFunc("GET /api/v1/checkpoint-duty", func(w http.ResponseWriter, r *http.Request) {
				if !localOperatorRequest(w, r) {
					return
				}
				report, err := checkCheckpointDuty(r.Context())
				if err != nil {
					http.Error(w, err.Error(), http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(report)
			})
		})
	}
	laneEndpoints = append(laneEndpoints, vrStagedEndpoint{stage: activePeers.StageGeneration}.register) // the paired root's staged VR successor (VT-09b)
	if q3rt != nil {
		stage := &shardQ3Staging{cfg: q3rt.ProtocolConfig, self: peer.ID().String(), followOnly: signing.followOnly, onStaged: activePeers.Stage, tip: func() (uint64, uint64, [32]byte, error) {
			h := q3rt.History()
			if h == nil {
				return 0, 0, [32]byte{}, ErrQ3StageChain
			}
			t := h.Tip()
			return t.Epoch(), t.Version(), t.BodyID(), nil
		}}
		if checkCheckpointDuty != nil {
			stage.checkDuty = func() error {
				_, err := checkCheckpointDuty(gctx)
				return err
			}
		}
		laneEndpoints = append(laneEndpoints, stage.register)
	}
	laneEndpoints = append(laneEndpoints, func(mux *http.ServeMux) { mux.HandleFunc("GET "+peersPath, peersHandler(shardLinks, peer.DialDirect)) })
	g.Go(func() error { return serveShardNodeRPC(gctx, flags, node, readOperatorStatus, laneEndpoints...) })
	if handoffFollower != nil {
		g.Go(func() error { return handoffFollower.Run(gctx) })
	}
	if q3Follower != nil {
		if flags.PairedActivationRPC != "" {
			updates := newPairedActivation(flags.PairedActivationRPC)
			client := pairedActivationHTTP(time.Second)
			defer client.CloseIdleConnections()
			q3Follower.Wake = updates.wake
			q3Follower.LocalTip = updates.tip.Load
			q3Follower.Local = func(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
				if updates.tip.Load() < epoch {
					return q3active.Bundle{}, q3shard.ErrQ3Unavailable
				}
				raw, err := fetchPairedActivationBundle(ctx, client, updates.origin, epoch, q3format.MaxEnvelopeBytes)
				if err != nil {
					return q3active.Bundle{}, err
				}
				bundle, envelope, err := q3active.DecodeBundle(raw)
				if err != nil {
					return q3active.Bundle{}, err
				}
				if envelope.Links[len(envelope.Links)-1].Claim.Epoch != epoch {
					return q3active.Bundle{}, q3shard.ErrQ3Unavailable
				}
				return bundle, nil
			}
			g.Go(func() error { updates.run(gctx); return nil })
		}
		g.Go(func() error { return q3Follower.Run(gctx) })
	}
	if headFollower != nil {
		g.Go(func() error { return headFollower.Run(gctx) })
	}
	if utbFollower != nil {
		g.Go(func() error { return utbFollower.Run(gctx) })
	}
	return g.Wait()
}

func validateExecutionJournalFlags(flags *shardNodeRunFlags, origin registrygenesis.GenesisOrigin) error {
	if flags.Executor == "engine-api" && origin.Valid() && flags.ExecutionJournal == "" {
		return errors.New("engine-api seal deployments require --execution-journal in M1; supply a path in fresh D2 state")
	}
	return nil
}

// validateJournalLimits needs only the flags, so it runs before keys, signer, trust store or network are touched.
func validateJournalLimits(flags *shardNodeRunFlags) error {
	if flags.ExecutionJournal == "" {
		return nil
	}
	limits := configuredprogress.JournalLimits{Candidates: flags.JournalCandidates, Observations: flags.JournalObservations, Bytes: flags.JournalBytes}
	if err := limits.CheckValidator(); err != nil {
		return fmt.Errorf("--journal-bytes, --journal-candidates or --journal-observations: %w. The default of --journal-bytes is %d. "+
			"A journal keeps the limits it was created with: if %s already exists with smaller ones, restore this node from the archive into a fresh data directory",
			err, defaultJournalBytes, flags.ExecutionJournal)
	}
	return nil
}

// serveShardNodeRPC exposes /api/v1/metrics (Prometheus, when --metrics
// prometheus is set) and /api/v1/health (JSON, always) — see
// docs/engine-api-adapter-plan.md C3.2/C3.4. Mirrors root_node.go's own
// RPC server construction.
func serveShardNodeRPC(ctx context.Context, flags *shardNodeRunFlags, node *shardnode.Node,
	readOperatorStatus func(context.Context) (archivewiring.OperatorStatus, error), extra ...func(*http.ServeMux)) error {
	if flags.RPCServerAddress == "" {
		return nil // do not kill the errgroup
	}
	if len(extra) != 0 { // the lane endpoints (Q3 staging) are operator endpoints without authentication
		warnIfRPCExposed(flags.observe.Logger(), "shard node", flags.RPCServerAddress)
	}

	mux := http.NewServeMux()
	if pr := flags.observe.PrometheusRegisterer(); pr != nil {
		mux.Handle("/api/v1/metrics", promhttp.HandlerFor(pr.(prometheus.Gatherer), promhttp.HandlerOpts{MaxRequestsInFlight: 1}))
	}
	mux.HandleFunc("GET /api/v1/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(node.Health().Snapshot())
	})
	if readOperatorStatus != nil {
		mux.HandleFunc("GET /api/v1/operator/status", func(w http.ResponseWriter, r *http.Request) {
			writeOperatorStatus(w, r, readOperatorStatus)
		})
	}
	for _, register := range extra {
		register(mux)
	}

	return httpsrv.Run(ctx,
		&http.Server{
			Addr:              flags.RPCServerAddress,
			Handler:           mux,
			ReadTimeout:       3 * time.Second,
			ReadHeaderTimeout: time.Second,
			WriteTimeout:      5 * time.Second,
			IdleTimeout:       30 * time.Second,
		})
}

// buildDisseminator picks the transport based on how many validators the
// shard conf actually names. One validator (the common single-node dev
// case, and A2/A3's own test topology) needs nothing over the network —
// LoopbackDisseminator costs nothing and is never called. Two or more means
// a real multi-validator shard (C2), which needs NetDisseminator's actual
// libp2p connection to the others.
func buildDisseminator(p *network.Peer, obs Observability, validators []*types.NodeInfo, active shardnode.PeerLister, followsAssignments bool) (shardnode.Disseminator, error) {
	peers, err := shardPeers(p, validators)
	if err != nil {
		return nil, err
	}
	if len(peers) == 0 && !followsAssignments {
		return shardnode.NewLoopbackDisseminator(), nil
	}
	// The recipients are the active assignment's validators as of each publish, not the genesis ones: after a rotation the successor
	// quorum must be reachable.
	return shardnode.NewNetDisseminatorFrom(p, obs, active)
}

// archiveFlagsValid is the flag-level shape of the archive configuration: an archive store needs the execution journal, and names its
// replicas either not at all (the node derives them, archiveReplicaSet) or as exactly one explicit pair (legacy 2-of-2). Replicas without a
// store mean nothing.
func archiveFlagsValid(store, journal string, replicas []string) bool {
	if store == "" {
		return len(replicas) == 0
	}
	return journal != "" && (len(replicas) == 0 || len(replicas) == 2)
}

// archiveReplicaSet is the archive replica configuration. Without --archive-replica the set is derived from the shard's validators (archivepolicy:
// the next three after this node in circular peer-ID order, any two of which make a block durable) and the returned digest binds the frontier
// records to that policy. An explicit pair keeps the previous two-replica behaviour and returns a zero digest. others is the shard's other
// validators; the installed set is checked later (admitArchivePeers).
func archiveReplicaSet(raws []string, self libp2ppeer.ID, others []libp2ppeer.ID, epoch uint64) ([]libp2ppeer.ID, [32]byte, []byte, error) {
	if len(raws) != 0 {
		replicas, err := parseArchiveReplicas(raws, self)
		return replicas, [32]byte{}, nil, err
	}
	policy, err := archivepolicy.Select(self, append(slices.Clone(others), self), epoch)
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("%w: deriving archive replicas: %v", archivewiring.ErrConfig, err)
	}
	encoded, err := policy.Encode()
	if err != nil {
		return nil, [32]byte{}, nil, fmt.Errorf("%w: archive policy: %v", archivewiring.ErrConfig, err)
	}
	return policy.Replicas, sha256.Sum256(encoded), encoded, nil
}

// readableArchiveReplicas is the replicas a restore reads from: the policy's current ones and its retained holders, else the configured ones.
func readableArchiveReplicas(policy *archivewiring.ReplicaPolicy, configured []libp2ppeer.ID) []libp2ppeer.ID {
	if policy == nil {
		return configured
	}
	return policy.Snapshot().Readable()
}

// setFrontierReplicas names the replicas in the frontier policy: the eligible set bound to the derived policy digest, or the legacy pair.
func setFrontierReplicas(p *frontier.Policy, replicas []libp2ppeer.ID, digest [32]byte) error {
	names := make([]string, len(replicas))
	for i, id := range replicas {
		names[i] = id.String()
	}
	if digest == ([32]byte{}) {
		if len(names) != 2 {
			return archivewiring.ErrConfig
		}
		p.Replicas = [2]string{names[0], names[1]}
		return nil
	}
	p.Eligible, p.PolicyDigest = names, digest
	return nil
}

// parseArchiveReplicas is the structural half of an explicit archive replica configuration: exactly two distinct, valid peer IDs, neither this
// node. It runs at startup, before the handoff follower is built, because the follower fetches its verified bundles from these replicas;
// they supply availability only, never the installed membership (their bytes pass the bundle verifier before anything is installed).
// Whether they are validators of the installed assignment is requireArchiveReplicasInstalled, which needs the replayed set.
func parseArchiveReplicas(raws []string, self libp2ppeer.ID) ([]libp2ppeer.ID, error) {
	out := make([]libp2ppeer.ID, len(raws))
	if len(raws) != 2 {
		return []libp2ppeer.ID{}, archivewiring.ErrConfig
	}
	for i, raw := range raws {
		id, err := libp2ppeer.Decode(raw)
		if err != nil {
			return []libp2ppeer.ID{}, fmt.Errorf("%w: archive replica %d: %v", archivewiring.ErrConfig, i, err)
		}
		if id == self {
			return []libp2ppeer.ID{}, fmt.Errorf("%w: archive replica cannot be self", archivewiring.ErrConfig)
		}
		out[i] = id
	}
	if out[0] == out[1] {
		return []libp2ppeer.ID{}, fmt.Errorf("%w: the two archive replicas must be distinct", archivewiring.ErrConfig)
	}
	return out, nil
}

// requireArchiveReplicasInstalled is the membership half: both replicas must be validators of the INSTALLED assignment (installed is
// ActivePeers.Peers(), which reflects the replayed verified steps and never contains this node). Run it only after the persisted replay
// (plain run) or CatchUp (restore); against the genesis set it would refuse a replica that a later step installed.
func requireArchiveReplicasInstalled(replicas []libp2ppeer.ID, installed []libp2ppeer.ID) error {
	for _, replica := range replicas {
		found := false
		for _, candidate := range installed {
			found = found || candidate == replica
		}
		if !found {
			return fmt.Errorf("%w: archive replica %s is not a validator of the installed shard assignment", archivewiring.ErrConfig, replica)
		}
	}
	return nil
}

// admitArchivePeers validates the configured replicas against the installed set and only then ends the startup hold on the archive peer
// set (held: the node holds it, which is the profile-2 case). A refusal leaves the hold in place, so nobody is authorized from a set
// the node has just found inconsistent with its configuration. archived is whether an archive is configured at all.
func admitArchivePeers(peers *shardnode.ActivePeers, replicas []libp2ppeer.ID, archived, held bool) error {
	if archived {
		if err := requireArchiveReplicasInstalled(replicas, peers.Peers()); err != nil {
			return err
		}
	}
	if held {
		peers.Release()
	}
	return nil
}

// shardPeers is the shard's other validators from the shard conf, excluding this node. It is the
// set the leader disseminates blocks to and the set a returning node asks for anchor evidence —
// deliberately the same set, because both are "the validators of this shard" and a node that is
// trusted to send blocks is no more trusted to serve evidence: the evidence predicate authenticates
// everything against this node's own trust base regardless of who supplied it (§3).
func shardPeers(p *network.Peer, validators []*types.NodeInfo) ([]libp2ppeer.ID, error) {
	selfID := p.ID().String()
	var peers []libp2ppeer.ID
	for _, v := range validators {
		if v.NodeID == selfID {
			continue
		}
		id, err := libp2ppeer.Decode(v.NodeID)
		if err != nil {
			return nil, fmt.Errorf("invalid validator node id %q in shard conf: %w", v.NodeID, err)
		}
		peers = append(peers, id)
	}
	return peers, nil
}

// hexToHash parses a 0x-prefixed 32-byte hash from configuration.
func hexToHash(s string) (shardnode.Hash, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return nil, fmt.Errorf("not hex: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("expected 32 bytes, got %d", len(b))
	}
	return b, nil
}

// parseHash32 parses a 0x-prefixed 32-byte hash as a go-ethereum hash.
func parseHash32(s string) (common.Hash, error) {
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return common.Hash{}, fmt.Errorf("not hex: %w", err)
	}
	if len(b) != common.HashLength {
		return common.Hash{}, fmt.Errorf("expected 32 bytes, got %d", len(b))
	}
	return common.BytesToHash(b), nil
}

// loadGenesisOrigin validates the finalized genesis artifact against the full shard configuration and
// the pinned artifact, checks the operator's expected identity when one is configured, and builds the
// bootstrap snapshot from the origin's own retained evidence (no RPC). It is the node's only chance to
// notice it was handed the wrong genesis: every value it uses is this node's own configuration or the
// pinned artifact, never a peer's.
func loadGenesisOrigin(shardConf *types.PartitionDescriptionRecord, genesisPath, expectedIdentity string, rootEpoch uint64) (registrygenesis.GenesisOrigin, registryproof.Snapshot, error) {
	return loadGenesisOriginLayout(shardConf, genesisPath, expectedIdentity, rootEpoch, 1)
}

// loadGenesisOriginLayout validates the finalized genesis. The root epoch it pins is the one the genesis was generated at, read from the
// genesis itself, not the epoch of the node's trust base: a node started after a root handoff (a restore above all) runs under a later
// trust base than the genesis was made at. trustBaseEpoch only bounds it: a genesis cannot be from a root epoch the node's own trust base
// has not reached. Reading the number authenticates nothing; the commitment re-derived with it and the predeployed registry account must
// reproduce exactly (below), and block 0 and the root-certified registry snapshots bind the genesis the node actually runs.
func loadGenesisOriginLayout(shardConf *types.PartitionDescriptionRecord, genesisPath, expectedIdentity string, trustBaseEpoch, layout uint64) (registrygenesis.GenesisOrigin, registryproof.Snapshot, error) {
	art, err := registrygenesis.PinnedArtifactForLayout(layout)
	if err != nil {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("loading the pinned seal-registry artifact: %w", err)
	}
	pins := registrygenesis.Pins{
		RegistryCodeHash: art.CodeHash,
		SystemAddress:    registrygenesis.SystemAddress,
		RegistryAddress:  registryproof.RegistryAddress,
	}
	finalized, err := os.ReadFile(genesisPath) // #nosec G304 -- operator-supplied config path, same trust level as --shard-conf
	if err != nil {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("reading the finalized genesis %q: %w", genesisPath, err)
	}
	rootEpoch, err := registrygenesis.RootEpochOf(finalized, layout, registrygenesis.DefaultGenesisJSONLimits())
	if err != nil {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("reading the genesis root epoch: %w", err)
	}
	if rootEpoch == 0 || rootEpoch > trustBaseEpoch {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("%w: the genesis is at root epoch %d, the node's trust base is at %d", registrygenesis.ErrGenesisRootEpoch, rootEpoch, trustBaseEpoch)
	}
	pins.RootEpoch = rootEpoch
	var expected *common.Hash
	if expectedIdentity != "" {
		h, err := parseHash32(expectedIdentity)
		if err != nil {
			return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("parsing --expected-origin-identity: %w", err)
		}
		expected = &h
	}
	origin, err := registrygenesis.ValidateFinalizedGenesisJSON(shardConf, pins, art, finalized, expected, registrygenesis.DefaultGenesisJSONLimits())
	if err != nil {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("validating the finalized genesis against the full shard configuration: %w", err)
	}
	// The bootstrap snapshot comes from the origin's own retained evidence. It is the block-0 witness
	// the v2 derivation needs as the parent of the first payload.
	bootstrap, err := registryproof.Verify(origin.ProofContext(), origin.BlockHash(), origin.Evidence())
	if err != nil {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("verifying the configured bootstrap snapshot: %w", err)
	}
	if !bootstrap.Valid() || !bootstrap.Genesis() || bootstrap.Number() != 0 || bootstrap.StateRoot() != origin.StateRoot() {
		return registrygenesis.GenesisOrigin{}, registryproof.Snapshot{}, fmt.Errorf("the configured bootstrap snapshot is not block 0 of the configured genesis origin")
	}
	return origin, bootstrap, nil
}

// loadRunShardConf returns the shard configuration the node runs on. With --full-shard-conf it is the
// full configuration `ubft engine-api genesis` emitted (the base conf plus seal_registry_genesis),
// which is what the v2 derivation requires the observation's shard configuration hash to equal;
// otherwise it is the ordinary --shard-conf. The two are mutually exclusive rather than merged,
// because they would be two sources for the node's identity and its configuration hash.
func loadRunShardConf(flags *shardNodeRunFlags, changed func(string) bool) (*types.PartitionDescriptionRecord, error) {
	if flags.GenesisFile == "" && flags.FullShardConf != "" {
		return nil, fmt.Errorf("--full-shard-conf requires --genesis")
	}
	if flags.GenesisFile == "" && flags.ExpectedOriginIdentity != "" {
		return nil, fmt.Errorf("--expected-origin-identity requires --genesis and --full-shard-conf")
	}
	if flags.GenesisFile != "" && flags.FullShardConf == "" {
		return nil, fmt.Errorf("--genesis requires --full-shard-conf: the finalized artifact is validated against the full shard configuration the node runs on")
	}
	if flags.FullShardConf == "" {
		shardConfs, err := flags.loadShardConfs(flags.baseFlags)
		if err != nil {
			return nil, fmt.Errorf("loading shard configuration: %w", err)
		}
		if len(shardConfs) != 1 {
			return nil, fmt.Errorf("shard-node run requires exactly one --shard-conf, got %d", len(shardConfs))
		}
		return shardConfs[0], nil
	}
	if changed("shard-conf") {
		return nil, fmt.Errorf("--full-shard-conf and --shard-conf both name the shard configuration; give only --full-shard-conf")
	}
	fullFlags := shardConfFlags{ShardConfFiles: []string{flags.FullShardConf}}
	shardConfs, err := fullFlags.loadShardConfs(flags.baseFlags)
	if err != nil {
		return nil, fmt.Errorf("loading full shard configuration: %w", err)
	}
	if len(shardConfs) != 1 {
		return nil, fmt.Errorf("loading full shard configuration: expected one configuration, got %d", len(shardConfs))
	}
	return shardConfs[0], nil
}

// tryEngineCapabilities determines whether the failure occurred before a
// connection could be made. HTTP's client timeout can hide a dial or DNS
// error, so track whether the transport reached the server (including a
// reused connection). Never retry a timeout or other error after connection.
func tryEngineCapabilities(ctx context.Context, check func(context.Context) error) (error, bool) {
	var reached atomic.Bool
	trace := &httptrace.ClientTrace{
		GotConn: func(httptrace.GotConnInfo) { reached.Store(true) },
		ConnectDone: func(_, _ string, err error) {
			if err == nil {
				reached.Store(true)
			}
		},
	}
	err := check(httptrace.WithClientTrace(ctx, trace))
	if err == nil || reached.Load() {
		return err, false
	}
	var dnsErr *net.DNSError
	var dialErr *net.OpError
	var requestErr *url.Error
	unreachable := errors.Is(err, syscall.ECONNREFUSED) ||
		errors.As(err, &dnsErr) ||
		errors.As(err, &dialErr) && dialErr.Op == "dial" ||
		errors.As(err, &requestErr) && requestErr.Timeout()
	return err, unreachable
}

// waitEngineCapabilities tolerates a late listener or DNS lookup
// failure. Once a connection succeeds, any authentication, RPC or
// compatibility failure is returned immediately.
func waitEngineCapabilities(ctx context.Context, engineURL string, check func(context.Context) error, log *slog.Logger, timeout, interval time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	lastUnavailable, unreachable := tryEngineCapabilities(waitCtx, check)
	if !unreachable {
		return lastUnavailable
	}
	address := ""
	if endpoint, err := url.Parse(engineURL); err == nil {
		address = endpoint.Host
	}
	log.Info("Waiting for Engine API to become reachable", "address", address, "timeout", timeout)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for waitCtx.Err() == nil {
		select {
		case <-waitCtx.Done():
			continue
		case <-ticker.C:
		}
		if waitCtx.Err() != nil {
			break
		}
		err, unreachable := tryEngineCapabilities(waitCtx, check)
		if err == nil {
			log.Info("Engine API is reachable and passed the capability check")
			return nil
		}
		if unreachable {
			// The overall deadline may cancel a final dial. Keep the
			// last actual reachability error for the startup diagnostic.
			if waitCtx.Err() != nil && errors.Is(err, waitCtx.Err()) {
				break
			}
			lastUnavailable = err
			continue
		}
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return fmt.Errorf("Engine API still unreachable after waiting %s: %w", timeout, lastUnavailable)
}

func buildExecutor(ctx context.Context, flags *shardNodeRunFlags, shardConf *types.PartitionDescriptionRecord, verifier *engineapi.VerifierContext) (shardnode.Executor, error) {
	switch flags.Executor {
	case "fake":
		return executortest.New(), nil

	case "engine-api":
		if !common.IsHexAddress(flags.EngineFeeCollector) {
			return nil, fmt.Errorf("--engine-fee-collector %q is not an address", flags.EngineFeeCollector)
		}
		jwtPath := flags.PathWithDefault(flags.JWTSecret, "jwt.hex")
		hexStr, err := os.ReadFile(jwtPath) // #nosec G304 -- operator-supplied config path, same trust level as keys.json
		if err != nil {
			return nil, fmt.Errorf("reading JWT secret %q: %w", jwtPath, err)
		}
		secret, err := engineapi.ParseSecret(string(hexStr))
		if err != nil {
			return nil, fmt.Errorf("parsing JWT secret %q: %w", jwtPath, err)
		}

		registry, registryCode, vr, err := vrstate.PinsFromPDR(shardConf)
		if err != nil {
			return nil, err
		}
		var resolveCollector engineapi.FeeCollectorResolver
		if vr {
			resolveCollector = vrFeeCollectorResolver(registry, registryCode)
		}

		adapter := engineapi.NewAdapter(engineapi.Config{
			EngineURL:        flags.EngineURL,
			EthURL:           flags.EthURL,
			Secret:           secret,
			FeeCollector:     [20]byte(common.HexToAddress(flags.EngineFeeCollector)),
			ResolveCollector: resolveCollector,
			Verifier:         verifier,
		}, flags.observe.Logger())

		// The build path now runs through the seal siblings, so a client that lacks them fails
		// startup rather than the first round. Opt-in at the client because the adapter itself is
		// still usable for non-seal work; this executor is not.
		adapter.RequireSealCapabilities()

		// Fail closed at startup rather than on the first round — see
		// docs/adr/0001-executor-boundary.md decision 3: capability
		// exchange alone doesn't guarantee the chain spec's fork schedule
		// matches what this adapter speaks, but it does catch the more
		// basic "wrong URL, wrong JWT, wrong reth build" failures before
		// they show up as a mysteriously stalled first round. A paired
		// client may still be opening its listener on a simultaneous restart.
		if err := waitEngineCapabilities(ctx, flags.EngineURL, adapter.CheckCapabilities, flags.observe.Logger(), time.Minute, 250*time.Millisecond); err != nil {
			return nil, fmt.Errorf("engine-api executor failed its startup capability check: %w", err)
		}

		// Capability exchange cannot tell one chain from another — the V3 method set is
		// identical whatever chain the client is running — so a node pointed at the wrong
		// execution client would pass the check above and then certify against the wrong
		// state. `shard-node doctor` has always caught this, but doctor is an optional
		// preflight; F1 (#9) requires the node itself to refuse before it can vote.
		wantChainID, ok := zkverifier.ParseChainIDFromParams(shardConf.PartitionParams)
		if !ok {
			return nil, fmt.Errorf("engine-api executor requires a chain_id partition param in the shard conf, which has none")
		}
		if err := adapter.CheckChainID(ctx, wantChainID); err != nil {
			return nil, fmt.Errorf("engine-api executor failed its startup chain-identity check "+
				"(the wrong execution client, or a genesis generated for a different shard conf): %w", err)
		}

		// Endpoint pairing, unconditionally. The chain-id check above already refuses two
		// clients on different chains; this refuses two clients on the SAME chain id that
		// were started from different genesis states, without requiring the operator to have
		// configured an expected hash. If --expected-genesis-hash is set, CheckGenesisHash
		// below subsumes this — it is still run first so the diagnostic an operator sees for
		// a mispairing is the mispairing, not a genesis mismatch against one of the two.
		if _, err := adapter.CheckEndpointsPaired(ctx); err != nil {
			return nil, fmt.Errorf("engine-api executor failed its startup endpoint-pairing check "+
				"(--engine-url and --eth-url must address the same execution client): %w", err)
		}

		// Genesis binding, when the operator configured one. Chain id does not establish it: two
		// chains can share a chain id and differ in allocation or any other genesis field, which
		// is exactly what a genesis generated for a different deployment looks like. The expected
		// value must come from configuration, never from the client under test.
		if flags.ExpectedGenesisHash != "" {
			want, err := hexToHash(flags.ExpectedGenesisHash)
			if err != nil {
				return nil, fmt.Errorf("parsing --expected-genesis-hash: %w", err)
			}
			if err := adapter.CheckGenesisHash(ctx, want); err != nil {
				return nil, fmt.Errorf("engine-api executor failed its startup genesis check: %w", err)
			}
		}

		// And the checked genesis origin, when configured: the client's block 0 must be the block the
		// finalized artifact and this node's full shard configuration derive. A node whose
		// configuration and client disagree about genesis must not vote.
		if verifier != nil && verifier.GenesisOrigin.Valid() {
			if err := adapter.CheckGenesisHash(ctx, shardnode.Hash(verifier.GenesisOrigin.BlockHash().Bytes())); err != nil {
				return nil, fmt.Errorf("engine-api executor failed its startup genesis check against the configured origin: %w", err)
			}
		}

		// The loaded fork schedule, unconditionally. Neither chain id nor genesis binds it: a spec
		// that schedules Prague for a later timestamp has the same genesis block as one that
		// schedules nothing, and would pass every check above before requiring Engine methods this
		// adapter does not call. eth_config (EIP-7910) is the standard read for it. Last, so that a
		// mispairing or a wrong genesis is reported as that rather than as a profile difference.
		if flags.B1Profile != "" {
			// The native set the execution client must implement is the one the profile's execution revision commits (bft-core#1199), not a
			// constant of this binary: a profile of another generation, or without a revision, is refused here and by readB1Profile before
			// the node can vote, and a client of another generation is refused as having an unexpected or missing precompile.
			b1p, err := readB1Profile(flags.B1Profile)
			if err != nil {
				return nil, fmt.Errorf("engine-api executor cannot read the b1 profile for its execution revision: %w", err)
			}
			if err := adapter.ExpectUnicityPrecompiles(b1p.ExecutionRevision); err != nil {
				return nil, fmt.Errorf("engine-api executor refuses the b1 profile's execution revision: %w", err)
			}
		}
		if _, err := adapter.CheckExecutionProfile(ctx, wantChainID); err != nil {
			return nil, fmt.Errorf("engine-api executor failed its startup execution-profile check "+
				"(the execution client's chain spec is not the pinned %s profile): %w", engineapi.PinnedProfileName, err)
		}
		// the bridge-receipt rule (ristik/bft-core#1355): the execution client attests the profile it verified at its genesis, and it must be
		// the one this generation's coupled EVM PDR pins (or none for a generation without the rule)
		bridge, err := bridgereceipts.FromParams(shardConf.PartitionParams)
		if err != nil {
			return nil, fmt.Errorf("engine-api executor refuses the shard configuration's bridge-receipt tuple: %w", err)
		}
		if err := adapter.CheckBridgeReceiptAttestation(ctx, bridge); err != nil {
			return nil, fmt.Errorf("engine-api executor failed its bridge-receipt profile check: %w", err)
		}
		if verifier != nil && verifier.GenesisOrigin.Valid() {
			budget := engineapi.DefaultParentWitnessBudget()
			if err := adapter.EnableParentWitness(ctx, budget); err != nil {
				return nil, fmt.Errorf("engine-api executor failed to enable local parent witness acquisition: %w", err)
			}
			flags.observe.Logger().Info("local parent witness acquisition enabled",
				"maxAttempts", budget.MaxAttempts, "overall", budget.Overall,
				"perAttempt", budget.PerAttempt, "maxDownloadedBytes", budget.MaxDownloadedBytes,
				"backoff", budget.Backoff)
		}
		return adapter, nil

	default:
		return nil, fmt.Errorf("unknown --executor %q, expected \"fake\" or \"engine-api\"", flags.Executor)
	}
}

func loadEngineEpochTransition(path string, oldEpoch uint64) ([]byte, error) {
	if path == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied trusted local handoff file
	if err != nil {
		return nil, fmt.Errorf("reading --engine-epoch-transition %q: %w", path, err)
	}
	transition, err := handoff.DecodeEVMTransition(raw)
	if err != nil {
		return nil, fmt.Errorf("decoding --engine-epoch-transition %q: %w", path, err)
	}
	if transition.OldRootEpoch != oldEpoch {
		return nil, fmt.Errorf("--engine-epoch-transition starts at epoch %d, configured root trust base is epoch %d", transition.OldRootEpoch, oldEpoch)
	}
	return raw, nil
}

// shardConfInstaller is the node surface a verified assignment step is installed into.
type shardConfInstaller interface {
	InstallShardConf(epoch uint64, hash []byte) error
}

// installAssignmentStepConfs records the shard configuration hashes a VERIFIED assignment step names, the old epoch's before the new
// epoch's: the only production source of the node's per-epoch configuration set. A contradiction with what is installed is an error
// (the handoff is not activated).
func installAssignmentStepConfs(node shardConfInstaller, step handoff.AssignmentStep) error {
	if err := node.InstallShardConf(step.OldShardEpoch, step.OldActiveConfHash[:]); err != nil {
		return fmt.Errorf("installing the old shard configuration: %w", err)
	}
	if err := node.InstallShardConf(step.NewShardEpoch, step.NewActiveConfHash[:]); err != nil {
		return fmt.Errorf("installing the new shard configuration: %w", err)
	}
	return nil
}

// peerInstaller is the surface a verified assignment's validator set is installed into.
type peerInstaller interface {
	Install(epoch uint64, validators []*types.NodeInfo) error
}

// installAssignmentPeers makes the validators of the assignment a VERIFIED bundle installs the active peer set (who may use this node's
// archive), in the same install path as the shard configuration set. A root-only bundle changes nothing.
func installAssignmentPeers(peers peerInstaller, bundle handoffdelivery.Bundle) error {
	epoch, validators, ok, err := assignmentbundle.AssignmentValidators(bundle)
	if err != nil {
		return fmt.Errorf("reading the assignment's validators: %w", err)
	}
	if !ok {
		return nil
	}
	if err := peers.Install(epoch, validators); err != nil {
		return fmt.Errorf("installing the assignment's validators: %w", err)
	}
	return nil
}

// installVerifiedAssignment is everything a VERIFIED assignment step installs into the node before the handoff is activated: the shard
// configuration hashes (the certificate client, the admission and the bundle check follow them) and the validator set (who may use this
// node's archive). It is the single call the OnInstalled path makes; shard_node_install_wiring_test.go pins that it does.
func installVerifiedAssignment(conf shardConfInstaller, peers peerInstaller, bundle handoffdelivery.Bundle, step handoff.AssignmentStep) error {
	if err := installAssignmentStepConfs(conf, step); err != nil {
		return err
	}
	return installAssignmentPeers(peers, bundle)
}

// checkTerminalCertificate refuses a verified handoff whose closing shard certificate is absent or does not belong to the frozen
// parent the handoff proof names, before the successor is installed or activated.
func checkTerminalCertificate(bundle handoffdelivery.Bundle, verified handoffdelivery.Verified) error {
	if verified.Shard.UC == nil || verified.Shard.UC.InputRecord == nil || verified.Shard.TR == nil || verified.Shard.IR == nil ||
		!bytes.Equal(verified.Shard.IR.BlockHash, bundle.Proof.Control.FrozenParent) ||
		!bytes.Equal(verified.Shard.UC.InputRecord.BlockHash, verified.Shard.IR.BlockHash) ||
		verified.Shard.UC.GetRoundNumber() != verified.Shard.IR.RoundNumber {
		return ErrHandoffTerminalCertificate
	}
	return nil
}

// checkRestoreTrustBodyID compares the operator's --trust-body-id pin with the BodyID of the verified current history after catch-up.
func checkRestoreTrustBodyID(pin []byte, history interface {
	BodyID(uint64) ([32]byte, error)
}, epoch uint64) error {
	bodyID, err := history.BodyID(epoch)
	if err != nil || !bytes.Equal(pin, bodyID[:]) {
		return trustBodyIDMismatch(err)
	}
	return nil
}

// freshnessSigning is the signing configuration of a root epoch for the bootstrap frontier requester: the verified history's when the node runs the Q3
// runtime; otherwise the legacy scheme, in the UTB envelope when the node is of the UTB profile (the same configuration BundleSigning gives the handoff
// bundles). Nil leaves the requester on the plain legacy scheme.
func freshnessSigning(q3rt *q3active.Runtime, utb bool, anchor *types.RootTrustBaseV1) func(uint64) (votesig.Config, error) {
	switch {
	case q3rt != nil:
		return q3rt.Signing
	case utb:
		cfg := votesig.Config{Scheme: votesig.SchemeLegacy, Network: uint64(anchor.NetworkID), UTB: true}
		return func(uint64) (votesig.Config, error) { return cfg, nil }
	}
	return nil
}

// q3MirrorPeers lists the non-root holders of activation evidence: the installed assignment's other validators, then the archive replicas.
func q3MirrorPeers(active *shardnode.ActivePeers, replicas []libp2ppeer.ID) func() []libp2ppeer.ID {
	fixed := append([]libp2ppeer.ID(nil), replicas...)
	return func() []libp2ppeer.ID {
		return append(active.Peers(), fixed...)
	}
}

// q3MemberCeiling is the committee ceiling of the node's root runtime: a deployment that carries the B1 registry cannot import a committee
// above its 16 members.
func q3MemberCeiling(flags *shardNodeRunFlags) int {
	if flags.B1Profile != "" {
		return assignment.B1MaxValidators
	}
	return 0
}

// knownRoots names every root identity this node knows from authenticated committee data: the committee of every verified epoch from the
// anchor to the active one. A bootnode is not a root by being a bootnode (generated joiners list incumbent shard nodes there). The set is
// rebuilt only when the active epoch moves, so a lookup is a map read.
func knownRoots(anchor uint64, active func() uint64, trust func(context.Context, uint64) (*types.RootTrustBaseV1, error)) func(libp2ppeer.ID) bool {
	var mu sync.Mutex
	var builtAt uint64
	set := map[libp2ppeer.ID]struct{}{}
	return func(id libp2ppeer.ID) bool {
		mu.Lock()
		defer mu.Unlock()
		if top := active(); top != builtAt || len(set) == 0 {
			set = map[libp2ppeer.ID]struct{}{}
			for e := anchor; e <= max(top, anchor); e++ {
				tb, err := trust(context.Background(), e)
				if err != nil || tb == nil {
					continue
				}
				for _, n := range tb.RootNodes {
					if n == nil {
						continue
					}
					if pid, err := libp2ppeer.Decode(n.NodeID); err == nil {
						set[pid] = struct{}{}
					}
				}
			}
			builtAt = top
		}
		_, ok := set[id]
		return ok
	}
}

// shardQ3Follower is the shard node's activation follower. bootLocators are the configured bootnodes, which may mix roots and shard peers:
// only those isRoot authenticates are treated as roots, so an incumbent shard listed as a bootnode remains a mirror a non-active node asks.
func shardQ3Follower(rt q3shard.Q3Activator, anchor uint64, bootLocators []libp2ppeer.ID, mirrors func() []libp2ppeer.ID, nonActive func() bool,
	isRoot func(libp2ppeer.ID) bool, fetch func(context.Context, libp2ppeer.ID, uint64) (q3active.Bundle, error)) *q3shard.Q3Follower {
	return &q3shard.Q3Follower{Runtime: rt, AnchorEpoch: anchor, CurrentRoots: bootLocators, Mirrors: mirrors, NonActive: nonActive, IsRoot: isRoot, Fetch: fetch}
}

// openRecordCuts opens the durable store of verified root-record cuts and records next to the execution journal (nil without a journal).
// It is opened where the records feed is attached, after the restore checks, so that nothing is written before them. A store that cannot
// be opened is an error: the node does not silently fall back to the volatile cache.
func openRecordCuts(journal string) (recordsfeed.CutStore, error) {
	if journal == "" {
		return nil, nil
	}
	db, err := boltdb.New(journal + ".cuts")
	if err != nil {
		return nil, fmt.Errorf("opening the root-record store %s: %w", journal+".cuts", err)
	}
	return recordsfeed.KVCutStore{DB: db}, nil
}

// recordsPrefetch tells the pair's root-record source which origins a fetched suffix's verification will ask for (bft-core#1071): the
// cut of each entry's authorizing certificate is fetched ahead, several at a time, instead of one round trip per block while the entries
// are verified one by one. Nil without a records feed.
func recordsPrefetch(vc *engineapi.VerifierContext) func(context.Context, []shardnode.JournalFetchEntry) func() {
	if vc == nil {
		return nil
	}
	return func(ctx context.Context, entries []shardnode.JournalFetchEntry) func() {
		if vc.B1 == nil {
			return func() {}
		}
		source, ok := vc.B1.Records.(interface {
			Prefetch(context.Context, []recordsfeed.CutKey) func()
		})
		if !ok {
			return func() {}
		}
		keys := make([]recordsfeed.CutKey, 0, len(entries))
		for _, e := range entries {
			if key, ok := recordsfeed.KeyOfCertificate(e.AuthorizingUC); ok {
				keys = append(keys, key)
			}
		}
		return source.Prefetch(ctx, keys)
	}
}

// attachShardRecordsFeed is attachRecordsFeed with the shard node's durable store and its failure reporting.
func attachShardRecordsFeed(cfg *b1paired.Config, host recordsfeed.Libp2p, roots []libp2ppeer.AddrInfo, role *rootFreeRole, journal string, log *slog.Logger) error {
	cuts, err := openRecordCuts(journal)
	if err != nil {
		return err
	}
	monitorGenesisClock(cfg, log, time.Now)
	return attachRecordsFeed(cfg, host, roots, role, cuts, func(err error) {
		log.Error("root-record retention failed: this node no longer mirrors its full record history", "error", err)
	}, log)
}

// committedAnchor is the shard's verified committed block: the executor's finalized block. An error or an identity that is not a block
// hash is an error (never a conversion of an empty reference).
func committedAnchor(ctx context.Context, executor shardnode.Executor) ([32]byte, uint64, error) {
	f, ok := executor.(interface {
		Finalized(context.Context) (shardnode.BlockRef, error)
	})
	if !ok {
		return [32]byte{}, 0, errors.New("the executor reports no committed block")
	}
	ref, err := f.Finalized(ctx)
	if err != nil {
		return [32]byte{}, 0, err
	}
	if len(ref.Hash) != 32 {
		return [32]byte{}, 0, fmt.Errorf("the executor's committed block has a %d-byte hash", len(ref.Hash))
	}
	return [32]byte(ref.Hash), ref.Number, nil
}

// openShardUTBStore opens the shard node's store of finalized trust-base entries: rooted in the genesis entry, or, with --utb-pin-id, at the pinned
// entry. It returns a nil store without the UTB profile. Pin flags without --utb-genesis are refused: the genesis entry stays the deployment check.
func openShardUTBStore(flags *shardNodeRunFlags, trustBase *types.RootTrustBaseV1, log *slog.Logger) (*utbstore.Store, func(), error) {
	if flags.UTBGenesisFile == "" {
		if flags.UTBPin.set() {
			return nil, func() {}, errors.New("--utb-pin-* needs --utb-genesis and --utb-genesis-id: the genesis entry stays the deployment check")
		}
		return nil, func() {}, nil
	}
	startPin, err := flags.UTBPin.pin()
	if err != nil {
		return nil, nil, err
	}
	store, closeStore, err := openUTBEntryStoreAt(flags.baseFlags, flags.UTBGenesisFile, flags.UTBGenesisID, flags.UTBEntriesDBFile, shardUTBEntriesDBFileName, trustBase, startPin)
	if err != nil {
		return nil, nil, err
	}
	if startPin != nil {
		log.Warn("utb pin: the signed trust-base history starts from a pinned entry; the age of the pin is NOT checked (an entry carries no authenticated time): take a recent entry. "+
			"The pin does not shorten the certificate trust history or a root's start yet", "tip", store.Tip().Epoch, "pinnedEntry", flags.UTBPin.ID)
	}
	return store, closeStore, nil
}
