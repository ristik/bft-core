package cmd

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/evm/registry/rootgenesis"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/ainvaltin/httpsrv"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/spf13/cobra"
	"golang.org/x/sync/errgroup"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/observability"
	"github.com/unicitynetwork/bft-core/core/rootchain"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/frontiertransport"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/suffixfeed"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/rootrecords/feed"
	"github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-core/core/trustbase/profile"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-core/evm/pos/witness"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-core/monitoring"
)

const (
	rootDBFileName             = "rootchain.db"
	trustBaseDBFileName        = "trustbase.db"
	orchestrationDBFileName    = "orchestration.db"
	rootTrustHistoryDBFileName = "root-trust-history.db"
	rootUTBEntriesDBFileName   = "root-utb-entries.db"
	defaultNetworkTimeout      = 300 * time.Millisecond
)

type (
	rootNodeRunFlags struct {
		*baseFlags
		keyConfFlags
		trustBaseFlags
		shardConfFlags
		p2pFlags

		RootDBFile               string // path to Bolt storage file
		TrustBaseDBFile          string
		OrchestrationDBFile      string
		GenesisIdentitiesFile    string
		PosGenesisIdentitiesFile string
		PosDeploymentFile        string
		VRDeploymentFile         string
		PosEVMRPC                string
		VRMemberEVMKeys          string
		VRMemberAuthority        vrEVMAuthority
		VRShardRPC               string
		TrustHistoryDBFile       string
		UTBGenesisFile           string // the canonical genesis entry of the signed trust-base chain (utb-genesis); enables the UTB profile
		UTBGenesisID             string // its EntryID, the pin
		CheckpointPair           bool
		CheckpointStopReader     bool
		RetainedSigningStore     string
		SignerCustody            bool // a checkpoint-started home signs through its signer journal
		NoSigningSync            bool
		NoBoundarySync           bool
		UTBEntriesDBFile         string
		UTBProtocolConfigID      string // the pinned identity of the deployment's protocol tuple (pinnedProtocol)
		EvidenceJournalFile      string // the root vote evidence journal (S3); empty disables the observer
		EvidenceJournalBudget    uint64
		UTBCaptureUCResp         string // lane diagnostics: write each distinct version 2 certification response that carries entries here, before it is sent
		HandoffProfile           bool
		InstallHandoffEpoch      uint64
		InstallHandoffWait       time.Duration // how long an install waits for a root peer to serve an epoch this root does not hold itself (#1080)
		CommitteeWarmup          time.Duration // how long a member waits for its committee to be connected before its first round (#1082)
		// InProcessSwitch makes a running root switch into a committed Q3 activation in process (#1086)
		InProcessSwitch bool
		// RecordsPublicReads serves record reads (never cuts) of the records feed to any peer under recordsfeed.DefaultPublicLimits (#1048)
		RecordsPublicReads     bool
		CheckpointWitnessPeers []string
		// CheckpointSuffixSources are operator RPC URLs of roots of the same chain that serve the duty replay export: a checkpoint follower
		// reconstructs the rounds a peer's commit QC carried it over from these addresses, if any, and from the other roots (--checkpoint-suffix-source)
		CheckpointSuffixSources []string
		Q3Lane                  bool // the Q3 acceptance lane: a verified Q3 history, the install journal and the V3 handoff pipeline
		Q3JournalDBFile         string

		BlockRate uint32
		// TargetBlockInterval is this node's local, non-consensus target round length (--target-block-interval): it feeds only the
		// pacemaker's minRoundLen, never validity, voting or replay.
		TargetBlockInterval time.Duration
		// VRRecoveryAfter is the generation's T_ack (--vr-recovery-after): see consensus.Optional.VRAutoRecoveryAfter. 0 turns the automatic
		// exact recovery off; the operator's request works either way.
		VRRecoveryAfter  uint64
		MaxRequests      uint   // certification request channel capacity
		RPCServerAddress string // address on which http server is exposed with metrics endpoint
		UTBBundleAddress string // optional isolated read-only listener of the signed trust-base history (seed export)
		// OperatorAllowedSources lists the addresses and CIDR prefixes whose requests the operator endpoints answer (default loopback only)
		OperatorAllowedSources string
		// OperatorAllowedHosts are the host names, besides IP literals and localhost, the operator endpoints accept in a request's Host header
		OperatorAllowedHosts string
	}
)

func newRootNodeCmd(baseFlags *baseFlags) *cobra.Command {
	var cmd = &cobra.Command{
		Use:   "root-node",
		Short: "Tools to run a root node",
	}

	cmd.AddCommand(rootNodeInitCmd(baseFlags))
	cmd.AddCommand(rootNodeRunCmd(baseFlags), checkRetainedRootSigningCmd(baseFlags))
	cmd.AddCommand(rootCheckpointExportCmd())
	cmd.AddCommand(rootCheckpointImportCmd(baseFlags))
	cmd.AddCommand(rootSignerCustodyCmd(baseFlags))
	cmd.AddCommand(rootSigningFaultCmd(baseFlags))
	return cmd
}

func rootNodeInitCmd(baseFlags *baseFlags) *cobra.Command {
	// Currently root node init is the same as shard node init
	flags := &shardNodeInitFlags{baseFlags: baseFlags}

	var cmd = &cobra.Command{
		Use:   "init",
		Short: "Generate node keys and a public node info file",
		RunE: func(cmd *cobra.Command, args []string) error {
			return shardNodeInit(cmd.Context(), flags)
		},
	}

	flags.addKeyConfFlags(cmd, true)
	return cmd
}

func rootNodeRunCmd(baseFlags *baseFlags) *cobra.Command {
	flags := &rootNodeRunFlags{baseFlags: baseFlags}
	var signingSync, boundarySync bool
	var cmd = &cobra.Command{
		Use:   "run",
		Short: "Run a node",
		RunE: func(cmd *cobra.Command, args []string) error {
			// every configured target, the 450 ms default and an explicit 0 included, is checked at entry (VR design section 5.7)
			if err := consensus.ValidateTargetBlockInterval(flags.TargetBlockInterval, consensus.NewConsensusParams().LocalTimeout); err != nil {
				return fmt.Errorf("--target-block-interval: %w", err)
			}
			flags.NoSigningSync = !signingSync
			flags.NoBoundarySync = !boundarySync
			return rootNodeRun(cmd.Context(), flags)
		},
	}

	flags.addKeyConfFlags(cmd, false)
	flags.addTrustBaseFlags(cmd)
	flags.addShardConfFlags(cmd, true)
	flags.addP2PFlags(cmd)
	cmd.Flags().BoolVar(&signingSync, "signing-durability", true, "Sync root signing decisions individually before releasing signatures")
	cmd.Flags().BoolVar(&boundarySync, "boundary-durability", true, "Sync root boundary writes individually and sync observer files before acknowledging")

	cmd.Flags().UintVar(&flags.MaxRequests, "max-requests", 1000, "request buffer capacity")
	cmd.Flags().StringVar(&flags.RPCServerAddress, "rpc-server-address", "",
		`Specifies the TCP address for the RPC server to listen on, in the form "host:port". RPC server isn't initialised if address is empty.`)

	cmd.Flags().StringVar(&flags.OperatorAllowedSources, "operator-allowed-sources", defaultOperatorSources, operatorSourcesUsage)
	cmd.Flags().StringVar(&flags.OperatorAllowedHosts, "operator-allowed-hosts", "", operatorHostsUsage)

	cmd.Flags().StringVar(&flags.RootDBFile, "root-db", "",
		fmt.Sprintf("path to the root database (default: %s)", filepath.Join("$UBFT_HOME", rootDBFileName)))
	cmd.Flags().StringVar(&flags.TrustBaseDBFile, "trust-base-db", "",
		fmt.Sprintf("path to the trust base database (default: %s)", filepath.Join("$UBFT_HOME", trustBaseDBFileName)))
	cmd.Flags().StringVar(&flags.GenesisIdentitiesFile, "genesis-identities", "",
		"proof-of-authority genesis: JSON identity records of the genesis committee of the coupled EVM shard (`ubft genesis-identities generate`), recorded once as the incumbent baseline that the first coupled handoff's authorization names as K; a different set than the recorded one is refused")
	cmd.Flags().StringVar(&flags.PosGenesisIdentitiesFile, "pos-genesis-identities", "",
		"proof-of-stake: JSON identity records of the genesis committee as the custody genesis seeded them (`ubft pos-relayer genesis`), recorded once as the incumbent baseline K of the first coupled handoff; needs --pos-deployment, refused together with --genesis-identities")
	cmd.Flags().StringVar(&flags.PosDeploymentFile, "pos-deployment", "",
		"proof-of-stake: JSON pinning the custody deployment (networkWord, chainId, custody). Turns on the P85 control executor and the mandatory CloseLiability duty (profile 2 only); refused together with --genesis-identities")
	cmd.Flags().StringVar(&flags.VRDeploymentFile, "vr-deployment", "",
		"validator-registry generation (VT-14): the roots' VR deployment `ubft vr-genesis verify --out-root-deployment` wrote. Wires the VR-mode control executor (the Freeze v5 witness verifier, the VR-domain closure duty); the genesis EVM PDR must pin the same VR, and the genesis committee comes from --genesis-identities. Profile 3 only; refused together with --pos-deployment")
	cmd.Flags().StringVar(&flags.VRMemberEVMKeys, "vr-evm-keys", "", "VR mode: the keys.json of this node's EVM shard node: its EVM key signs the possession proof this node sends when an intent names it a successor member (VT-09). The root process then holds the EVM validator key too. vr-member.json in the home is a safety store: preserve it")
	cmd.Flags().StringVar(&flags.VRMemberAuthority.Socket, "vr-evm-authority-socket", "", "VR mode: the possession-proof socket of this node's EVM signing authority (`signing-authority run --pop-socket`), instead of --vr-evm-keys: the EVM key stays in the authority, which signs only the structured handoff proof and keeps its enrollment checks. With --vr-evm-authority-credential")
	cmd.Flags().StringVar(&flags.VRMemberAuthority.Credential, "vr-evm-authority-credential", "", "VR mode: the member's credential for --vr-evm-authority-socket (the authority's --pop-credential): it reaches the possession proof and nothing else")
	cmd.Flags().StringVar(&flags.VRShardRPC, "vr-shard-rpc", "", "VR mode: the local operator RPC (loopback http URL) of this node's paired EVM shard node: the root tells it the EVM validators of the derived handoff intent's successor, which it then serves as staged peers so a joiner's shard node can catch its EVM chain up (VT-09b). The root also asks it whether it can vote before it gives this node's possession proof or readiness as a successor member. If it does not answer, the note that a full shard node leaves beside --vr-evm-authority-socket decides; without either the root gives neither")
	cmd.Flags().StringVar(&flags.PosEVMRPC, "pos-evm-rpc", "",
		"proof-of-stake: JSON-RPC URL of the execution client that serves eth_getProof and custody's logs; required when the deployment pins an election (the root then builds the storage-proof witness of a primary candidate's Freeze). With it every root also builds the Retirement controls of the identities whose owner requested one (the request cursor and pending set persist in "+posRetirementStateFileName+")")
	cmd.Flags().StringVar(&flags.OrchestrationDBFile, "orchestration-db", "",
		fmt.Sprintf("path to the orchestration database (default: %s)", filepath.Join("$UBFT_HOME", orchestrationDBFileName)))
	cmd.Flags().BoolVar(&flags.HandoffProfile, "profile-3", false, "run the version-3 root handoff network profile (the execution rule with root-applied shard-configuration transitions; a store or peer of profile 2 is refused)")
	cmd.Flags().Uint64Var(&flags.InstallHandoffEpoch, "install-handoff-epoch", 0, "fetch and verify this successor epoch before starting profile-2 consensus. "+
		"One-time: once the epoch is installed the flag has no effect and can be removed")
	cmd.Flags().DurationVar(&flags.InstallHandoffWait, "install-handoff-wait", installWaitDefault, "with --install-handoff-epoch: how long to keep asking the root peers "+
		"for an epoch this root has not committed itself (a peer serves it once it has committed it); 0 asks once. "+
		"With trust-base entries signed after the final handoff, a voter of the installed epoch asks once and goes on in that epoch")
	cmd.Flags().DurationVar(&flags.CommitteeWarmup, "committee-warmup", committeeWarmupDefault, "how long a member of the installed root committee waits, "+
		"before its first round, for every other member to be connected (it dials them itself and keeps them connected; a member down costs at most this, once)")
	cmd.Flags().BoolVar(&flags.InProcessSwitch, "in-process-epoch-switch", true, "with --q3-lane: a running root switches into a committed activation inside its process instead of waiting for an install restart: "+
		"a member that stays or leaves (into Following) from its own committed evidence, a joiner, a follower or a member that lagged from an activation "+
		"a root peer serves, authenticated against its own history (false: every root installs across a restart)")
	cmd.Flags().BoolVar(&flags.RecordsPublicReads, "records-public-reads", true, "serve the retained source-log records (never the cuts) to any peer, under a bounded public budget: a root "+
		"that is not a member of this root's committees (one that catches up several epochs behind) completes its checkpoints' record prefixes from it (--profile-3)")
	cmd.Flags().StringSliceVar(&flags.CheckpointWitnessPeers, "checkpoint-witness-peer", nil,
		"additional transport peer IDs allowed to fetch root witnesses for checkpoint following; they also have a place of their own when they ask for the rounds they missed")
	cmd.Flags().StringSliceVar(&flags.CheckpointSuffixSources, "checkpoint-suffix-source", nil,
		"operator RPC URL of a root of the same chain (repeatable), rarely needed: a checkpoint-started root gets the rounds it missed from the other "+
			"roots over its peer connections, and asks these addresses before them")
	cmd.Flags().BoolVar(&flags.CheckpointPair, "checkpoint-pair", false, "the paired shard starts from a checkpoint and must report live eligibility for readiness")
	cmd.Flags().BoolVar(&flags.CheckpointStopReader, "checkpoint-stop-reader", false, "serve safe-stop evidence on a retained checkpoint pair with all signing held")
	cmd.Flags().StringVar(&flags.RetainedSigningStore, "retained-signing-store", "", "existing root signing-store identity; opens only its original, bound store")
	cmd.Flags().BoolVar(&flags.SignerCustody, "signer-custody", false, "checkpoint-started home: sign with the key in the home's key fence through "+
		"its signer journal (`root-node signer-custody`), only while every voting prerequisite holds; without it a checkpoint-started root follows and signs nothing")
	cmd.Flags().BoolVar(&flags.Q3Lane, "q3-lane", false, "run the Q3 acceptance lane: verified Q3 history, install journal and V3 handoffs (requires --profile-3)")
	cmd.Flags().StringVar(&flags.Q3JournalDBFile, "q3-journal-db", "",
		fmt.Sprintf("Q3 install journal database (default: %s)", filepath.Join("$UBFT_HOME", q3JournalDBFileName)))
	cmd.Flags().Bool("b1-registry", false, "has no effect")
	// the member ceiling decides which blocks are valid, so it follows from the EVM shard configuration of the chain and not from a setting (#1495)
	_ = cmd.Flags().MarkDeprecated("b1-registry", "it has no effect: the registry's member ceiling follows from the chain's EVM shard configuration")
	cmd.Flags().StringVar(&flags.UTBGenesisFile, "utb-genesis", "", "enable the signed trust-base entry (UTB) profile: the canonical genesis entry file (see: trust-base utb-genesis); requires --utb-genesis-id and profile 2")
	cmd.Flags().StringVar(&flags.UTBGenesisID, "utb-genesis-id", "", "the EntryID of the UTB genesis entry (0x-prefixed SHA-256): the pin the genesis file must match")
	cmd.Flags().StringVar(&flags.UTBProtocolConfigID, "utb-protocol-config-id", "", utbProtocolPinUsage)
	cmd.Flags().StringVar(&flags.UTBBundleAddress, "utb-bundle-address", "",
		"with --utb-genesis: serve the complete signed trust-base history (GET /api/v1/utb/bundle, nothing else) read-only on this separate listener, for `ubft seed export`. "+
			"The result is built once per trust-base tip and reused, with bounded concurrency; bind loopback or put a cache in front. Never the operator RPC address")
	cmd.Flags().StringVar(&flags.UTBCaptureUCResp, "utb-capture-ucresp", "", "lane diagnostics: directory to write each distinct version 2 certification response that carries entries to, before it is sent")
	_ = cmd.Flags().MarkHidden("utb-capture-ucresp")
	cmd.Flags().StringVar(&flags.UTBEntriesDBFile, "utb-entries-db", "",
		fmt.Sprintf("UTB finalized entries database (default: %s)", filepath.Join("$UBFT_HOME", rootUTBEntriesDBFileName)))
	cmd.Flags().StringVar(&flags.EvidenceJournalFile, "evidence-journal", "",
		"enable the root vote evidence observer (S3): the journal database file; it observes signed votes before the consensus filters and never affects consensus")
	cmd.Flags().Uint64Var(&flags.EvidenceJournalBudget, "evidence-journal-budget-bytes", rootevidence.DefaultBudget,
		"rolling single-vote budget in encoded bytes for --evidence-journal (zero selects the default), plus a separate pair reserve")
	cmd.Flags().StringVar(&flags.TrustHistoryDBFile, "trust-history-db", "",
		fmt.Sprintf("profile-2 trust history database (default: %s)", filepath.Join("$UBFT_HOME", rootTrustHistoryDBFileName)))

	cmd.Flags().Uint32Var(&flags.BlockRate, "block-rate", consensus.BlockRate, "block rate (consensus parameter)")
	cmd.Flags().DurationVar(&flags.TargetBlockInterval, "target-block-interval", consensus.DefaultTargetBlockInterval,
		"this node's local target root round length (not a consensus parameter): a round that would be faster waits for it, a slower round "+
			"gets nothing added; at least 100ms and below half the local timeout. Nodes may run different values; blocks, votes and proofs are "+
			"judged identically")
	cmd.Flags().Uint64Var(&flags.VRRecoveryAfter, "vr-recovery-after", consensus.DefaultVRRecoveryAfter,
		"VR mode: the generation's T_ack, in canonical root progress units (about root rounds). When the pending successor committee has not "+
			"acknowledged this long after its handoff, this root plans the exact recovery to the previous committee and endorses its committed "+
			"Prepare without an operator. Every root of a generation should use the same value. 0 turns the automation off (then only "+
			"`root handoff propose --vr-recovery` recovers, and a quorum with it off defeats unattended recovery). A policy value: never part of validity. "+
			"Trial values: 1200 (mainnet, 10 s EVM blocks), 240 (testnet, 1 s EVM blocks)")

	hideFlags(cmd, "block-rate", "q3-lane", "q3-journal-db")
	return cmd
}

// checkSingleCommittee refuses a root without the handoff profile that is given, or already holds, the trust base of an epoch after the first.
// It runs before any given trust base is stored: a refused start must not leave one behind that also refuses the corrected start.
func checkSingleCommittee(store *trustbase.TrustBaseStore, given []*types.RootTrustBaseV1, dbPath string) error {
	const firstEpoch = 1 // the store takes a later epoch only after the one before it
	_, err := store.GetByEpoch(firstEpoch + 1)
	if err == nil {
		return fmt.Errorf("%w: %s holds the trust base of epoch %d. If an earlier start only stored it and the committee never changed, "+
			"delete this file and start again with --trust-base naming only the trust base of epoch %d",
			consensus.ErrScheduledTrustBase, dbPath, firstEpoch+1, firstEpoch)
	}
	if !errors.Is(err, trustbase.ErrNotFound) {
		return fmt.Errorf("reading the stored trust bases: %w", err)
	}
	for _, tb := range given {
		if tb.Epoch > firstEpoch {
			return fmt.Errorf("%w: --trust-base names a trust base of epoch %d, give only the one of epoch %d; nothing was stored",
				consensus.ErrScheduledTrustBase, tb.Epoch, firstEpoch)
		}
	}
	return nil
}

func getBootStrapNodes(bootNodesStr []string) ([]peer.AddrInfo, error) {
	bootNodes := make([]peer.AddrInfo, len(bootNodesStr))
	for i, str := range bootNodesStr {
		addrInfo, err := peer.AddrInfoFromString(str)
		if err != nil {
			return nil, fmt.Errorf("invalid bootstrap node parameter: %w", err)
		}
		bootNodes[i] = *addrInfo
	}
	return bootNodes, nil
}

func rootNodeRun(ctx context.Context, flags *rootNodeRunFlags) (runErr error) {
	// the command checks the flag at entry (an explicit 0 is refused there); a zero value here only comes from a unit test that drives
	// this function directly without the command, and keeps the configured BlockRate/2
	if flags.TargetBlockInterval != 0 {
		if err := consensus.ValidateTargetBlockInterval(flags.TargetBlockInterval, consensus.NewConsensusParams().LocalTimeout); err != nil {
			return err
		}
	}
	operatorLog := slog.Default() // (a unit test drives this function with no base flags)
	if flags.baseFlags != nil {
		operatorLog = operatorLogger(flags.observe)
	}
	if flags.NoSigningSync {
		operatorLog.Warn("root signing durability is disabled: a crash can lead to double-signing",
			"flag", "--signing-durability=false")
	}
	if err := configureOperatorSources(operatorLog, flags.OperatorAllowedSources); err != nil {
		return err
	}
	if err := configureOperatorHosts(flags.OperatorAllowedHosts); err != nil {
		return err
	}
	var checkpointWitnessPeers []peer.ID
	for _, id := range flags.CheckpointWitnessPeers {
		p, err := peer.Decode(id)
		if err != nil {
			return fmt.Errorf("--checkpoint-witness-peer %q: %w", id, err)
		}
		checkpointWitnessPeers = append(checkpointWitnessPeers, p)
	}
	if flags.baseFlags != nil {
		if err := utbprofile.Check(utbprofile.Inputs{Role: utbprofile.Root, GenesisFile: flags.UTBGenesisFile, GenesisID: flags.UTBGenesisID,
			EntriesDB: flags.PathWithDefault(flags.UTBEntriesDBFile, rootUTBEntriesDBFileName), HandoffProfile: flags.HandoffProfile,
			LegacyDBs: []string{flags.PathWithDefault(flags.RootDBFile, rootDBFileName), flags.PathWithDefault(flags.TrustBaseDBFile, trustBaseDBFileName),
				flags.PathWithDefault(flags.OrchestrationDBFile, orchestrationDBFileName)}}); err != nil {
			return err
		}
	}
	var retainedID []byte
	if flags.RetainedSigningStore != "" {
		id, err := hex.DecodeString(flags.RetainedSigningStore)
		if err != nil || len(id) != 32 {
			return errors.New("retained signing-store identity must be 32 bytes of hex")
		}
		retainedID = id
	}
	if flags.CheckpointStopReader && (!flags.CheckpointPair || retainedID == nil || flags.SignerCustody ||
		flags.VRMemberEVMKeys != "" || !flags.VRMemberAuthority.empty()) {
		return errors.New("the checkpoint stop reader needs the retained root store and no signing authority or custody")
	}
	rootStore, err := storage.OpenRootBoltStorageWithDurability(flags.PathWithDefault(flags.RootDBFile, rootDBFileName),
		storage.RootDurability{BatchSigningWrites: flags.NoSigningSync, RetainedSigningID: retainedID})
	if err != nil {
		return err
	}
	defer func() { runErr = errors.Join(runErr, rootStore.Close()) }()
	// a store an older binary replayed into or started from a checkpoint never runs: there is no migration, the home is re-imported
	if err := rootStore.CheckReplayFormat(); err != nil {
		return fmt.Errorf("root store %s: %w", flags.PathWithDefault(flags.RootDBFile, rootDBFileName), err)
	}
	checkpointEntry, err := rootStore.CheckpointFollowerEntry()
	if err != nil {
		return err
	}
	if through, unfinished, err := rootStore.CheckpointImportPending(); err != nil {
		return err
	} else if unfinished {
		return fmt.Errorf("%w (through epoch %d)", storage.ErrCheckpointImportUnfinished, through)
	}
	checkpointFollower := checkpointEntry != ([32]byte{})
	var keyConf *KeyConf
	var suffixSources []consensus.SuffixSource
	if checkpointFollower {
		if !flags.HandoffProfile || !flags.Q3Lane || !flags.InProcessSwitch || flags.UTBGenesisFile == "" {
			return errors.New("checkpoint follower requires profile 3, Q3, in-process epoch switching and UTB genesis")
		}
		if !flags.SignerCustody && (flags.VRMemberEVMKeys != "" || flags.VRShardRPC != "" || !flags.VRMemberAuthority.empty()) {
			return consensus.ErrCheckpointSigningDisabled
		}
		if suffixSources, err = checkSuffixSources(flags.CheckpointSuffixSources); err != nil {
			return err
		}
		// with signer custody the consensus key is in the home's key fence, never in keys.json: either way only the transport key is read here
		keyConf, err = readTransportKeyConf(flags.PathWithDefault(flags.KeyConfFile, keyConfFileName))
	} else if flags.SignerCustody {
		return errors.New("--signer-custody is for a checkpoint-started root home")
	} else if signerjournal.IsCustodyHome(filepath.Dir(flags.PathWithDefault("", signerjournal.FileName))) {
		return errors.New("the home's consensus key is in signer custody: it signs only as a checkpoint-started root with --signer-custody")
	} else {
		keyConf, err = flags.loadKeyConf(flags.baseFlags, false)
	}
	if err != nil {
		return err
	}
	if checkpointFollower && flags.SignerCustody {
		// #1611: a custody home signs only through the root store its admission bound it to. Another store -- another home's import of the same
		// checkpoint -- holds another conflict record, so it is refused before that record is read or the journal opened, as is a home that
		// records no finished binding.
		if err := requireCustodyStore(filepath.Dir(flags.PathWithDefault("", signerjournal.FileName)), rootStore,
			flags.PathWithDefault(flags.RootDBFile, rootDBFileName)); err != nil {
			return fmt.Errorf("signer custody: %w", err)
		}
		if err := requireRegistryChain(rootStore); err != nil {
			return err
		}
	}

	nodeID, err := keyConf.NodeID()
	if err != nil {
		return fmt.Errorf("failed to calculate nodeID: %w", err)
	}
	log := flags.observe.Logger().With(logger.NodeID(nodeID))
	obs := observability.WithLogger(flags.observe, log)

	// #1611: the durable record of this root's confirmed signing conflicts is read before anything that can sign exists. It is the file beside the
	// root store's signing database, which names it, so the record follows the signing state. Every signature of this process passes the same gate:
	// the record and the start's temporary holds. The restricted status serves that gate from here until the full RPC server takes the address, so
	// every hold of the start is visible to the operator.
	if retainedID != nil {
		if err := checkRetainedFaultBinding(rootStore); err != nil {
			return err
		}
	}
	signingFaults, err := openSigningFaultLog(storage.SigningFaultsPath(flags.PathWithDefault(flags.RootDBFile, rootDBFileName)), rootStore)
	if err != nil {
		return err
	}
	if flags.CheckpointPair && retainedID == nil {
		if err := signingFaults.initializeCheckpointFaults(); err != nil {
			return err
		}
	}
	gate := newSigningGate(signingFaults)
	gate.log = log
	if flags.CheckpointStopReader {
		gate.Hold("checkpoint-stop-reader", "the retired checkpoint pair serves evidence with signing disabled")
	}
	stopFencedStatus := serveFencedStatus(log, flags.RPCServerAddress, gate)
	defer stopFencedStatus()
	if err := gate.awaitNoFault(ctx, log, ""); err != nil {
		return err
	}
	// nothing is signed before the retained state has been read (checkRetainedAtStart, once the manager exists), and a start asked to install signs
	// nothing before the installer has decided whether a peer comparison is needed
	gate.Hold(holdRetainedState, "this root's retained signing state has not been read yet")
	armInstallHold(gate, flags.InstallHandoffEpoch)

	host, err := createHost(ctx, keyConf, flags, obs)
	if err != nil {
		return fmt.Errorf("creating host: %w", err)
	}
	libp2pPartitionNet, err := network.NewLibP2PRootChainNetwork(host, flags.MaxRequests, defaultNetworkTimeout, obs)
	if err != nil {
		return fmt.Errorf("partition network initialization failed: %w", err)
	}
	// the ingress forwarder stops with the node, releasing whatever is still queued
	defer libp2pPartitionNet.Close()
	// a build without the q4shim tag returns the network itself
	partitionNet, stopShardGate, err := wrapPartitionNet(ctx, libp2pPartitionNet, host.ID(), log)
	if err != nil {
		return err
	}
	defer stopShardGate()

	trustBases, err := flags.loadTrustBases(flags.baseFlags)
	if err != nil {
		return err
	}

	trustBaseDB, err := flags.initDBWithBatch(flags.TrustBaseDBFile, trustBaseDBFileName, flags.NoBoundarySync)
	if err != nil {
		return err
	}
	if closer, ok := trustBaseDB.(io.Closer); ok {
		defer func() { runErr = errors.Join(runErr, closer.Close()) }()
	}
	trustBaseStore, err := trustbase.NewTrustBaseStore(trustBaseDB, log)
	if err != nil {
		return err
	}

	if !flags.HandoffProfile {
		if err := checkSingleCommittee(trustBaseStore, trustBases, flags.PathWithDefault(flags.TrustBaseDBFile, trustBaseDBFileName)); err != nil {
			return err
		}
	}
	for _, trustBase := range trustBases {
		if err := trustBaseStore.Store(trustBase); err != nil {
			if !errors.Is(err, trustbase.ErrAlreadyExists) {
				return fmt.Errorf("failed to store trust base: %w", err)
			}
			log.Warn(fmt.Sprintf("trust base already exists for epoch %d, not overwriting it", trustBase.Epoch))
		}
	}

	trustBase, err := trustBaseStore.LoadFirst()
	if err != nil {
		return err
	}

	orchestrationStorePath := flags.PathWithDefault(flags.OrchestrationDBFile, orchestrationDBFileName)
	var orchestrationOptions []partitions.StoreOption
	if flags.NoBoundarySync {
		orchestrationOptions = append(orchestrationOptions, partitions.WithBatchedWrites())
	}
	orchestration, err := partitions.NewOrchestration(trustBase.GetNetworkID(), orchestrationStorePath, log, orchestrationOptions...)
	if err != nil {
		return fmt.Errorf("creating orchestration: %w", err)
	}
	defer func() { runErr = errors.Join(runErr, orchestration.Close()) }()

	shardConfs, err := flags.loadShardConfs(flags.baseFlags)
	if err != nil {
		return fmt.Errorf("failed to load shard confs: %w", err)
	}
	if flags.Q3Lane && !flags.HandoffProfile {
		return errors.New("q3-lane requires profile 3")
	}
	protocol, err := pinnedProtocol(trustBase, flags.UTBGenesisFile != "", flags.Q3Lane, flags.UTBProtocolConfigID)
	if err != nil {
		return err
	}
	if err := checkGenesisQualityProfile(protocol, shardConfs...); err != nil {
		return err
	}
	if protocol.GovernedGenesis() {
		orchestration.EnableGovernedGenesis()
	}
	if protocol.Derived() {
		for _, conf := range shardConfs {
			if err := storage.ValidatePrepareFreezeCadence(conf); err != nil {
				return err
			}
		}
	}
	if err := loadShardConfs(orchestration, flags.HandoffProfile, shardConfs); err != nil {
		return err
	}
	if flags.PosGenesisIdentitiesFile != "" && (flags.PosDeploymentFile == "" || flags.GenesisIdentitiesFile != "") {
		return fmt.Errorf("%w: --pos-genesis-identities needs --pos-deployment and excludes --genesis-identities", ErrPosDeployment)
	}
	file := cmpOr(flags.GenesisIdentitiesFile, flags.PosGenesisIdentitiesFile)
	if err := seedGenesisIdentities(orchestration, trustBase, shardConfs, file); err != nil {
		return fmt.Errorf("recording the genesis committee identities: %w", err)
	}

	var signer abcrypto.Signer
	if !checkpointFollower {
		signer, err = keyConf.Signer()
		if err != nil {
			return err
		}
		// every component that holds the consensus key -- the manager and its handoff, PoS and frontier paths, the VR coordinator and member --
		// holds it behind the gate (#1611)
		signer = gate.signer(signer)
	}

	libp2pNet, err := network.NewLibP2RootConsensusNetwork(host, flags.MaxRequests, defaultNetworkTimeout, obs)
	if err != nil {
		return fmt.Errorf("failed initiate root network, %w", err)
	}
	// a build without the q4shim tag returns the network itself
	rootNet, stopShim, err := wrapRootNet(ctx, libp2pNet, host.ID(), signer, trustBaseStore.SigningConfig, log)
	if err != nil {
		return err
	}
	defer stopShim()

	consensusParams := consensus.NewConsensusParams()
	consensusParams.BlockRate = time.Duration(flags.BlockRate) * time.Millisecond
	var options []consensus.Option
	if flags.TargetBlockInterval != 0 {
		options = append(options, consensus.WithTargetBlockInterval(flags.TargetBlockInterval))
	}
	if !checkpointFollower || flags.SignerCustody {
		// a qualified checkpoint voter takes part in automatic exact recovery; its signatures pass the voting gate like every other
		options = append(options, consensus.WithVRAutoRecovery(flags.VRRecoveryAfter))
	}
	if protocol.Derived() && flags.PosDeploymentFile != "" {
		return fmt.Errorf("%w: a network with successor derivation requires --vr-deployment for standing consent; standalone --pos-deployment is unsupported", ErrPosDeployment)
	}
	if !protocol.Derived() && flags.VRDeploymentFile != "" {
		// the binaries of the older revisions order a registry handoff in three blocks, this one in one block: the two would split the network
		return fmt.Errorf("%w: a validator registry requires protocol revision %d, this network is of revision %d", ErrVRGenesis, requiredRevision, protocol.Revision)
	}
	if flags.UTBGenesisFile != "" { // the first voting epoch is a UTB epoch whether or not a verified Q3 history later takes over the answers
		trustBaseStore.EnableUTBProfile()
	}
	var q3rt *q3active.Runtime
	if flags.Q3Lane {
		journalDB, openErr := flags.initDBWithBatch(flags.Q3JournalDBFile, q3JournalDBFileName, flags.NoBoundarySync)
		if openErr != nil {
			return openErr
		}
		if closer, ok := journalDB.(io.Closer); ok {
			defer func() { runErr = errors.Join(runErr, closer.Close()) }()
		}
		if q3rt, err = newRootQ3Runtime(journalDB, trustBase, protocol); err != nil {
			return err
		}
		// the first trust base is the pinned genesis the verified history is rooted in; the store accepts a V3 epoch's projection only
		// for a configuration that history holds
		if err = trustBaseStore.BindSigningAuthority(q3rt); err != nil {
			return fmt.Errorf("q3 runtime: %w", err)
		}
		options = append(options, consensus.WithQ3(q3rt))
	}
	// every signature the manager releases passes the gate first: a vote, a timeout (a retransmitted one included), a proposal, a custody vote or
	// readiness (#1611). The fence is the durable record itself and the start's holds, so nothing a later bundle, switch or restart brings can walk
	// past a conflict that is already recorded.
	options = append(options, consensus.WithSigningRefusal(gate.Refusal))
	// #1086: the switch's evidence source and its after-install derivations are wired once the manager exists (below)
	var epochSwitch *consensus.Q3EpochSwitch
	if q3rt != nil && flags.InProcessSwitch {
		epochSwitch = &consensus.Q3EpochSwitch{Runtime: q3rt}
		options = append(options, consensus.WithEpochSwitch(epochSwitch))
	}
	if flags.HandoffProfile {
		consensusParams.NetworkProfileVersion = storage.ProfileHandoff
		rootHistoryDB, openErr := flags.initDBWithBatch(flags.TrustHistoryDBFile, rootTrustHistoryDBFileName, flags.NoBoundarySync)
		if openErr != nil {
			return openErr
		}
		if closer, ok := rootHistoryDB.(io.Closer); ok {
			defer func() { runErr = errors.Join(runErr, closer.Close()) }()
		}
		anchorHash, hashErr := trustBase.Hash(crypto.SHA256)
		if hashErr != nil {
			return hashErr
		}
		identity := sha256.Sum256(append([]byte("unicity/root-profile-3/history/1"), anchorHash...))
		history, openErr := trusthistorystore.Open(ctx, rootHistoryDB, trustBase, identity, trustactivation.Verifier{Signing: trustBaseStore.SigningConfig})
		if openErr != nil {
			return fmt.Errorf("opening root profile-2 history: %w", openErr)
		}
		options = append(options, consensus.WithRecoveryProfile2(history))
	}

	var utbEntries *utbstore.Store
	var trustBaseServer *gettrustbase.Server
	if flags.UTBGenesisFile != "" {
		store, closeStore, utbErr := flags.openUTBStore(trustBase)
		if utbErr != nil {
			return utbErr
		}
		defer func() { runErr = errors.Join(runErr, closeStore()) }()
		utbEntries = store
		options = append(options, consensus.WithUTBStore(store))
		// peers catch up from the same finalized store over the dedicated GetTrustBase stream, apart from the consensus queues
		var srvErr error
		trustBaseServer, srvErr = gettrustbase.NewServer(store, gettrustbase.Config{})
		if srvErr != nil {
			return fmt.Errorf("UTB GetTrustBase server: %w", srvErr)
		}
		trustBaseServer.Register(host)
	}

	// The root serves the automatic bootstrap-freshness protocol (F6f, #350) in default
	// startup. A trust base outside its fixed profile cannot serve it: say so and run
	// without, so replacement shard validators stay unready rather than the root failing.
	frontierServing := false
	frontierMode := weightvalidation.ModeUnit
	if q3rt != nil {
		frontierMode, err = q3rt.Mode(trustBase.GetEpoch())
		if err != nil {
			return fmt.Errorf("frontier validation mode of epoch %d: %w", trustBase.GetEpoch(), err)
		}
	}
	if checkpointFollower && flags.SignerCustody {
		log.Info("checkpoint follower with signer custody: it signs only through the checkpoint-voting gate", "entryId", hex.EncodeToString(checkpointEntry[:]))
	} else if checkpointFollower {
		log.Info("signing disabled for checkpoint follower", "entryId", hex.EncodeToString(checkpointEntry[:]))
	} else if profileErr := consensus.ValidateFrontierProfileMode(trustBase, frontierMode); profileErr != nil {
		log.Warn("root frontier service disabled: the trust base is outside the bootstrap-freshness profile", "error", profileErr)
	} else if signerErr := consensus.ValidateFrontierSigner(trustBase, nodeID.String(), signer); signerErr != nil {
		// A root that joined at a successor epoch is not in the first trust base the service is pinned to.
		log.Warn("root frontier service disabled: this root cannot sign under the pinned trust base", "error", signerErr)
	} else {
		frontierServing = true
		samplerCfg := consensus.DefaultFrontierSamplerConfig(trustBase)
		samplerCfg.Mode = frontierMode
		// the QCs the sampler accepts as covering evidence are of this epoch's wire form (a UTB deployment's first epoch is already scheme 2)
		if samplerCfg.Signing, err = trustBaseStore.SigningConfig(trustBase.GetEpoch()); err != nil {
			return fmt.Errorf("frontier sampler signing configuration of epoch %d: %w", trustBase.GetEpoch(), err)
		}
		options = append(options, consensus.WithFrontierSampler(samplerCfg), consensus.WithFrontierSigning())
	}

	if flags.HandoffProfile || flags.PosDeploymentFile != "" || flags.VRDeploymentFile != "" {
		// the witnesses of a block's controls, and the successor body and candidate a handoff's H needs (bft-core#1381), are fetched by hash
		// from the other root nodes before the block is executed: every profile-3 deployment admits assignment Freezes
		fetcher := poswitness.NewFetcher(poswitness.FromLibp2p(host))
		options = append(options, consensus.WithWitnessFetcher(fetcher.Fetch))
	}
	var observer *rootevidence.Observer
	if flags.EvidenceJournalFile != "" {
		journal, dbErr := rootevidence.OpenRollingJournal(flags.EvidenceJournalFile, flags.EvidenceJournalBudget, log)
		if dbErr != nil {
			log.Error("root vote evidence unavailable", "path", flags.EvidenceJournalFile, "error", dbErr)
		} else {
			defer journal.Close()
			observer = rootevidence.NewObserver(journal, trustBaseStore, log, 0).WithCertificates(rootStore)
			options = append(options, consensus.WithEvidenceObserver(observer))
		}
	}
	genesisPins := storage.GenesisPins{}
	if consensusParams.NetworkProfileVersion == storage.ProfileHandoff {
		genesisPins.Registry, err = rootgenesis.GenesisVR(orchestration)
		if err != nil {
			return err
		}
	}
	bridge, err := rootgenesis.GenesisBridgeReceipts(orchestration)
	if err != nil {
		return err
	}
	if bridge != nil {
		activation := bridge.Activation()
		genesisPins.Bridge = &activation
	}
	if checkpointFollower && flags.SignerCustody {
		if flags.UTBGenesisID == "" {
			return errors.New("--signer-custody needs --utb-genesis-id: the generation the journal is bound to")
		}
		journal, custodyErr := openSignerCustody(flags.baseFlags, flags.KeyConfFile, keyConf, trustBase.GetNetworkID(),
			flags.UTBGenesisID, flags.NoSigningSync)
		if custodyErr != nil {
			return fmt.Errorf("signer custody: %w", custodyErr)
		}
		defer func() { runErr = errors.Join(runErr, journal.Close()) }()
		// The duties prerequisite is the manager's own reconstruction (CheckpointDuties) at the exact committed head: voting stays closed until
		// every observer duty is reconstructed there.
		options = append(options, consensus.WithCheckpointCustody(consensus.CheckpointCustody{Journal: journal}))
	}
	cm, err := consensus.NewConsensusManager(
		host.ID(),
		trustBaseStore,
		orchestration,
		rootNet,
		signer,
		rootStore,
		obs,
		genesisPins,
		append(options, consensus.WithConsensusParams(*consensusParams))...,
	)
	if err != nil {
		return fmt.Errorf("failed initiate distributed consensus manager: %w", err)
	}
	var voteConflicts func() uint64
	var voteCoverage func() rootevidence.Coverage
	if observer != nil {
		observer.WithRound(cm.CurrentRound)
		registerRootEvidenceMonitoring(monitoring.New(flags.observe.PrometheusRegisterer()), observer)
		voteConflicts = func() uint64 { return observer.Stats().Conflicts }
		voteCoverage = observer.Coverage
		evidenceCtx, stopEvidence := context.WithCancel(ctx)
		evidenceDone := make(chan struct{})
		statsDone := make(chan struct{})
		go func() {
			defer close(evidenceDone)
			observer.Run(evidenceCtx)
		}()
		defer func() {
			stopEvidence()
			<-evidenceDone
			<-statsDone
		}()
		go func() {
			defer close(statsDone)
			observer.LogStats(evidenceCtx, 15*time.Second)
		}()
	}
	if cm.SafetyModule() != nil {
		// the start's own read of the retained signing state (#1611), whatever this process was started to do: a contradiction is recorded and
		// waits for the operator; a state that cannot be read yet keeps the hold while the start goes on and the read is retried
		if err = checkRetainedAtStart(ctx, log, q3installTarget{cm: cm}, gate); err != nil {
			return err
		}
	} else {
		gate.Release(holdRetainedState) // a root without a signing history signs nothing to hold
	}
	if checkpointFollower {
		cm.SetSuffixSources(suffixSources...)
		// The duties the boundary's state proves (PR 2): reconstructed, backfilling or missing per observer, at the start position.
		log.Info("checkpoint follower duties", "summary", cm.CheckpointDuties().Summary(), "report", cm.CheckpointDuties())
	}
	rootPeers := registerRootMonitoring(ctx, flags, log, host, cm, rootStore)
	// received proposals are admitted from, and prioritized for, the roots the manager names (#1113); the manager sets this itself on an
	// unwrapped network, a wrapped one (q4shim) is set here
	libp2pNet.SetRootConsensusGate(cm)
	if flags.PosDeploymentFile != "" {
		if !flags.HandoffProfile {
			return fmt.Errorf("%w: --pos-deployment needs --profile-3", ErrPosDeployment)
		}
		if err = enablePosClosure(ctx, cm, orchestration, trustBaseStore, trustBase, shardConfs, flags.PosDeploymentFile, flags.GenesisIdentitiesFile != "", flags.PosEVMRPC,
			flags.PathWithDefault("", posRetirementStateFileName)); err != nil {
			return err
		}
	}
	if flags.VRDeploymentFile != "" {
		if !flags.HandoffProfile || flags.PosDeploymentFile != "" || flags.GenesisIdentitiesFile == "" {
			return fmt.Errorf("%w: --vr-deployment needs --profile-3 and --genesis-identities, and excludes --pos-deployment", ErrVRGenesis)
		}
		if err = enableVRServices(cm, orchestration, trustBaseStore, trustBase, shardConfs, flags.VRDeploymentFile, protocol.StandingConsent(), flags.PosEVMRPC); err != nil {
			return err
		}
	}
	if flags.HandoffProfile {
		// every profile-3 root serves what the others fetch by hash: control witnesses and a handoff's successor body and candidate (#1381)
		stopWitnesses := serveWitnesses(host, cm, checkpointWitnessPeers...)
		defer stopWitnesses()
		feed, err := suffixfeed.NewServer(cm.CheckpointObservations, rootsAnd(cm, checkpointWitnessPeers), obs)
		if err != nil {
			return err
		}
		host.RegisterProtocolHandler(suffixfeed.ProtocolID, feed.Handler)
		defer host.RemoveProtocolHandler(suffixfeed.ProtocolID)
	}
	// VT-05b: the VR handoff root side of a VR-mode root (observer, intent, the staged protocol, the leader path), after its VR services
	// a root with signer custody signs its handoff statements only through the custody's typed operations (the coordinator sets them)
	var boundaryWrites *vrschedule.DeferredBoundaryWrites
	if flags.NoBoundarySync {
		boundaryWrites = new(vrschedule.DeferredBoundaryWrites)
	}
	memberWrites := boundaryWrites.MemberWrites(!flags.NoSigningSync)
	vrContext, stopVR := context.WithCancel(ctx)
	flags.VRMemberAuthority.CheckpointPair = flags.CheckpointPair
	vrCoordinator, err := enableVRHandoffInVRMode(vrContext, cm, shardConfs, flags.PosEVMRPC,
		flags.PathWithDefault("", ""), flags.VRMemberEVMKeys, flags.VRShardRPC, signer, host, boundaryWrites, memberWrites, flags.VRMemberAuthority)
	defer func() {
		stopVR()
		vrCoordinator.Close()
		runErr = errors.Join(runErr, boundaryWrites.Close())
	}()
	if err != nil {
		return err
	}
	if checkpointFollower && flags.PosEVMRPC != "" {
		installVRCustodyProver(cm, flags.PosEVMRPC, log)
	}
	vrHandoffOn := vrCoordinator != nil
	if (flags.VRMemberEVMKeys != "" || flags.VRShardRPC != "" || !flags.VRMemberAuthority.empty()) && !vrHandoffOn {
		return fmt.Errorf("%w: --vr-evm-keys, --vr-evm-authority-socket and --vr-shard-rpc need a VR-mode root (--vr-deployment, --pos-evm-rpc): the flag would be ignored", ErrVRHandoffCmd)
	}
	if flags.HandoffProfile {
		// The record fetcher is installed and the bootstrap peers are dialled before the Q3 recovery: an installation interrupted before
		// its checkpoint's P85 record-log prefix was retained completes in that recovery, which fetches the prefix from the other roots and
		// verifies it against the checkpoint (#1028). Without the fetcher every restart of such a root failed in the recovery.
		fetcher, fetchErr := newRootRecordFetcher(host, cm, trustBaseStore, flags.BootstrapAddresses, shardConfs)
		if fetchErr != nil {
			return fetchErr
		}
		cm.SetRecordFetcher(fetcher)
		if checkpointFollower {
			cm.SetCheckpointActivationPeers(fetcher.bootstrap)
			// the rounds a jump passes over are reconstructed from the first root that can prove them
			cm.SetSuffixPeers(func() []consensus.SuffixSource {
				return suffixfeed.Sources(host, fetcher.roots(), fetcher.committees())
			})
		}
	}
	if err = checkVRHandoffWired(cm.VRServices(), vrHandoffOn); err != nil {
		return err
	}
	if err = checkVRRejectionWired(cm.VRServices(), cm.RejectionProposer()); err != nil {
		return err
	}
	if err = host.BootstrapConnect(ctx, log); err != nil {
		return err
	}
	if q3rt != nil {
		// #1611: recovery can finish a pending installation, which replaces the anchor and the signing marks this root's retained state is read
		// from; it waits until that read has settled, whatever a peer says
		if err = settledBeforeRecovery(ctx, log, gate, cm.SigningKey(), func() error {
			return attachRootQ3(ctx, q3rt, cm, flags.PathWithDefault(flags.Q3JournalDBFile, q3JournalDBFileName))
		}); err != nil {
			return err
		}
		if checkpointFollower && (q3rt.ActiveEpoch() < 2 || q3rt.ActiveEpoch() != cm.InstalledRootEpoch()) {
			return errors.New("checkpoint follower has no completed activation")
		}
		server, srvErr := q3delivery.NewServer(q3BundleProvider{cm: cm, rt: q3rt})
		if srvErr != nil {
			return srvErr
		}
		server.WithLogger(log).Register(host)
	}
	if frontierServing {
		stopFrontier, serveErr := serveRootFrontier(ctx, log, host, cm, shardConfs)
		if serveErr != nil {
			return serveErr
		}
		defer stopFrontier()
	}
	if flags.HandoffProfile {
		stopRecords, recErr := serveRootRecords(log, host, cm, shardConfs, flags.RecordsPublicReads)
		if recErr != nil {
			return recErr
		}
		defer stopRecords()
	}
	if flags.HandoffProfile {
		server, err := handoffdelivery.NewServer(cm)
		if err != nil {
			return err
		}
		server.Register(host)
	}
	if flags.InstallHandoffEpoch != 0 {
		if !flags.HandoffProfile || flags.InstallHandoffEpoch < 2 {
			return fmt.Errorf("install-handoff-epoch requires profile 2 and epoch >= 2")
		}
		installed := cm.InstalledRootEpoch()
		verified := installed // without a Q3 history the store's own epoch is the only record
		if q3rt != nil {
			verified = q3rt.ActiveEpoch()
		}
		if err := checkInstallFulfilled(log, flags.InstallHandoffEpoch, installed, verified); err != nil {
			return err
		}
		peers, err := getBootStrapNodes(flags.BootstrapAddresses)
		if err != nil {
			return err
		}
		retry := defaultInstallRetry(flags.InstallHandoffWait)
		if q3rt != nil {
			if err := installQ3Epochs(ctx, log, host, peers, q3rt, cm, flags.InstallHandoffEpoch, retry, flags.InProcessSwitch, gate); err != nil {
				return err
			}
		}
		for epoch := cm.InstalledRootEpoch() + 1; q3rt == nil && epoch <= flags.InstallHandoffEpoch; epoch++ {
			// nothing is installed while a conflict is confirmed or recorded, or before the retained state is read (#1611)
			if err := gate.awaitSettled(ctx, log, cm.SigningKey()); err != nil {
				return err
			}
			bundle, fetchErr := awaitFromRootPeers(ctx, retry, peers, func(ctx context.Context, id peer.ID) (handoffdelivery.Bundle, error) {
				return handoffdelivery.Request(ctx, host, id, epoch)
			}, cm.CheckEpochBundle, installWaitLogger(log, "handoff bundle", epoch))
			if fetchErr != nil {
				return fmt.Errorf("no root peer served verified handoff epoch %d: %w", epoch, fetchErr)
			}
			if _, installErr := cm.InstallEpochBundle(bundle); installErr != nil {
				return fmt.Errorf("install handoff epoch %d: %w", epoch, installErr)
			}
		}
		if q3rt == nil {
			// the legacy (non-Q3) installation has no peer comparison (#1611 scope): its provisional hold ends with the installation
			gate.Release(holdResume)
		}
	}

	if q3rt != nil {
		// after the activations this process installed: a root that installs epoch 2 at this very start holds its first activation only now
		if err = selectRootQ3RequestHistory(q3rt, cm, orchestration, uint64(trustBase.GetNetworkID())); err != nil {
			return err
		}
	}

	// #1082: after the activations this process installed and before its first round in the installed epoch, a member keeps the rest of
	// the committee connected (it dials them itself, so a member that cannot be dialled is reached too) and waits a bounded warm-up for it
	var committee *rootCommittee
	if installed, tbErr := trustBaseStore.GetByEpoch(cm.InstalledRootEpoch()); tbErr == nil && installed != nil {
		committee = keepRootCommittee(ctx, log, host, installed, flags.CommitteeWarmup)
	} else {
		log.Warn("no installed root trust to keep the committee of", "epoch", cm.InstalledRootEpoch(), "error", tbErr)
	}
	if epochSwitch != nil {
		// #1086: the switch installs from this root's own evidence only (the journal's staged bundle, else its committed checkpoint), then
		// re-derives what this start derived from the installed epoch: the request history, and the committee kept connected
		epochSwitch.Bundle = q3BundleProvider{cm: cm, rt: q3rt}.Q3Bundle
		// #1611: an activation is compared with this root's retained signing state before it is staged, so the switch cannot install one that
		// contradicts it, and a conflict it finds is durable before the switch retries
		epochSwitch.Check = func(b q3active.Bundle) error {
			return refuseContradictingActivation(q3installTarget{cm: cm}, gate, b)
		}
		// PR 2: a root that does not hold the commit itself (a joiner, a follower, a member that lagged) asks a root peer for the bundle, as
		// its install restart does; the manager authenticates it against this root's own history before anything is staged
		epochSwitch.Fetch = q3delivery.NewFetcher(host, log)
		networkID := uint64(trustBase.GetNetworkID())
		epochSwitch.After = func(ctx context.Context, epoch uint64) error {
			if err := selectRootQ3RequestHistory(q3rt, cm, orchestration, networkID); err != nil {
				return err
			}
			if committee != nil {
				installed, err := trustBaseStore.GetByEpoch(epoch)
				if err != nil {
					return err
				}
				committee.follow(ctx, log, installed)
			}
			return nil
		}
		if committee != nil {
			// #1086 PR 2 (#1082): a joiner keeps the successor's committee connected from its staged candidate on, before the commit, so that
			// the successor's first messages reach it and its own reach the others when it switches; behind NAT, only its own dials do
			go committee.keepStaged(ctx, log, cm)
		}
	}

	validators := rootchain.NewShardValidators(cm.ShardValidators)
	go validators.Follow(ctx)
	libp2pPartitionNet.SetShardValidators(validators.Known)

	node, err := rootchain.New(
		host,
		partitionNet,
		cm,
		obs,
	)
	if err != nil {
		return fmt.Errorf("failed initiate root node: %w", err)
	}
	defer serveRootQualityDelivery(host, node, cm, shardConfs)()
	if utbEntries != nil { // the UTB profile answers on the version 2 certificate protocol with the finalized signed entries
		offers := rootchain.NewStoreOffers(utbEntries)
		if flags.UTBCaptureUCResp != "" {
			tap, tapErr := rootchain.NewResponseCapture(flags.UTBCaptureUCResp)
			if tapErr != nil {
				return tapErr
			}
			offers.SetTap(tap)
			qualityTap, tapErr := rootchain.NewQualityResponseCapture(flags.UTBCaptureUCResp)
			if tapErr != nil {
				return tapErr
			}
			offers.SetQualityTap(qualityTap)
		}
		node.SetEntryOffers(offers)
	}

	// the start is done holding: the full RPC server takes the address over from the restricted status, and reports the same gate (q3/status)
	stopFencedStatus()
	g, ctx := errgroup.WithContext(ctx)

	if cm.SafetyModule() != nil {
		g.Go(func() error {
			return scrubSigningHistory(ctx, log, q3installTarget{cm: cm}, gate, rootStore.ScrubSigningDecisions, 250*time.Millisecond)
		})
	}
	g.Go(func() error { return node.Run(ctx) })

	g.Go(func() error {
		if flags.RPCServerAddress == "" {
			return nil // do not kill the group!
		}
		warnIfRPCExposed(log, "root", flags.RPCServerAddress)

		mux := http.NewServeMux()
		registerRootLaneDebug(mux, flags.RPCServerAddress, cm.CurrentRound)
		if pr := flags.observe.PrometheusRegisterer(); pr != nil {
			mux.Handle("/api/v1/metrics", promhttp.HandlerFor(pr.(prometheus.Gatherer), promhttp.HandlerOpts{MaxRequestsInFlight: 1}))
		}
		if !flags.CheckpointStopReader {
			mux.HandleFunc("PUT /api/v1/configurations", configurationsHandler(flags.HandoffProfile, orchestration.AddShardConfig))
			mux.HandleFunc("PUT /api/v1/trustbases", trustBasesPutHandler)
		}
		mux.HandleFunc("GET /api/v1/trustbases", getTrustBaseHandler(trustBaseStore, obs))
		if trustBaseServer != nil {
			mux.HandleFunc("POST "+rootUTBHistoryPath, rootUTBHistoryHandler(trustBaseServer))
		}
		mux.HandleFunc("GET /api/v1/roundInfo", getRoundInfoHandler(cm.GetStatusState, obs))
		mux.HandleFunc("GET "+peersPath, peersHandler(rootPeers, host.DialDirect))
		// The duty reconstruction's report is served by every root, not only a checkpoint-started one: an incumbent's report is what a
		// follower's is compared with, and it is derived from the same committed state on both sides.
		mux.HandleFunc("POST /api/v1/checkpoint/status", q3Endpoint(func(context.Context, json.RawMessage) (any, error) {
			return cm.CheckpointStatus(), nil
		}))
		// The duty replay export: the observations this root committed, for the archive of a boundary further along the same chain.
		mux.HandleFunc("POST /api/v1/checkpoint/observations", checkpointObservationsHandler(cm.CheckpointObservations))
		if committee != nil {
			mux.HandleFunc("POST /api/v1/committee", q3Endpoint(func(context.Context, json.RawMessage) (any, error) { return committee.status(), nil }))
		}
		if flags.HandoffProfile {
			if !flags.CheckpointStopReader {
				mux.HandleFunc("POST /api/v1/handoff/plan", rootHandoffPlanHandler(cm))
				mux.HandleFunc("POST /api/v1/handoff/intent", rootHandoffIntentHandler(cm))
				mux.HandleFunc("POST /api/v1/handoff/endorse", rootHandoffEndorseHandler(cm))
			}
			mux.HandleFunc("POST /api/v1/handoff/evm-assignment/context", rootHandoffEVMContextHandler(cm))
			if q3rt != nil {
				if !flags.CheckpointStopReader {
					mux.HandleFunc("POST /api/v1/handoff/q3-candidate", rootQ3CandidateHandler(cm))
					mux.HandleFunc("POST /api/v1/handoff/q3-stage", rootQ3StageHandler(cm))
				}
				var signingStoreID func() ([]byte, error)
				if flags.CheckpointPair {
					signingStoreID = rootStore.SigningStoreID
				}
				rootQ3API{Status: cm.Q3Status, VoteConflicts: voteConflicts, VoteCoverage: voteCoverage, SigningFault: signingFaults.Active, SigningHolds: gate.Holds, SigningStoreID: signingStoreID, Rt: q3rt, Bundle: q3BundleProvider{cm: cm, rt: q3rt}.Q3Bundle, State: cm.GetStatusState,
					Trust: func(epoch uint64) (*types.RootTrustBaseV1, error) { return trustBaseStore.GetByEpoch(epoch) },
					ShardConfig: func(partition types.PartitionID, shard types.ShardID, epoch uint64) (*types.PartitionDescriptionRecord, error) {
						return orchestration.ShardConfigByEpoch(partition, shard, epoch)
					}}.register(mux)
				leaveCheck{self: host.ID(), genesisEpoch: trustBase.GetEpoch(), installed: cm.InstalledRootEpoch, trust: trustBaseStore.GetByEpoch, verify: q3rt.Authenticate,
					fetch: func(ctx context.Context, from peer.ID, epoch uint64) (q3active.Bundle, error) {
						return q3delivery.Request(ctx, host, from, epoch)
					}}.register(mux)
			}
			if !flags.CheckpointStopReader && (flags.PosDeploymentFile != "" || flags.VRDeploymentFile != "") {
				mux.HandleFunc("POST /api/v1/pos/control", rootPosControlHandler(cm))
			}
			if vrHandoffOn && !flags.CheckpointStopReader {
				registerVRHandoffRoutes(mux, vrCoordinator)
			}
			if !flags.CheckpointStopReader {
				mux.HandleFunc("POST /api/v1/handoff/abort", rootHandoffAbortHandler(cm))
			}
			mux.HandleFunc("POST /api/v1/handoff/abort/status", rootHandoffAbortStatusHandler(cm))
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
	})

	if flags.UTBBundleAddress != "" {
		if utbEntries == nil {
			return errors.New("--utb-bundle-address requires --utb-genesis")
		}
		g.Go(func() error {
			return httpsrv.Run(ctx, newUTBBundleServer(flags.UTBBundleAddress, utbEntries, obs))
		})
	}

	return g.Wait()
}

func createHost(ctx context.Context, keyConf *KeyConf, flags *rootNodeRunFlags, obs Observability) (*network.Peer, error) {
	bootNodes, err := getBootStrapNodes(flags.BootstrapAddresses)
	if err != nil {
		return nil, fmt.Errorf("boot nodes parameter error: %w", err)
	}
	authKeyPair, err := keyConf.AuthKeyPair()
	if err != nil {
		return nil, fmt.Errorf("invalid authentication key: %w", err)
	}
	bootstrapConnectRetry := &network.BootstrapConnectRetry{
		Count: flags.BootstrapConnectRetryCount,
		Delay: flags.BootstrapConnectRetryDelay,
	}
	peerConf, err := network.NewPeerConfiguration(flags.Address, flags.AnnounceAddresses, authKeyPair, bootNodes, bootstrapConnectRetry)
	if err != nil {
		return nil, err
	}
	peerConf.MaxConnectionsPerIP = flags.MaxConnectionsPerIP
	return network.NewPeer(ctx, peerConf, obs.Logger(), obs.PrometheusRegisterer())
}

type TrustBasesResponse struct {
	_          struct{} `cbor:",toarray"`
	TrustBases []*types.RootTrustBaseV1
}

func getTrustBaseHandler(trustBaseStore *trustbase.TrustBaseStore, obs Observability) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// return trust base records for the epochs from <epoch1> to <epoch2>, inclusively.
		// Both parameters are optional and default to the latest epoch.
		// parameters are uint64 (0 value is not allowed by business rules)
		lastTrustBase, err := trustBaseStore.LoadLast()
		if err != nil {
			obs.Logger().Error(fmt.Sprintf("GET trustbases request: failed to load latest active epoch: %v", err))
			http.Error(w, "failed to load latest trust base", http.StatusInternalServerError)
			return
		}

		epoch1, epoch2, err := validateQueryParams(r, lastTrustBase.Epoch)
		if err != nil {
			obs.Logger().Warn(fmt.Sprintf("GET trustbases request: %v", err))
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		trustBases, err := fetchTrustBases(trustBaseStore, epoch1, epoch2)
		if err != nil {
			obs.Logger().Warn(fmt.Sprintf("GET trustbases request: %v", err))
			http.Error(w, "failed to load trust base", http.StatusInternalServerError)
			return
		}

		result := &TrustBasesResponse{TrustBases: trustBases}
		if err := writeCborResponse(w, result); err != nil {
			obs.Logger().Error(fmt.Sprintf("failed to write response: %v", err))
		}
	}
}

func fetchTrustBases(store *trustbase.TrustBaseStore, epoch1, epoch2 uint64) ([]*types.RootTrustBaseV1, error) {
	var trustBases []*types.RootTrustBaseV1
	for i := epoch1; i <= epoch2; i++ {
		tb, err := store.GetByEpoch(i)
		if err != nil {
			return nil, fmt.Errorf("failed to load trust base for epoch %d: %w", i, err)
		}
		trustBases = append(trustBases, tb)
	}
	return trustBases, nil
}

func writeCborResponse(w http.ResponseWriter, response any) error {
	w.Header().Set("Content-Type", "application/cbor")
	encoder, err := types.Cbor.GetEncoder(w)
	if err != nil {
		return fmt.Errorf("failed to create cbor encoder: %w", err)
	}
	if err := encoder.Encode(response); err != nil {
		return fmt.Errorf("failed to encode response: %w", err)
	}
	return nil
}

func validateQueryParams(r *http.Request, lastEpoch uint64) (uint64, uint64, error) {
	q := r.URL.Query()

	epoch1, err := parseUint64WithDefault(q, "from", lastEpoch)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse from query param: %v", err)
	}
	epoch2, err := parseUint64WithDefault(q, "to", lastEpoch)
	if err != nil {
		return 0, 0, fmt.Errorf("failed to parse to query param: %v", err)
	}

	if epoch1 == 0 || epoch2 == 0 {
		return 0, 0, fmt.Errorf("from and to should be greater than 0")
	}
	if epoch1 > epoch2 {
		return 0, 0, fmt.Errorf("to must be greater than or equal to from")
	}
	if epoch1 > lastEpoch || epoch2 > lastEpoch {
		return 0, 0, fmt.Errorf("from and to cannot be greater than latest epoch")
	}
	return epoch1, epoch2, nil
}

func parseUint64WithDefault(q url.Values, key string, defaultValue uint64) (uint64, error) {
	valStr := q.Get(key)
	if valStr == "" {
		return defaultValue, nil
	}

	v, err := strconv.ParseUint(valStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid %s: %w", key, err)
	}

	return v, nil
}

// trustBasesPutHandler serves PUT /api/v1/trustbases. It refuses every write before it reads the body: trust bases after genesis come only from the
// verified transition installer, so a valid-looking future epoch cannot be pre-stored through the operator interface.
func trustBasesPutHandler(w http.ResponseWriter, _ *http.Request) {
	http.Error(w, "trust bases change only through a committed root handoff", http.StatusForbidden)
}

// configurationsHandler serves PUT /api/v1/configurations. Under the unified (handoff) profile it refuses every write:
// configurations are ordered by root consensus in the handoff and rebuilt from committed history, never written per node.
func configurationsHandler(handoffProfile bool, add func(*types.PartitionDescriptionRecord) error) http.HandlerFunc {
	if handoffProfile {
		return func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "shard configurations change only through a committed root handoff", http.StatusForbidden)
		}
	}
	return putShardConfigHandler(add)
}

func putShardConfigHandler(addShardConfFn func(shardConf *types.PartitionDescriptionRecord) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		shardConf, err := parseShardConf(r.Body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, "parsing request body: %v", err)
			return
		}

		if err := storage.ValidateEVMStakingIDs(shardConf, nil); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := addShardConfFn(shardConf); err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, "registering shard conf: %v", err)
			return
		}

		w.WriteHeader(http.StatusOK)
	}
}

func parseShardConf(r io.ReadCloser) (*types.PartitionDescriptionRecord, error) {
	defer r.Close()
	var shardConf *types.PartitionDescriptionRecord
	if err := json.NewDecoder(r).Decode(&shardConf); err != nil {
		return nil, fmt.Errorf("decoding shard conf json: %w", err)
	}
	return shardConf, nil
}

type (
	shardInfo struct {
		PartitionID types.PartitionID `json:"partitionId"`
		ShardID     types.ShardID     `json:"shardId"`
		RoundNumber uint64            `json:"roundNumber,string"`
		EpochNumber uint64            `json:"epochNumber,string"`
		TRRound     uint64            `json:"trRound,string"`
		TRLeader    string            `json:"trLeader"`
		StateRoot   string            `json:"stateRoot"`
	}
	roundInfoResponse struct {
		RoundNumber     uint64      `json:"roundNumber,string"`
		EpochNumber     uint64      `json:"epochNumber,string"`
		PartitionShards []shardInfo `json:"partitionShards"`
	}
)

func getRoundInfoHandler(getState func() (*abdrc.StateMsg, error), obs Observability) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, err := getState()
		if err != nil {
			obs.Logger().Warn(fmt.Sprintf("GET roundInfo request: failed to load state: %v", err))
			http.Error(w, "failed to load state", http.StatusInternalServerError)
			return
		}

		partitionShards := make([]shardInfo, 0, len(state.CommittedHead.ShardInfo))
		for _, si := range state.CommittedHead.ShardInfo {
			partitionShards = append(partitionShards, shardInfo{
				PartitionID: si.Partition,
				ShardID:     si.Shard,
				RoundNumber: si.IR.RoundNumber,
				EpochNumber: si.IR.Epoch,
				TRRound:     si.IRTR.Round,
				TRLeader:    si.IRTR.Leader,
				StateRoot:   "0x" + hex.EncodeToString(si.IR.Hash),
			})
		}
		response := roundInfoResponse{
			RoundNumber:     state.CommittedHead.Block.Round,
			EpochNumber:     state.CommittedHead.Block.Epoch,
			PartitionShards: partitionShards,
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(response); err != nil {
			obs.Logger().Warn(fmt.Sprintf("GET roundInfo request: failed to write response: %v", err))
		}
	}
}

// loadShardConfs installs the locally configured shard configurations. Under the handoff profile the profile's guards
// must already be on: they are the only thing refusing a local EVM entry that differs from the stored genesis one (a
// wrong-key file would otherwise silently replace the history every derived assignment extends).
func loadShardConfs(orchestration *partitions.Orchestration, handoffProfile bool, shardConfs []*types.PartitionDescriptionRecord) error {
	for _, conf := range shardConfs {
		if !epochtrust.CouplingRequired(conf) {
			if err := storage.ValidateEVMStakingIDs(conf, nil); err != nil {
				return err
			}
		}
	}
	if handoffProfile {
		orchestration.EnableHandoffProfile()
		// Atomically: into an empty orchestration the genesis set; afterwards only an identical reload.
		if err := orchestration.InitGenesisShardConfigs(shardConfs...); err != nil {
			return fmt.Errorf("failed to load the genesis shard confs: %w", err)
		}
		return nil
	}
	for _, shardConf := range shardConfs {
		if err := orchestration.AddShardConfig(shardConf); err != nil {
			return fmt.Errorf("failed to add shard conf for partition: %d, %w", shardConf.PartitionID, err)
		}
	}
	return nil
}

// frontierEligiblePeers is the distinct set of shard validators allowed to query the root's frontier service.
func frontierEligiblePeers(shardConfs []*types.PartitionDescriptionRecord) ([]peer.ID, error) {
	seen := map[peer.ID]struct{}{}
	var eligible []peer.ID
	for _, conf := range shardConfs {
		for _, v := range conf.Validators {
			id, err := peer.Decode(v.NodeID)
			if err != nil {
				return nil, fmt.Errorf("frontier service: shard validator %q is not a peer ID: %w", v.NodeID, err)
			}
			if _, dup := seen[id]; !dup {
				seen[id] = struct{}{}
				eligible = append(eligible, id)
			}
		}
	}
	return eligible, nil
}

// frontierAllowed is who the root's frontier service serves: the members of the INSTALLED configuration of each configured shard, which
// follows the assignment steps as they activate, and the validators of the candidate staged on this root while it is the next epoch (a
// joiner bootstraps its view of the root before its assignment is installed, as it does with the records feed). Unlike the start-time
// set it replaces, it admits a validator that joined by an assignment after the root started, and it stops serving one that an
// assignment removed.
func frontierAllowed(shardConfs []*types.PartitionDescriptionRecord, members shardMembers) func(peer.ID) bool {
	return func(id peer.ID) bool {
		for _, conf := range shardConfs {
			if members.IsShardValidator(conf.PartitionID, conf.ShardID, id.String()) {
				return true
			}
		}
		return members.IsStagedValidator(id.String())
	}
}

// serveRootFrontier registers the root-bootstrap frontier and cut protocols for the validators of the shards this root was
// configured with. Who is a validator is asked of the consensus manager on every request (frontierAllowed), so the service follows
// the installed assignment without a restart of the root. A shard configuration added later through the RPC server is still served
// only after the next restart: the set of shards is fixed here, their members are not.
func serveRootFrontier(ctx context.Context, log *slog.Logger, host *network.Peer, cm *consensus.ConsensusManager, shardConfs []*types.PartitionDescriptionRecord) (func(), error) {
	limits := consensus.DefaultFrontierServerLimits()
	// the configurations are still checked as before: a validator whose node ID is not a peer ID is a configuration error
	configured, err := frontierEligiblePeers(shardConfs)
	if err != nil {
		return nil, err
	}
	if len(shardConfs) == 0 {
		log.Warn("root frontier service disabled: this root is configured with no shard")
		return func() {}, nil
	}
	handlers, err := cm.FrontierHandlers()
	if err != nil {
		return nil, err
	}
	server, err := frontiertransport.NewServerFor(ctx, frontierAllowed(shardConfs, cm), limits, handlers)
	if err != nil {
		return nil, fmt.Errorf("frontier service: %w", err)
	}
	host.RegisterProtocolHandler(frontiertransport.FrontierProtocolID, server.FrontierHandler)
	host.RegisterProtocolHandler(frontiertransport.CutProtocolID, server.CutHandler)
	log.Info("root frontier service enabled", "shards", len(shardConfs), "configuredValidators", len(configured))
	return func() {
		host.RemoveProtocolHandler(frontiertransport.FrontierProtocolID)
		host.RemoveProtocolHandler(frontiertransport.CutProtocolID)
		server.Close()
	}, nil
}

type witnessRoot interface {
	poswitness.Source
	Validators() peer.IDSlice
	IsStagedRoot(string) bool
}

// serveWitnesses serves installed roots and staged successors that need to follow the current epoch before they can join.
func serveWitnesses(host *network.Peer, cm witnessRoot, followers ...peer.ID) func() {
	server := poswitness.NewServer(cm, rootsAnd(cm, followers))
	host.RegisterProtocolHandler(poswitness.ProtocolID, server.Handler)
	return func() { host.RemoveProtocolHandler(poswitness.ProtocolID) }
}

// rootsAnd accepts the installed and the staged roots, and followers.
func rootsAnd(cm interface {
	Validators() peer.IDSlice
	IsStagedRoot(string) bool
}, followers []peer.ID) func(peer.ID) bool {
	return func(id peer.ID) bool {
		return slices.Contains(cm.Validators(), id) || cm.IsStagedRoot(id.String()) || slices.Contains(followers, id)
	}
}

// rootRecordFetcher fetches the source-log records a checkpoint commits and this root lacks (storage.BlockStore.SetRecordFetcher). Its
// sources are locators only (bft-core#1048): whatever one serves is verified record by record against the checkpoint, and a source whose
// records do not verify is skipped for the next one. The list is built, without this root or a repeat (recordSources), from:
//   - the roots of the installed trust base;
//   - the roots of the newest trust base this root holds: an epoch install stores the activated epoch's verified trust base before it
//     completes its checkpoint, so these are the committee that holds the checkpoint's log;
//   - the bootstrap peers (configured: the current roots of a network this root lags behind, its old committee possibly gone);
//   - the configured shard validators, which mirror the verified record log where they serve the feed.
//
// The prefix collector (storage.fetchFromSources) does not ask them once each in this order: each pass asks every source in turn from a
// starting index that rotates between fetches, and passes repeat until one serves the verified prefix or the fetch's bound. Sources takes
// a snapshot of the list at each pass and RecordsFromSource indexes that snapshot, so a source index means the same peer for the whole pass
// even if a trust base is installed meanwhile.
//
// A root that is not a member of the committees they follow is served record reads under their public budget (recordsfeed.PublicLimits).
type rootRecordFetcher struct {
	host *network.Peer
	cm   *consensus.ConsensusManager
	mu   sync.Mutex
	snap []peer.ID // the list of the pass in progress (Sources)
	// newest is the trust base store's newest trust base (TrustBaseStore.LoadLast)
	newest func() (*types.RootTrustBaseV1, error)
	// bootstrap and mirrors are the configured locators
	bootstrap, mirrors []peer.ID
}

// roots are the roots this one knows now: the installed committee, the newest one it has verified, and the bootstrap peers.
func (f *rootRecordFetcher) roots() []peer.ID {
	return recordSources(f.host.ID(), f.committees(), f.bootstrap)
}

// committees are the members of the installed committee and of the newest one this root has verified.
func (f *rootRecordFetcher) committees() []peer.ID {
	var newest []peer.ID
	if f.newest != nil {
		if tb, err := f.newest(); err == nil && tb != nil {
			for _, n := range tb.RootNodes {
				if id, err := peer.Decode(n.NodeID); err == nil {
					newest = append(newest, id)
				}
			}
		}
	}
	return recordSources(f.host.ID(), f.cm.Validators(), newest)
}

func (f *rootRecordFetcher) remote() recordsfeed.P2PRemote {
	return recordsfeed.P2PRemote{Opener: recordsfeed.FromLibp2p(f.host), Roots: recordSources(f.host.ID(), f.roots(), f.mirrors)}
}

// recordSources is the fetch order of rootRecordFetcher: every list in turn, without self and without a repeat.
func recordSources(self peer.ID, lists ...[]peer.ID) []peer.ID {
	seen := map[peer.ID]struct{}{self: {}}
	var out []peer.ID
	for _, list := range lists {
		for _, id := range list {
			if _, ok := seen[id]; ok || id == "" {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
	}
	return out
}

// newRootRecordFetcher is the production fetcher: the bootstrap peers and the configured shard validators as extra locators.
func newRootRecordFetcher(host *network.Peer, cm *consensus.ConsensusManager, trustBases *trustbase.TrustBaseStore, bootstrap []string, shardConfs []*types.PartitionDescriptionRecord) (*rootRecordFetcher, error) {
	nodes, err := getBootStrapNodes(bootstrap)
	if err != nil {
		return nil, err
	}
	f := &rootRecordFetcher{host: host, cm: cm, newest: trustBases.LoadLast}
	for _, n := range nodes {
		f.bootstrap = append(f.bootstrap, n.ID)
	}
	if f.mirrors, err = frontierEligiblePeers(shardConfs); err != nil {
		return nil, err
	}
	return f, nil
}

func (f *rootRecordFetcher) Records(ctx context.Context, from uint64, max int) ([]rootrecords.Record, error) {
	return f.remote().Records(ctx, from, max)
}

// Sources and RecordsFromSource let the block store ask one root at a time and skip one whose records do not verify (#647). Sources
// snapshots the list for the pass; RecordsFromSource indexes the snapshot.
func (f *rootRecordFetcher) Sources() int {
	remote := f.remote()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.snap = remote.Roots
	return len(f.snap)
}

func (f *rootRecordFetcher) RecordsFromSource(ctx context.Context, source int, from uint64, max int) ([]rootrecords.Record, error) {
	f.mu.Lock()
	snap := f.snap
	f.mu.Unlock()
	if snap == nil {
		snap = f.remote().Roots
	}
	return recordsfeed.P2PRemote{Opener: recordsfeed.FromLibp2p(f.host), Roots: snap}.RecordsFromSource(ctx, source, from, max)
}

// recordsSource adapts the consensus manager to the records feed's server.
type recordsSource struct{ cm *consensus.ConsensusManager }

func (s recordsSource) ControlCut(key recordsfeed.CutKey) (recordsfeed.Cut, error) {
	cut, err := s.cm.ControlCut(storage.CutKey{Network: key.Network, Epoch: key.Epoch, Round: key.Round, TreeRoot: key.TreeRoot})
	if err != nil {
		return recordsfeed.Cut{}, err
	}
	return recordsfeed.Cut{Control: cut.Control, Path: cut.Path}, nil
}

func (s recordsSource) Records(from uint64, max int) ([]rootrecords.Record, error) {
	return s.cm.Records(from, max)
}

// shardMembers answers whether a peer is a member of a shard's installed configuration.
type shardMembers interface {
	IsShardValidator(types.PartitionID, types.ShardID, string) bool
	// IsStagedValidator is a validator of the successor assignment of the candidate staged on this root (a joiner not installed yet)
	IsStagedValidator(string) bool
	// IsStagedRoot is a root of the successor committee of the candidate staged on this root (a joiner root not in the installed trust base yet)
	IsStagedRoot(string) bool
}

// recordsFeedAllowed is who the records feed serves: the validators the shard configurations named when the root started, the other roots,
// the members of the INSTALLED configuration of each configured shard, which follows the assignment steps, and the validators of the candidate
// staged on this root while it is the next epoch (a joiner that is behind restores before its assignment is installed). A validator that
// joined by an assignment after the root started is served without a restart of the root.
func recordsFeedAllowed(static map[peer.ID]struct{}, shardConfs []*types.PartitionDescriptionRecord, members shardMembers, isRoot func(peer.ID) bool) func(peer.ID) bool {
	return func(id peer.ID) bool {
		if _, ok := static[id]; ok {
			return true
		}
		if isRoot(id) {
			return true
		}
		for _, conf := range shardConfs {
			if members.IsShardValidator(conf.PartitionID, conf.ShardID, id.String()) {
				return true
			}
		}
		return members.IsStagedValidator(id.String())
	}
}

// recordsFeedRoot is what the feed's server asks of the root node: the installed trust base's roots, the installed and staged shard
// members and the staged successor committee's roots.
type recordsFeedRoot interface {
	shardMembers
	Validators() peer.IDSlice
}

// recordsServerAllowed is the production authorization of the records feed: the roots of the installed trust base AND of the staged
// successor committee (a joiner root fetches its checkpoint's prefix from the roots it follows), plus recordsFeedAllowed's shard validators.
func recordsServerAllowed(static map[peer.ID]struct{}, shardConfs []*types.PartitionDescriptionRecord, cm recordsFeedRoot) func(peer.ID) bool {
	return recordsFeedAllowed(static, shardConfs, cm, func(id peer.ID) bool {
		return slices.Contains(cm.Validators(), id) || cm.IsStagedRoot(id.String())
	})
}

// serveRootRecords serves the root's source-log cuts and records to the validators of the shards this root was configured with. The
// shard pairs an EVM with the root and derives the next prefix of the log from them, verifying everything against the unicity tree
// root of its certificate, so the service needs no trust in the node it asks. The root's own fetcher (rootRecordFetcher) is installed
// by rootNodeRun before the Q3 recovery, not here (#1028).
func serveRootRecords(log *slog.Logger, host *network.Peer, cm *consensus.ConsensusManager, shardConfs []*types.PartitionDescriptionRecord, publicReads bool) (func(), error) {
	eligible, err := frontierEligiblePeers(shardConfs)
	if err != nil {
		return nil, err
	}
	if len(eligible) == 0 {
		log.Warn("the configured shards have no usable validator set: the records feed serves the other roots only")
	}
	allowed := make(map[peer.ID]struct{}, len(eligible))
	for _, id := range eligible {
		allowed[id] = struct{}{}
	}
	// The other roots of the trust base are served too: a root that installs an epoch checkpoint without the source log it commits
	// fetches the missing prefix from them (storage.BlockStore.SetRecordFetcher), verifying every record against the checkpoint.
	server := recordsfeed.NewServer(recordsSource{cm}, recordsServerAllowed(allowed, shardConfs, cm))
	if publicReads {
		// record reads (never cuts) of any other peer, under their own bounded budget: a root behind that no committee member authorizes
		// any more completes its checkpoints' prefixes from them, verifying every record (bft-core#1048)
		limits := recordsfeed.DefaultPublicLimits()
		if err := server.SetPublicRecords(limits); err != nil {
			return nil, err
		}
		log.Info("root records feed: public record reads", "pending", limits.Pending, "perPeer", limits.PerPeer, "rate", limits.Rate, "byteRate", limits.ByteRate)
	}
	host.RegisterProtocolHandler(recordsfeed.ProtocolID, server.Handler)
	log.Info("root records feed enabled", "validators", len(eligible))
	return func() { host.RemoveProtocolHandler(recordsfeed.ProtocolID) }, nil
}

// cmpOr returns the one non-empty path (the callers have refused both).
func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
