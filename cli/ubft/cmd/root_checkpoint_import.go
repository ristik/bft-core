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
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	q3install "github.com/unicitynetwork/bft-core/core/epoch/install"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	trustactivation "github.com/unicitynetwork/bft-core/core/trustbase/activation"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	trusthistorystore "github.com/unicitynetwork/bft-core/core/trustbase/history"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/evm/registry/rootgenesis"
)

const rootCheckpointProvenanceName = "checkpoint-provenance.json"

// rootCheckpointFault is the crash seam of the import: no build sets it, and a test sets it to make the import die at a stage that must be safe
// to interrupt. The import publishes a home with a single no-replace symlink, so a crash leaves either the published home or a private
// directory nothing points at.
var rootCheckpointFault func(stage string)

// faultRootCheckpoint is called at the stages a crash must be survivable at: "staging" once the private home's stores exist, "journal" while the
// boundary's activation is written into it, and "publish" once it is complete but not yet published.
func faultRootCheckpoint(stage string) {
	if rootCheckpointFault != nil {
		rootCheckpointFault(stage)
	}
}

// rootCheckpointBeforeLock is the losing-importer seam: no build sets it, and a test uses it to publish the target between the caller's
// first absence check and the watermark lock, which is the race the lock's own recheck has to close.
var rootCheckpointBeforeLock func()

func beforeRootCheckpointLock() {
	if rootCheckpointBeforeLock != nil {
		rootCheckpointBeforeLock()
	}
}

// requireAbsentCheckpointTarget refuses an existing target. It is checked twice: once before the expensive verification, and again under the
// watermark lock and before any watermark write, so that an importer that lost the race cannot change the watermark of the home the winner
// published.
func requireAbsentCheckpointTarget(target string) error {
	if _, err := os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return fmt.Errorf("checkpoint target %s already exists", target)
	}
	return nil
}

func rootCheckpointImportCmd(base *baseFlags) *cobra.Command {
	var input openInput
	var confFlags shardConfFlags
	var dirs []string
	var confirmed, target, identities, vrDeployment string
	var network uint64
	cmd := &cobra.Command{
		Use:   "checkpoint-import",
		Short: "Install a verified boundary into a new follower-only root home",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, history, _, err := input.load()
			if err != nil {
				return err
			}
			pin, err := parseCheckpointPin("confirmed-entry-id", confirmed)
			if err != nil {
				return err
			}
			protocol, err := pinnedProtocol(d.Genesis, true, true, input.configID)
			if err != nil {
				return err
			}
			if !protocol.Checkpoint() {
				return checkpoint.ErrProfile
			}
			shards, err := confFlags.loadShardConfs(base)
			if err != nil {
				return err
			}
			for _, conf := range shards {
				if conf == nil {
					return errors.New("missing genesis shard configuration")
				}
				if err := storage.ValidatePrepareFreezeCadence(conf); err != nil {
					return err
				}
			}
			target, err = filepath.Abs(target)
			if err != nil {
				return err
			}
			if err := requireAbsentCheckpointTarget(target); err != nil {
				return err
			}
			if network != uint64(d.Genesis.NetworkID) || network == 0 {
				return checkpoint.ErrPinned
			}
			confirmedEpoch, ok := history.EpochOf(pin)
			if !ok || confirmedEpoch < 2 {
				return fmt.Errorf("%w: confirmed successor is absent from signed history", checkpoint.ErrPinned)
			}
			beforeRootCheckpointLock()
			watermarkDB, err := openRootCheckpointWatermark(target)
			if err != nil {
				return err
			}
			defer watermarkDB.Close()
			// Under the lock, before any watermark write: an importer that lost the race has published the target, and its home and
			// watermark describe that import, not this one.
			if err := requireAbsentCheckpointTarget(target); err != nil {
				return err
			}
			trusted, err := retainRootCheckpointWatermark(watermarkDB, history, network, pin, confirmedEpoch)
			if err != nil {
				return err
			}
			// The watermark is a newly created sibling file: its name is only durable once the parent is synced, and it must survive a
			// crash that happens before anything is published.
			if err := syncDirectory(filepath.Dir(target)); err != nil {
				return err
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 5*time.Minute)
			defer cancel()
			importer := rootArchiveImporter{d, history, protocol, shards, identities, vrDeployment, base.observe}
			var staged string
			var activationID [32]byte
			selection, err := checkpoint.SelectRootArchive(ctx, d, history, network, pin, trusted, dirs,
				func(ctx context.Context, root *os.Root, manifest checkpoint.RootArchiveManifest, opened checkpoint.Audited, watermark uint64) error {
					if opened.Descriptor.NextEpoch < watermark {
						return fmt.Errorf("%w: a verified suffix through trusted epoch %d is required", checkpoint.ErrRootArchiveUnavailable, watermark)
					}
					var err error
					staged, activationID, err = importer.stage(ctx, target, root, manifest, opened)
					return err
				})
			if err != nil {
				return err
			}
			if err := requireAbsentCheckpointTarget(target); err != nil {
				_ = os.RemoveAll(staged)
				return err
			}
			if _, err := retainRootCheckpointWatermark(watermarkDB, history, network, selection.Boundary.EntryID, selection.Boundary.Descriptor.NextEpoch); err != nil {
				_ = os.RemoveAll(staged)
				return err
			}
			if err := syncDirectory(filepath.Dir(target)); err != nil {
				_ = os.RemoveAll(staged)
				return err
			}
			if err := publishRootCheckpoint(target, staged, selection, activationID); err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(selection)
		},
	}
	input.flags(cmd)
	confFlags.addShardConfFlags(cmd, true)
	cmd.Flags().StringArrayVar(&dirs, "archive", nil, "local archive directory (repeat for additional copies)")
	cmd.Flags().StringVar(&target, "target-home", "", "new root home, published only after verification")
	cmd.Flags().StringVar(&confirmed, "confirmed-entry-id", "", "independently confirmed successor EntryID")
	cmd.Flags().Uint64Var(&network, "network", 0, "independently provisioned root network ID")
	cmd.Flags().StringVar(&identities, "genesis-identities", "", "pinned genesis validator identities")
	cmd.Flags().StringVar(&vrDeployment, "vr-deployment", "", "pinned validator registry deployment")
	for _, flag := range []string{"genesis", "genesis-entry", "history", "utb-genesis-id", "config-id", "shard-conf", "archive", "target-home", "confirmed-entry-id", "network"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

type rootArchiveImporter struct {
	deployment           checkpoint.Deployment
	history              *checkpoint.History
	protocol             q3format.ProtocolConfig
	shards               []*types.PartitionDescriptionRecord
	identities, registry string
	observe              Observability
}

func (i rootArchiveImporter) stage(ctx context.Context, target string, root *os.Root, manifest checkpoint.RootArchiveManifest, opened checkpoint.Audited) (string, [32]byte, error) {
	inputs, err := loadRootCheckpointInputs(ctx, root, manifest, i.deployment.Pins, i.history, opened.Descriptor.NextEpoch, opened.Descriptor.OrderedRound)
	if err != nil {
		return "", [32]byte{}, err
	}
	dir, err := os.MkdirTemp(filepath.Dir(target), "."+filepath.Base(target)+".checkpoint-")
	if err != nil {
		return "", [32]byte{}, err
	}
	activationID, err := i.install(ctx, dir, root, inputs, opened)
	if err != nil {
		_ = os.RemoveAll(dir)
		if errors.Is(err, syscall.ENOSPC) {
			return "", [32]byte{}, fmt.Errorf("%w: %w", checkpoint.ErrRootArchiveUnavailable, err)
		}
		return "", [32]byte{}, err
	}
	return dir, activationID, nil
}

// A symlink publishes the complete home in a single no-replace operation. A
// crash before this call leaves a private directory and no runnable home.
func publishRootCheckpoint(target, dir string, selection checkpoint.RootArchiveSelection, activationID [32]byte) error {
	if err := writeRootCheckpointProvenance(dir, selection, activationID); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	if err := syncDirectory(dir); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	faultRootCheckpoint("publish")
	// The private directory's name must be durable before the public symlink points at it, or a power loss can publish a link to nothing.
	if err := syncDirectory(filepath.Dir(target)); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	if err := os.Symlink(filepath.Base(dir), target); err != nil {
		_ = os.RemoveAll(dir)
		return err
	}
	return syncDirectory(filepath.Dir(target))
}

func syncDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func writeRootCheckpointProvenance(dir string, selection checkpoint.RootArchiveSelection, activationID [32]byte) error {
	entry := selection.Boundary.EntryID
	provenance := struct {
		ActivationID   string   `json:"activationId"`
		EntryID        string   `json:"boundaryEntryId"`
		Network        uint64   `json:"network"`
		Epoch          uint64   `json:"epoch"`
		RootRound      uint64   `json:"orderedRootRound"`
		WatermarkID    string   `json:"watermarkEntryId"`
		WatermarkEpoch uint64   `json:"watermarkEpoch"`
		Archive        string   `json:"archive"`
		Skipped        []string `json:"skipped,omitempty"`
	}{hex.EncodeToString(activationID[:]), hex.EncodeToString(entry[:]), selection.Boundary.Network, selection.Boundary.Descriptor.NextEpoch,
		selection.Boundary.Descriptor.OrderedRound, hex.EncodeToString(selection.WatermarkID[:]), selection.WatermarkEpoch,
		selection.Directory, selection.Skipped}
	raw, err := json.MarshalIndent(provenance, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, rootCheckpointProvenanceName), append(raw, '\n'), 0o600)
}

func (i rootArchiveImporter) install(ctx context.Context, dir string, root *os.Root, inputs rootCheckpointInputs, opened checkpoint.Audited) (activationID [32]byte, err error) {
	rootDB, err := storage.NewBoltStorage(filepath.Join(dir, rootDBFileName))
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, rootDB.Close()) }()
	// The follower mark and the mark of an import through the boundary's epoch are one write: the activations of epochs 2..NextEpoch below
	// pass over the archive's history, not rounds this store owes, and only a finished import vouches for that (FinishCheckpointImport).
	if err := rootDB.MarkCheckpointImport(opened.EntryID, opened.Descriptor.NextEpoch); err != nil {
		return [32]byte{}, err
	}
	log := i.observe.Logger()
	genesis := i.deployment.Genesis
	orch, err := partitions.NewOrchestration(genesis.NetworkID, filepath.Join(dir, orchestrationDBFileName), log)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, orch.Close()) }()
	if err := checkGenesisQualityProfile(i.protocol, i.shards...); err != nil {
		return [32]byte{}, err
	}
	if i.protocol.GovernedGenesis() {
		orch.EnableGovernedGenesis()
	}
	if err := loadShardConfs(orch, true, i.shards); err != nil {
		return [32]byte{}, err
	}
	if i.identities != "" {
		if err := seedGenesisIdentities(orch, genesis, i.shards, i.identities); err != nil {
			return [32]byte{}, err
		}
	}
	trustDB, err := boltdb.New(filepath.Join(dir, trustBaseDBFileName))
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, trustDB.Close()) }()
	tbs, err := trustbase.NewTrustBaseStore(trustDB, log)
	if err != nil {
		return [32]byte{}, err
	}
	tbs.EnableUTBProfile()
	if err := tbs.Store(genesis); err != nil {
		return [32]byte{}, err
	}
	journalDB, err := boltdb.New(filepath.Join(dir, q3JournalDBFileName))
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, journalDB.Close()) }()
	rt, err := newRootQ3Runtime(journalDB, genesis, i.protocol)
	if err != nil {
		return [32]byte{}, err
	}
	if err := tbs.BindSigningAuthority(rt); err != nil {
		return [32]byte{}, err
	}
	entriesDB, err := boltdb.New(filepath.Join(dir, rootUTBEntriesDBFileName))
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, entriesDB.Close()) }()
	entries, err := utbstore.Open(entriesDB, i.deployment.GenesisEntry, i.deployment.Pins.GenesisEntryID)
	if err != nil {
		return [32]byte{}, err
	}
	historyDB, err := boltdb.New(filepath.Join(dir, rootTrustHistoryDBFileName))
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, historyDB.Close()) }()
	anchorHash, err := genesis.Hash(crypto.SHA256)
	if err != nil {
		return [32]byte{}, err
	}
	identity := sha256.Sum256(append([]byte("unicity/root-profile-3/history/1"), anchorHash...))
	history, err := trusthistorystore.Open(ctx, historyDB, genesis, identity, trustactivation.Verifier{Signing: tbs.SigningConfig})
	if err != nil {
		return [32]byte{}, err
	}
	pins := storage.GenesisPins{}
	if pins.Registry, err = rootgenesis.GenesisVR(orch); err != nil {
		return [32]byte{}, err
	}
	bridge, err := rootgenesis.GenesisBridgeReceipts(orch)
	if err != nil {
		return [32]byte{}, err
	}
	if bridge != nil {
		activation := bridge.Activation()
		pins.Bridge = &activation
	}
	params := consensus.NewConsensusParams()
	params.NetworkProfileVersion = storage.ProfileHandoff
	// The installer uses only the authenticated committees. The live root's
	// transport identity is supplied separately when run opens the home.
	self, err := peer.Decode(genesis.RootNodes[0].NodeID)
	if err != nil {
		return [32]byte{}, err
	}
	cm, err := consensus.NewConsensusManager(self, tbs, orch, offlineRootNet{}, nil, rootDB, i.observe, pins,
		consensus.WithConsensusParams(*params), consensus.WithQ3(rt), consensus.WithUTBStore(entries), consensus.WithRecoveryProfile2(history))
	if err != nil {
		return [32]byte{}, err
	}
	if i.registry != "" {
		if err := enableVRServices(cm, orch, tbs, genesis, i.shards, i.registry, i.protocol.StandingConsent(), ""); err != nil {
			return [32]byte{}, err
		}
	}
	if err := attachRootQ3(ctx, rt, cm, journalDB.Path()); err != nil {
		return [32]byte{}, err
	}
	cm.SetRecordFetcher(inputs.records)
	faultRootCheckpoint("staging")
	// The historical observations are staged only after every activation they are judged against is authenticated: an archive's list of
	// "observations" is a claim, and consecutive round numbers prove nothing about whether those blocks were ever certified. The install
	// loop collects what the authenticated snapshots certify, and verifyReplayAgainstChain refuses the rest.
	anchors := map[[2]uint64]replayAnchor{}
	ends := map[uint64]storage.SegmentEnd{}
	var boundary storage.ObservationID
	activationID, boundary, err = installRootArchiveActivations(ctx, root, inputs, rt, cm, entries, i.history, opened, anchors, ends, orch)
	if err != nil {
		return [32]byte{}, err
	}
	if inputs.replay != nil {
		target, err := replayProofTarget(anchors, i.shards, uint64(i.deployment.Genesis.NetworkID))
		if err != nil {
			return [32]byte{}, err
		}
		// every epoch's committee and start are authenticated by now: the activations installed them from the verified history
		rng := storage.ReplayRange{Starts: map[uint64]uint64{}, Ends: ends, Final: boundary.Epoch, Target: &target}
		for _, o := range inputs.replay.Inputs {
			if _, ok := rng.Starts[o.RootEpoch]; ok {
				continue
			}
			if tb, err := tbs.GetByEpoch(o.RootEpoch); err == nil {
				rng.Starts[o.RootEpoch] = tb.GetEpochStart()
			}
		}
		verified, withheld, frozen, gap, err := verifyReplayAgainstChain(anchors, rng, boundary, *inputs.replay,
			func(qc *rctypes.QuorumCert) error { return qc.VerifyWith(tbs) })
		if err != nil {
			return [32]byte{}, err
		}
		// Only observations the chain's certificates place AND whose shard state is proved in their own block go into the observer's own
		// durable queue, in one transaction and ahead of the live ones: the follower then consumes them exactly as an incumbent did, repeats
		// included. An observation the import cannot prove round by round is not certified history, so it is withheld and reported by range:
		// the backlog — and the duty — stays backfilling until an export that carries each round's proofs can stage it.
		if len(verified) > 0 {
			staged, err := rootDB.StageObservations(verified)
			if err != nil {
				return [32]byte{}, fmt.Errorf("staging the duty replay inputs: %w", err)
			}
			log.Info("staged the duty replay inputs", "count", staged, "of", len(inputs.replay.Inputs))
		}
		if gap != nil {
			if err := rootDB.RecordReplayProofGap(*gap); err != nil {
				return [32]byte{}, fmt.Errorf("recording the unproved replay range: %w", err)
			}
			log.Warn("the duty replay input carries no inclusion proof for a range of it; those observations are not staged",
				"range", gap.String(), "verified", len(verified), "of", len(inputs.replay.Inputs))
		}
		// an old epoch's tail after its staged sealed snapshot repeats that snapshot's state: reported, not outstanding
		for _, f := range frozen {
			if err := rootDB.MarkFrozenTail(f); err != nil {
				return [32]byte{}, fmt.Errorf("recording a frozen epoch tail: %w", err)
			}
		}
		if withheld != nil {
			if err := rootDB.MarkUnverifiedReplay(*withheld); err != nil {
				return [32]byte{}, fmt.Errorf("recording the unverified replay range: %w", err)
			}
			log.Warn("the archive's replay inputs are not verified round by round; they are withheld and the observer's backlog reports them",
				"withheld", withheld.Count, "fromEpoch", withheld.FromEpoch, "fromRound", withheld.FromRound, "toEpoch", withheld.ToEpoch,
				"toRound", withheld.ToRound, "staged", len(verified))
		}
	}
	// the import's last write: from here on an anchor install owes what it passes over, as a live follower's does
	if err := rootDB.FinishCheckpointImport(); err != nil {
		return [32]byte{}, fmt.Errorf("finishing the checkpoint import: %w", err)
	}
	return activationID, nil
}

// replayProofTarget names the shard the archive's observations belong to and the configuration hashes the import authenticates for it: the
// shard of the authenticated boundary snapshots, and the shard configurations the operator supplied. A set of anchors that names no shard, or
// more than one, cannot say which shard an observation belongs to and is refused.
func replayProofTarget(anchors map[[2]uint64]replayAnchor, confs []*types.PartitionDescriptionRecord, network uint64) (storage.ObservationProofTarget, error) {
	target := storage.ObservationProofTarget{Network: network, ConfHashes: map[[32]byte]struct{}{}}
	named := false
	for _, anchor := range anchors {
		if !named {
			target.Partition, target.Shard, named = anchor.Partition, anchor.Shard, true
			continue
		}
		if anchor.Partition != target.Partition || !anchor.Shard.Equal(target.Shard) {
			return target, fmt.Errorf("%w: the authenticated snapshots name more than one EVM shard", checkpoint.ErrConflict)
		}
	}
	if !named {
		return target, fmt.Errorf("%w: the import carries no authenticated snapshot of an EVM shard", checkpoint.ErrConflict)
	}
	for _, anchor := range anchors {
		if anchor.ConfHash != ([32]byte{}) {
			target.ConfHashes[anchor.ConfHash] = struct{}{}
		}
	}
	for _, conf := range confs {
		hash, err := conf.Hash(crypto.SHA256)
		if err != nil {
			return target, fmt.Errorf("hashing a shard configuration: %w", err)
		}
		var h [32]byte
		copy(h[:], hash)
		target.ConfHashes[h] = struct{}{}
	}
	return target, nil
}

// replayAnchor is what one authenticated activation snapshot certifies about the EVM shard at a root position: the state root and block its
// input record names, the shard round, the state root that preceded it, and the shard identity and configuration the snapshot carries. The
// shard record's own time is deliberately not here: it is the shard's reference time, not the root round's, and the two are comparable only
// through the certificate that was issued by that very round.
type replayAnchor struct {
	// The shard the snapshot's input record belongs to and the configuration it was certified under: what a certificate carried by an
	// observation has to be issued over (verifyObservation).
	Partition types.PartitionID
	Shard     types.ShardID
	ConfHash  [32]byte
	// ShardRound and UCTime are the shard record's round and the root block's own commit time: two different clocks, both authenticated by
	// this snapshot. ParentRound is the round the queued observation has to name as the one it follows.
	ShardRound  uint64
	UCTime      uint64
	ParentRound uint64
	StateRoot   [32]byte
	BlockHash   [32]byte
	Previous    [32]byte
}

// verifyReplayAgainstChain judges an archive's observation set against the chain and returns what it can prove. Before anything else the set
// has to be the committed chain over its range (storage.JudgeReplayRange): every observation's position, parent and time are certified by its
// own block's certificate under its epoch's committee, its shard state (where it carries an inclusion proof) is the observed shard's leaf of
// that block's unicity tree, each epoch the set enters begins at the epoch's anchor, each epoch's part contains the committed end its
// activation's sealed snapshot authenticates (the boundary for the last), and nothing follows the boundary.
//
// An observation is then *verified* when its inclusion proof holds and, where the import holds the authenticated snapshot of that position,
// every field agrees with it (block hash, state root and shard round — the root's own commit time is not the shard record's time, and repeating
// one block across root rounds is what a quiet shard does — and the parent and time the observer reads). From the first observation that carries
// no proof, the rest of the set is *withheld* and returned as the proof gap too: the set is contiguous, so nothing after a hole can be staged,
// and the duty stays backfilling until an export that carries each round's proof can stage it. An old epoch's outgoing tail, past its sealed
// snapshot, has no authenticated end and is never staged: it is a gap of the range even where the archive supplied none of it, *frozen*
// (reported, not outstanding) when its snapshot is staged, withheld otherwise.
//
// What is refused outright is a claim the chain contradicts: an observation after the boundary (a replay is the past), a set the certificates
// do not chain, an inclusion proof that does not lead to its block's root, a block repeated with another state root or shard round, time or
// shard round running backwards across the set, and a new block at a shard round not later than the one it replaced.
func verifyReplayAgainstChain(anchors map[[2]uint64]replayAnchor, rng storage.ReplayRange, boundary storage.ObservationID, set storage.ReplayInputs,
	verify func(*rctypes.QuorumCert) error,
) (verified []storage.ObservationInput, withheld *storage.UnverifiedReplay, frozen []storage.UnverifiedReplay, gap *storage.ReplayProofGap, err error) {
	if len(set.Inputs) == 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: no inputs", storage.ErrReplayBounds)
	}
	if boundary.Epoch == 0 {
		return nil, nil, nil, nil, fmt.Errorf("%w: no authenticated snapshot names the boundary", checkpoint.ErrConflict)
	}
	if _, ok := anchors[[2]uint64{boundary.Epoch, boundary.Round}]; !ok {
		return nil, nil, nil, nil, fmt.Errorf("%w: no authenticated snapshot at the boundary (%d,%d)", checkpoint.ErrConflict, boundary.Epoch, boundary.Round)
	}
	for _, o := range set.Inputs {
		if o.RootEpoch > boundary.Epoch || (o.RootEpoch == boundary.Epoch && o.RootRound > boundary.Round) {
			return nil, nil, nil, nil, fmt.Errorf("%w: observation (%d,%d) is after the boundary (%d,%d)", checkpoint.ErrConflict,
				o.RootEpoch, o.RootRound, boundary.Epoch, boundary.Round)
		}
	}
	_, gaps, err := storage.JudgeReplayRange(set.Inputs, verify, rng)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("%w: %w", checkpoint.ErrConflict, err)
	}
	// withheld is one covering range: the earliest and the latest position anything withheld names
	withhold := func(u storage.UnverifiedReplay) {
		if withheld == nil {
			withheld = &storage.UnverifiedReplay{FromEpoch: u.FromEpoch, FromRound: u.FromRound, ToEpoch: u.ToEpoch, ToRound: u.ToRound}
		}
		if u.FromEpoch < withheld.FromEpoch || (u.FromEpoch == withheld.FromEpoch && u.FromRound < withheld.FromRound) {
			withheld.FromEpoch, withheld.FromRound = u.FromEpoch, u.FromRound
		}
		if u.ToEpoch > withheld.ToEpoch || (u.ToEpoch == withheld.ToEpoch && u.ToRound > withheld.ToRound) {
			withheld.ToEpoch, withheld.ToRound = u.ToEpoch, u.ToRound
		}
		withheld.Count += u.Count
	}
	// an old epoch's outgoing tail is a gap of the range whether or not the archive supplied any of it, and what it supplied is not staged
	inGap := func(o storage.ObservationInput) bool {
		for _, g := range gaps {
			if o.RootEpoch == g.FromEpoch && o.RootRound >= g.FromRound && o.RootRound <= g.ToRound {
				return true
			}
		}
		return false
	}
	seen := make(map[[32]byte]storage.ObservationInput, len(set.Inputs))
	unproven := false
	for i, o := range set.Inputs {
		// A repeat is the same certified block: the same state root at the same shard round. Its root commit time is NOT comparable: a quiet
		// shard repeats an unchanged block across root rounds, each with its own time.
		if prev, ok := seen[o.BlockHash]; ok {
			if prev.StateRoot != o.StateRoot || prev.ShardRound != o.ShardRound {
				return nil, nil, nil, nil, fmt.Errorf("%w: block %x is observed at (%d,%d) and again at (%d,%d) with another state root or shard round",
					checkpoint.ErrConflict, o.BlockHash, prev.RootEpoch, prev.RootRound, o.RootEpoch, o.RootRound)
			}
		} else {
			seen[o.BlockHash] = o
		}
		if i > 0 {
			prev := set.Inputs[i-1]
			// The set's own order: root commit time never runs backwards, and a new block is a later shard round than the one it replaces.
			if o.RootUCTime < prev.RootUCTime {
				return nil, nil, nil, nil, fmt.Errorf("%w: (%d,%d) is observed at %d, after %d", checkpoint.ErrConflict, o.RootEpoch, o.RootRound,
					o.RootUCTime, prev.RootUCTime)
			}
			if o.BlockHash != prev.BlockHash && o.ShardRound <= prev.ShardRound {
				return nil, nil, nil, nil, fmt.Errorf("%w: (%d,%d) names a new block at shard round %d, after %d", checkpoint.ErrConflict,
					o.RootEpoch, o.RootRound, o.ShardRound, prev.ShardRound)
			}
		}
		// Where the import holds the authenticated block, the observation has to be that block. The check does not depend on whether the
		// block was seen before: a repeat at an anchored position is held to the same evidence as its first occurrence.
		if anchor, ok := anchors[[2]uint64{o.RootEpoch, o.RootRound}]; ok {
			if anchor.StateRoot != o.StateRoot || anchor.BlockHash != o.BlockHash || anchor.ShardRound != o.ShardRound {
				return nil, nil, nil, nil, fmt.Errorf("%w: observation (%d,%d) says block %x at state %x, the certified snapshot says block %x at state %x",
					checkpoint.ErrConflict, o.RootEpoch, o.RootRound, o.BlockHash, o.StateRoot, anchor.BlockHash, anchor.StateRoot)
			}
			// The snapshot's own block data is not authenticated beyond its position (the observation's certificate is what proves its parent
			// and time), so this comparison can only refuse an inconsistent archive, never let one through.
			if o.ParentRound != anchor.ParentRound || o.RootUCTime != anchor.UCTime {
				return nil, nil, nil, nil, fmt.Errorf("%w: observation (%d,%d) says it follows round %d at time %d, the certified snapshot says %d at %d",
					checkpoint.ErrConflict, o.RootEpoch, o.RootRound, o.ParentRound, o.RootUCTime, anchor.ParentRound, anchor.UCTime)
			}
		}
		if inGap(o) {
			continue
		}
		if !unproven && o.Proof == nil {
			unproven = true
			last := set.Inputs[len(set.Inputs)-1]
			gap = &storage.ReplayProofGap{FromEpoch: o.RootEpoch, FromRound: o.RootRound, ToEpoch: last.RootEpoch, ToRound: last.RootRound}
		}
		if unproven {
			// The set is contiguous: once one observation has no proof, the rest cannot be staged without leaving a hole in the observer's
			// queue, so the whole rest is unproved. The checks above still judge every one of them.
			withhold(storage.UnverifiedReplay{FromEpoch: o.RootEpoch, FromRound: o.RootRound, ToEpoch: o.RootEpoch, ToRound: o.RootRound, Count: 1})
			continue
		}
		verified = append(verified, o)
	}
	// An old epoch's tail is frozen when the snapshot it follows is staged (the observer accounts for it): every legal block after it repeats
	// its shard state. Otherwise it is withheld like any range the import could not prove, kept apart from the frozen ones.
	staged := map[[2]uint64]bool{}
	for _, o := range verified {
		staged[[2]uint64{o.RootEpoch, o.RootRound}] = true
	}
	for _, g := range gaps {
		if staged[[2]uint64{g.After.Epoch, g.After.Round}] {
			frozen = append(frozen, g.UnverifiedReplay)
		} else {
			withhold(g.UnverifiedReplay)
		}
	}
	// The end of the set is the boundary's position itself (JudgeReplayRange), not a state the boundary's record follows: a quiet shard
	// repeats one state across rounds, so a state match would let the set stop early.
	return verified, withheld, frozen, gap, nil
}

func installRootArchiveActivations(ctx context.Context, root *os.Root, inputs rootCheckpointInputs, rt *q3active.Runtime, cm *consensus.ConsensusManager,
	entries *utbstore.Store, history *checkpoint.History, opened checkpoint.Audited, anchors map[[2]uint64]replayAnchor, ends map[uint64]storage.SegmentEnd,
	orch *partitions.Orchestration,
) ([32]byte, storage.ObservationID, error) {
	var activationID [32]byte
	var boundary storage.ObservationID
	for epoch := uint64(2); epoch <= opened.Descriptor.NextEpoch; epoch++ {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		raw, ok := inputs.activations[epoch]
		if !ok {
			return [32]byte{}, storage.ObservationID{}, fmt.Errorf("%w: activation evidence for epoch %d is missing", checkpoint.ErrRootArchiveUnavailable, epoch)
		}
		bundle, env, err := q3active.DecodeBundle(raw)
		if err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		link := env.Links[len(env.Links)-1]
		if link.Claim.Epoch != epoch {
			return [32]byte{}, storage.ObservationID{}, fmt.Errorf("%w: activation names another epoch", checkpoint.ErrConflict)
		}
		if err := rt.Authenticate(bundle); err != nil {
			return [32]byte{}, storage.ObservationID{}, fmt.Errorf("authenticate root activation for epoch %d: %w", epoch, err)
		}
		if epoch == opened.Descriptor.NextEpoch {
			if err := bindRootArchiveActivation(link, opened); err != nil {
				return [32]byte{}, storage.ObservationID{}, err
			}
			activationID = q3install.ActivationID(link.Claim, raw)
		}
		if err := inputs.records.covers(bundle.Snapshot); err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		// The snapshot is authenticated from here on: its EVM shard's input record is what a replay observation at this position has to be.
		// The position is the snapshot block's own epoch and round, not the epoch the activation installs: the boundary block belongs to the
		// epoch that is ending, and an observation of it is dated there.
		configs, err := orch.ShardConfigs(bundle.Snapshot.Block.Round)
		if err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		position, err := recordReplayAnchor(anchors, bundle.Snapshot, configs)
		if err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		// the sealed snapshot is the committed end of its epoch's part of a replay: its position is authenticated (its parent is not: the
		// observation of it proves that with its own certificate)
		ends[position.Epoch] = storage.SegmentEnd{Round: position.Round}
		if epoch == opened.Descriptor.NextEpoch {
			boundary = position
		}
		if err := cm.VRStore().EnsureRecordPrefix(ctx, bundle.Snapshot); err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		faultRootCheckpoint("journal")
		if err := rt.Activate(ctx, bundle); err != nil {
			return [32]byte{}, storage.ObservationID{}, fmt.Errorf("install root activation for epoch %d: %w", epoch, err)
		}
		want, ok := history.Entry(epoch)
		if !ok {
			return [32]byte{}, storage.ObservationID{}, fmt.Errorf("%w: no signed entry for epoch %d", checkpoint.ErrPinned, epoch)
		}
		wantID, err := want.EntryID()
		if err != nil {
			return [32]byte{}, storage.ObservationID{}, err
		}
		if tip := entries.Tip(); tip.Epoch != epoch || tip.EntryID != wantID {
			return [32]byte{}, storage.ObservationID{}, fmt.Errorf("%w: activation of epoch %d differs from signed history", checkpoint.ErrConflict, epoch)
		}
	}
	if boundary.Epoch == 0 {
		return [32]byte{}, storage.ObservationID{}, fmt.Errorf("%w: no authenticated snapshot names the boundary", checkpoint.ErrConflict)
	}
	return activationID, boundary, nil
}

// recordReplayAnchor puts the authenticated snapshot's EVM input record where verifyReplayAgainstChain can judge observations against it: the
// state root and block the record names, its shard round and time, and the state it followed. A snapshot that carries no sole EVM shard
// records nothing, and an observation at that position then has no anchor to satisfy.
func recordReplayAnchor(anchors map[[2]uint64]replayAnchor, snapshot *abdrc.CommittedBlock, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord) (storage.ObservationID, error) {
	if snapshot == nil || snapshot.Block == nil {
		return storage.ObservationID{}, fmt.Errorf("%w: the activation carries no snapshot block", checkpoint.ErrConflict)
	}
	position := storage.ObservationID{Epoch: snapshot.Block.Epoch, Round: snapshot.Block.Round}
	var info *abdrc.ShardInfo
	for i := range snapshot.ShardInfo {
		shard := &snapshot.ShardInfo[i]
		conf := configs[types.PartitionShardID{PartitionID: shard.Partition, ShardID: shard.Shard.Key()}]
		if conf == nil || conf.PartitionTypeID != storage.EVMPartitionTypeID || shard.IR == nil {
			continue
		}
		if info != nil {
			// Two EVM shards: the snapshot names no single certified EVM block, so it anchors no observation.
			info = nil
			break
		}
		info = shard
	}
	if info == nil || info.IR == nil || len(info.IR.Hash) != 32 || len(info.IR.BlockHash) != 32 {
		return position, nil
	}
	ir := info.IR
	anchor := replayAnchor{Partition: info.Partition, Shard: info.Shard, ShardRound: ir.RoundNumber,
		UCTime: snapshot.Block.Timestamp, ParentRound: snapshot.Block.GetParentRound()}
	copy(anchor.StateRoot[:], ir.Hash)
	copy(anchor.BlockHash[:], ir.BlockHash)
	if len(ir.PreviousHash) == 32 {
		copy(anchor.Previous[:], ir.PreviousHash)
	}
	if len(info.ShardConfHash) == 32 {
		copy(anchor.ConfHash[:], info.ShardConfHash)
	}
	// The anchor is the position of the BLOCK the snapshot carries, in the epoch it was committed in: a snapshot of H is at the outgoing
	// epoch, and the successor epoch's entry is what activates the boundary, not what certifies H.
	anchors[[2]uint64{position.Epoch, position.Round}] = anchor
	return position, nil
}

func bindRootArchiveActivation(link q3format.Link, opened checkpoint.Audited) error {
	d := opened.Descriptor
	var proof handoff.OldCommitProof
	if err := types.Cbor.Unmarshal(link.Proof, &proof); err != nil {
		return err
	}
	if link.Claim.Epoch != d.NextEpoch || link.Claim.Start != d.ActivationRound || link.Claim.CommitID != d.RecordID ||
		proof.Record.OrderedRound != d.OrderedRound || proof.CommitQC == nil || proof.CommitQC.LedgerCommitInfo == nil ||
		!bytes.Equal(proof.CommitQC.LedgerCommitInfo.Hash, d.HandoffRoot[:]) {
		return fmt.Errorf("%w: activation does not match the verified sidecar", checkpoint.ErrConflict)
	}
	return nil
}

type offlineRootNet struct{}

func (offlineRootNet) Send(context.Context, any, ...peer.ID) error {
	return errors.New("checkpoint import is offline")
}

func (offlineRootNet) ReceivedChannel() <-chan any { return nil }
