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
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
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
	if err := rootDB.MarkCheckpointFollower(opened.EntryID); err != nil {
		return [32]byte{}, err
	}
	log := i.observe.Logger()
	genesis := i.deployment.Genesis
	orch, err := partitions.NewOrchestration(genesis.NetworkID, filepath.Join(dir, orchestrationDBFileName), log)
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { err = errors.Join(err, orch.Close()) }()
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
	if inputs.replay != nil {
		// The historical observations go into the observer's own durable queue, in one transaction and ahead of the live ones: the follower
		// then consumes them exactly as an incumbent consumed them when they were committed, repeats included.
		staged, err := rootDB.StageObservations(inputs.replay.Inputs)
		if err != nil {
			return [32]byte{}, fmt.Errorf("staging the duty replay inputs: %w", err)
		}
		log.Info("staged the duty replay inputs", "count", staged, "of", len(inputs.replay.Inputs))
	}
	faultRootCheckpoint("staging")
	return installRootArchiveActivations(ctx, root, inputs, rt, cm, entries, i.history, opened)
}

func installRootArchiveActivations(ctx context.Context, root *os.Root, inputs rootCheckpointInputs, rt *q3active.Runtime, cm *consensus.ConsensusManager,
	entries *utbstore.Store, history *checkpoint.History, opened checkpoint.Audited,
) ([32]byte, error) {
	var activationID [32]byte
	for epoch := uint64(2); epoch <= opened.Descriptor.NextEpoch; epoch++ {
		if err := ctx.Err(); err != nil {
			return [32]byte{}, err
		}
		raw, ok := inputs.activations[epoch]
		if !ok {
			return [32]byte{}, fmt.Errorf("%w: activation evidence for epoch %d is missing", checkpoint.ErrRootArchiveUnavailable, epoch)
		}
		bundle, env, err := q3active.DecodeBundle(raw)
		if err != nil {
			return [32]byte{}, err
		}
		link := env.Links[len(env.Links)-1]
		if link.Claim.Epoch != epoch {
			return [32]byte{}, fmt.Errorf("%w: activation names another epoch", checkpoint.ErrConflict)
		}
		if err := rt.Authenticate(bundle); err != nil {
			return [32]byte{}, fmt.Errorf("authenticate root activation for epoch %d: %w", epoch, err)
		}
		if epoch == opened.Descriptor.NextEpoch {
			if err := bindRootArchiveActivation(link, opened); err != nil {
				return [32]byte{}, err
			}
			activationID = q3install.ActivationID(link.Claim, raw)
		}
		if err := inputs.records.covers(bundle.Snapshot); err != nil {
			return [32]byte{}, err
		}
		if err := cm.VRStore().EnsureRecordPrefix(ctx, bundle.Snapshot); err != nil {
			return [32]byte{}, err
		}
		faultRootCheckpoint("journal")
		if err := rt.Activate(ctx, bundle); err != nil {
			return [32]byte{}, fmt.Errorf("install root activation for epoch %d: %w", epoch, err)
		}
		want, ok := history.Entry(epoch)
		if !ok {
			return [32]byte{}, fmt.Errorf("%w: no signed entry for epoch %d", checkpoint.ErrPinned, epoch)
		}
		wantID, err := want.EntryID()
		if err != nil {
			return [32]byte{}, err
		}
		if tip := entries.Tip(); tip.Epoch != epoch || tip.EntryID != wantID {
			return [32]byte{}, fmt.Errorf("%w: activation of epoch %d differs from signed history", checkpoint.ErrConflict, epoch)
		}
	}
	return activationID, nil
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
