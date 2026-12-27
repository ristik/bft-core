package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/epoch/shard"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
	"github.com/unicitynetwork/bft-core/evm/archive/wiring"
	"github.com/unicitynetwork/bft-go-base/types"
)

// restoreRequestMismatch is the refusal of a restore whose journal holds an unfinished or finished restore of something else, with what to do.
func restoreRequestMismatch(flags *shardNodeRunFlags, checkpoint configuredprogress.RestoreCheckpoint) error {
	held := "a replay from genesis (without --certified-base)"
	if checkpoint.CertifiedBase {
		held = "a certified base (--certified-base)"
	}
	return fmt.Errorf("existing BFT restore checkpoint belongs to another pin or restore path: %s holds the request of %s. Repeat that command with its pin and paths; "+
		"or, to start over, remove the journal, its siblings (%s.*) and the local archive %s, and give the execution client a new data directory",
		flags.ExecutionJournal, held, flags.ExecutionJournal, flags.ArchiveStore)
}

// basePinCheck is everything the pin of a fresh certified base is checked with before the request is written.
type basePinCheck struct {
	Genesis *types.RootTrustBaseV1
	// Protocol is the deployment's protocol tuple, the one the node runs with (pinnedProtocol).
	Protocol q3format.ProtocolConfig
	Shard    archivewiring.PinShard
	UC       *types.UnicityCertificate
	TR       *certification.TechnicalRecord
	BodyID   string // --trust-body-id
	Limits   archivewiring.PinLimits
	Client   baseCheckClient
	Origin   [32]byte // the execution genesis block
	Self     libp2ppeer.ID
	Boot     []libp2ppeer.AddrInfo
	Sources  []libp2ppeer.ID // follow sources and archive replicas, beside the verified shard validators
	Fetch    func(ctx context.Context, id libp2ppeer.ID, epoch uint64) (q3active.Bundle, error)
	Log      *slog.Logger
	Seed     *baseActivations

	PinPolicy checkpointFetchPolicy
}

// baseActivations reads one activation at a time for both pin preflight and installation.
type baseActivations struct {
	read func(uint64) ([]byte, error)
}

type certifiedBaseCatchUp struct {
	seed     *baseActivations
	follower *q3shard.Q3Follower
}

func (c certifiedBaseCatchUp) CatchUp(ctx context.Context, target uint64) error {
	return c.seed.catchUp(ctx, c.follower, target)
}

func loadBaseActivations(dir string, opt seed.CheckpointOptions, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, body string) (*baseActivations, error) {
	verified, err := seed.ReadCheckpointPin(dir, opt)
	if err != nil {
		return nil, fmt.Errorf("reading checkpoint seed: %w", err)
	}
	bodyID, err := hexToHash(body)
	if err != nil {
		return nil, err
	}
	ucRaw, err := types.Cbor.Marshal(uc)
	if err != nil {
		return nil, err
	}
	trRaw, err := types.Cbor.Marshal(tr)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(verified.Pin.UC, ucRaw) || !bytes.Equal(verified.Pin.TR, trRaw) || verified.Pin.BodyID != [32]byte(bodyID) {
		return nil, fmt.Errorf("%w: checkpoint seed does not match the restore UC, technical record and trust BodyID", archivewiring.ErrPin)
	}
	tr.QualityPair = bytes.Clone(verified.TR.QualityPair)
	return &baseActivations{read: verified.Activation}, nil
}

// catchUp verifies and applies the same sequence in either runtime. A supplied
// seed must cover the pin. The remote path is for restores without a seed.
func (s *baseActivations) catchUp(ctx context.Context, f *q3shard.Q3Follower, target uint64) error {
	if s == nil {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		return f.CatchUpWithRetry(ctx, target)
	}
	// An empty durable runtime reports zero before its first activation.
	for epoch := max(f.AnchorEpoch, f.Runtime.ActiveEpoch()) + 1; epoch <= target; epoch++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if s.read == nil {
			return fmt.Errorf("checkpoint seed is missing activation for epoch %d", epoch)
		}
		raw, err := s.read(epoch)
		if err != nil {
			return fmt.Errorf("reading checkpoint seed activation for epoch %d: %w", epoch, err)
		}
		bundle, _, err := q3active.DecodeBundle(raw)
		if err != nil {
			return fmt.Errorf("decoding checkpoint seed activation for epoch %d: %w", epoch, err)
		}
		if err := f.Runtime.Activate(ctx, bundle); err != nil {
			return fmt.Errorf("applying checkpoint seed activation for epoch %d: %w", epoch, err)
		}
		if f.Runtime.ActiveEpoch() != epoch {
			return fmt.Errorf("checkpoint seed activation did not install epoch %d", epoch)
		}
	}
	return nil
}

// baseCheckClient is what the check of a pin asks the execution client. Production supplies *engineapi.Adapter.
type baseCheckClient interface {
	archivewiring.BaseClient
	archivewiring.BaseAdmissionClient
}

// epochEndWait bounds the question whether the pin's root epoch has ended. In a running epoch every source says no at once.
const epochEndWait = 15 * time.Second

// rootIntervals are the intervals of the verified root epochs up to epoch, the last one closed by the activation after it if a source can show
// it. The epoch of a recent pin usually still runs, and then nothing ends it: no answer is no error. Whatever is learned here bounds the epoch's
// rounds and is installed nowhere.
func rootIntervals(ctx context.Context, verified *q3format.History, epoch uint64, follower func(q3shard.Q3Activator) *q3shard.Q3Follower, log *slog.Logger) *archivewiring.RootIntervals {
	out := archivewiring.NewRootIntervals(verified)
	if out.ActiveEpoch() > epoch {
		return out // the history itself goes on
	}
	ctx, cancel := context.WithTimeout(ctx, epochEndWait)
	defer cancel()
	if err := follower(out).CatchUp(ctx, epoch+1); err != nil && log != nil {
		log.Info("no source shows the end of the pin's root epoch", "rootEpoch", epoch, "detail", err)
	}
	return out
}

// checkCertifiedBasePin verifies the pin completely, in memory: the activations from the pinned genesis to the pin's root epoch, from the
// sources and by the rules of the restore's own catch-up and within the limits of the node's runtime, then the trust body identity, the
// certificate, its root round and its technical record, that the execution client is exactly at the certified block, and that it can go on from
// it: its head is admitted as after a restart. Everything is verified again when the base is installed; this pass exists so that a wrong pin, a
// genuine one next to another state, or an import with a wrong companion leaves nothing behind that would refuse the right one.
func checkCertifiedBasePin(ctx context.Context, c basePinCheck) error {
	bodyID, err := hexToHash(c.BodyID)
	if err != nil {
		return fmt.Errorf("--trust-body-id: %w", err)
	}
	history, err := archivewiring.NewPinHistory(c.Genesis, c.Protocol, c.Shard, c.Limits)
	if err != nil {
		return fmt.Errorf("certified base history: %w", err)
	}
	boot := make([]libp2ppeer.ID, 0, len(c.Boot))
	for _, p := range c.Boot {
		boot = append(boot, p.ID)
	}
	anchor := c.Genesis.GetEpoch()
	follower := func(rt q3shard.Q3Activator) *q3shard.Q3Follower {
		return shardQ3Follower(rt, anchor, boot, func() []libp2ppeer.ID { return append(history.Validators(c.Self), c.Sources...) },
			func() bool { return true }, // a node that starts from a base only follows: it asks no root
			knownRoots(anchor, history.ActiveEpoch, history.GetByEpoch), c.Fetch)
	}
	if err := c.Seed.catchUp(ctx, follower(history), c.UC.GetRootEpoch()); err != nil {
		return fmt.Errorf("%w: verifying the activations up to the pin's root epoch %d: %w", archivewiring.ErrPin, c.UC.GetRootEpoch(), err)
	}
	verified := history.Verified()
	ordinary := rootIntervals(ctx, verified, c.UC.GetRootEpoch(), follower, c.Log).Ordinary
	hash, state, err := history.CheckBasePin(ctx, c.UC, c.TR, [32]byte(bodyID), ordinary)
	if err != nil {
		return err
	}
	if err := archivewiring.CheckBaseClient(ctx, c.Client, hash, state); err != nil {
		return err
	}
	if err := history.AdmitBaseClient(ctx, c.Client, hash, c.Origin, ordinary); err != nil {
		return err
	}
	var entry *types.RootTrustBaseV2
	if verified.UTB() {
		entries, err := verified.UTBUnsigned()
		if err == nil {
			// CheckBasePin has verified that the checkpoint is at the history's tip epoch.
			entry = entries[len(entries)-1]
		} else if c.Log != nil {
			c.Log.Debug("cannot derive checkpoint UTB EntryID", "detail", err)
		}
	}
	if err := c.PinPolicy.checkPinConfirmation(entry, time.Now(), func(message string) {
		if c.Log != nil {
			c.Log.Warn(message)
		}
	}); err != nil {
		return err
	}
	if c.Log != nil {
		c.Log.Info("certified base pin verified", "rootEpoch", c.UC.GetRootEpoch(), "block", fmt.Sprintf("%x", hash), "stateRoot", fmt.Sprintf("%x", state))
	}
	return nil
}

// baseHistorySources are the configured non-root holders of activation bundles.
func baseHistorySources(followSources []libp2ppeer.AddrInfo, replicas []string) []libp2ppeer.ID {
	return append(followSourceIDs(followSources), decodePeerIDs(replicas)...)
}

// requestCertifiedBase makes the request for a certified base durable, after check has accepted its pin. A refusal leaves no journal. Before the
// request is written, the validator's note that its shard node can vote is gone.
func requestCertifiedBase(ctx context.Context, journal, authoritySocket string, c configuredprogress.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord,
	scope [32]byte, check func(context.Context) error) (configuredprogress.RestoreCheckpoint, error) {
	if err := check(ctx); err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	intent, err := archivewiring.CertifiedBaseIntent(uc, tr, scope)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	if err := withdrawShardReplayed(authoritySocket); err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	intent, err = configuredprogress.CreateCrossEpochRestore(ctx, journal, configuredprogress.Settings{Retain: 128}, c, intent)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, fmt.Errorf("recording the certified base request: %w", err)
	}
	return intent, nil
}

// followCertifiedBase checks the immutable restore provenance before the node runs.
// A certified-base follower holds no signing role. Admission requires a completed
// base and a separate signing authority. Its requests still pass the ordinary
// installed-assignment, execution and authority reservation checks.
func followCertifiedBase(journal *configuredprogress.Store, q3, checkpointVoter bool, role *shardRole, signing *certificationSigning, node interface{ SetFollowOnly(string) }, log *slog.Logger) (bool, error) {
	base, requested, err := journal.CertifiedBase()
	if err != nil {
		return false, fmt.Errorf("reading how the execution journal started: %w", err)
	}
	if !requested {
		if checkpointVoter {
			return false, errors.New("checkpoint voting needs an installed certified base; this journal started another way")
		}
		return false, nil
	}
	if !q3 {
		return false, errors.New("this execution journal starts at a certified base: the node requires --q3-lane")
	}
	if checkpointVoter {
		if base == nil || signing.authority == nil || signing.local != nil {
			return false, errors.New("checkpoint voting needs an installed certified base and an independent signing authority")
		}
		return true, journal.CheckArchiveRestoreComplete()
	}
	reason := "started from a certified base: follows certified blocks and does not vote, also when the shard configuration names this node"
	if base != nil {
		reason = fmt.Sprintf("%s (base block %d)", reason, base.Height)
	}
	role.setFollowOnly()
	signing.followOnly = true
	node.SetFollowOnly(reason)
	if log != nil {
		log.Info("this node only follows", "reason", reason)
	}
	return true, nil
}

// checkCheckpointVoterHead repeats the local half of the supervisor's readiness
// check after reopening the journal. Nothing from the operator's previous
// observation can substitute for the reopened trust history or executor head.
func checkCheckpointVoterHead(status archivewiring.OperatorStatus, binding shardnode.Binding, hash [32]byte, height uint64) error {
	epoch := status.CurrentRootEpoch
	if epoch == 0 || status.UTBEpoch != epoch || len(binding.History) == 0 ||
		binding.History[len(binding.History)-1].Epoch != epoch || binding.ShardConfHash == "" {
		return errors.New("checkpoint voting needs finalized UTB and an installed shard configuration in the active epoch")
	}
	tip := status.CertifiedTip
	if tip == nil || !status.CertifiedTipVerified || tip.Height != height || tip.Hash != fmt.Sprintf("0x%x", hash) ||
		tip.RootEpoch == 0 || tip.RootEpoch > epoch {
		return errors.New("checkpoint voting needs the executor finalized at the verified certified tip")
	}
	return nil
}
