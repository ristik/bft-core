package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	libp2ppeer "github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/shardnode"
	"github.com/unicitynetwork/bft-core/evm/admission/progress"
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
	UTB     bool
	Shard   archivewiring.PinShard
	UC      *types.UnicityCertificate
	TR      *certification.TechnicalRecord
	BodyID  string // --trust-body-id
	Client  interface {
		Head(context.Context) (shardnode.BlockRef, error)
		Finalized(context.Context) (shardnode.BlockRef, error)
	}
	Self    libp2ppeer.ID
	Boot    []libp2ppeer.AddrInfo
	Sources []libp2ppeer.ID // follow sources and archive replicas, beside the verified shard validators
	Fetch   func(ctx context.Context, id libp2ppeer.ID, epoch uint64) (q3active.Bundle, error)
	Log     *slog.Logger
}

// checkCertifiedBasePin verifies the pin completely, in memory: the activations from the pinned genesis to the pin's root epoch, from the
// sources and by the rules of the restore's own catch-up, then the trust body identity, the certificate and its technical record, and that
// the execution client is exactly at the certified block. Everything is verified again when the base is installed; this pass exists so that
// a wrong pin, or a genuine one next to another state, leaves nothing behind that would refuse the right one.
func checkCertifiedBasePin(ctx context.Context, c basePinCheck) error {
	bodyID, err := hexToHash(c.BodyID)
	if err != nil {
		return fmt.Errorf("--trust-body-id: %w", err)
	}
	history, err := archivewiring.NewPinHistory(c.Genesis, c.UTB, c.Shard)
	if err != nil {
		return fmt.Errorf("certified base history: %w", err)
	}
	boot := make([]libp2ppeer.ID, 0, len(c.Boot))
	for _, p := range c.Boot {
		boot = append(boot, p.ID)
	}
	anchor := c.Genesis.GetEpoch()
	follower := shardQ3Follower(history, anchor, boot, func() []libp2ppeer.ID { return append(history.Validators(c.Self), c.Sources...) },
		func() bool { return true }, // a node that starts from a base only follows: it asks no root
		knownRoots(anchor, history.ActiveEpoch, history.GetByEpoch), c.Fetch)
	if err := follower.CatchUp(ctx, c.UC.GetRootEpoch()); err != nil {
		return fmt.Errorf("%w: verifying the activations up to the pin's root epoch %d: %w", archivewiring.ErrPin, c.UC.GetRootEpoch(), err)
	}
	hash, state, err := history.CheckBasePin(ctx, c.UC, c.TR, [32]byte(bodyID))
	if err != nil {
		return err
	}
	if err := archivewiring.CheckBaseClient(ctx, c.Client, hash, state); err != nil {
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

// requestCertifiedBase makes the request for a certified base durable, after check has accepted its pin. A refusal leaves no journal.
func requestCertifiedBase(ctx context.Context, journal string, c configuredprogress.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord,
	scope [32]byte, check func(context.Context) error) (configuredprogress.RestoreCheckpoint, error) {
	if err := check(ctx); err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	intent, err := archivewiring.CertifiedBaseIntent(uc, tr, scope)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, err
	}
	intent, err = configuredprogress.CreateCrossEpochRestore(ctx, journal, configuredprogress.Settings{Retain: 128}, c, intent)
	if err != nil {
		return configuredprogress.RestoreCheckpoint{}, fmt.Errorf("recording the certified base request: %w", err)
	}
	return intent, nil
}

// followCertifiedBase reads from the open journal whether this node starts, or started, at a certified base, and makes it follow-only if so.
// The journal is the only authority: no flag grants the vote back, so a restart with `shard-node run` decides the same. Three things close,
// each enough on its own: the published role is never active, the round's and the client's role lease is never active, and the one signer
// every certification request goes through is replaced by one that refuses (the local key included). No joiner key is bound either.
// Call it after the role and the signer are installed and before the persisted activations are replayed and the node runs.
func followCertifiedBase(journal *configuredprogress.Store, q3 bool, role *shardRole, signing *certificationSigning, node interface{ SetFollowOnly(string) }, log *slog.Logger) (bool, error) {
	base, requested, err := journal.CertifiedBase()
	if err != nil {
		return false, fmt.Errorf("reading how the execution journal started: %w", err)
	}
	if !requested {
		return false, nil
	}
	if !q3 {
		return false, errors.New("this execution journal starts at a certified base: the node requires --q3-lane")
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
