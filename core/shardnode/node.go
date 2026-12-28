package shardnode

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"golang.org/x/sync/errgroup"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// Node is a fully wired shard node: a BFTClient (root-chain protocol) and a
// Round (round logic) pointed at each other, driving one Executor. This is
// the type cli/ubft/cmd/shard_node_run.go constructs; everything it needs
// is already assembled by New — the CLI layer only supplies the pieces that
// come from flags and files (peer, network, signer, trust base, executor,
// store).
type Node struct {
	client       *BFTClient
	round        *Round
	store        *FileStore
	disseminator Disseminator
	health       *Health

	// recoveryDeps is what EnableRecovery needs and New already has. Kept rather than added to
	// New's signature because whether a node serves or recovers is a deployment decision made after
	// the node is wired, alongside SetAwaitTimeout and SetMetrics.
	recoveryDeps    RecoveryDeps
	recovery        *RecoveryStack
	journalRecovery JournalRecovery
	log             *slog.Logger
	metrics         *Metrics

	// setInterval is the interval of SetBlockInterval until a timing record replaces it.
	setInterval time.Duration
}

// runnable is implemented by Disseminators with their own background
// delivery loop — NetDisseminator, not LoopbackDisseminator, which needs
// none. Node.Run starts it alongside BFTClient.Run when present.
type runnable interface {
	Run(ctx context.Context) error
}

// New wires a shard node. It resolves the BFTClient/Round construction
// cycle described in BFTClient.SetDriver: BFTClient is built first (usable
// immediately as a Submitter, even with no driver yet), Round is built
// against it, and then SetDriver closes the loop.
//
// If store has a previously persisted certificate, it is loaded and seeded
// into the client before Run is ever called, so a restarted node's
// non-equivocation check has continuity instead of starting blind — see
// docs/engine-api-adapter-plan.md task C1.4.
func New(
	peer *network.Peer,
	net *network.ShardNetwork,
	signer abcrypto.Signer,
	partitionID types.PartitionID,
	shardID types.ShardID,
	shardConfHash []byte,
	trustBaseStore TrustBaseStore,
	executor Executor,
	disseminator Disseminator,
	store *FileStore,
	log *slog.Logger,
	clientOpts BFTClientOptions,
) (*Node, error) {
	// Checked before anything is built: a node with no configured shard configuration cannot check
	// what configuration a certificate was issued under, live or restored (#134). One value, cloned
	// once here, is then used by the client, by restoration and by recovery — enabling serving or
	// recovery cannot introduce a second, different expected identity.
	if len(shardConfHash) == 0 {
		return nil, errors.New("no shard configuration hash: this node could not tell a certificate for its own shard configuration from one issued under another")
	}
	if err := validateShardConfHashWidth(shardConfHash); err != nil {
		return nil, err
	}
	shardConfHash = bytes.Clone(shardConfHash)
	wait, err := certificationWait(clientOpts.MinCertifiedBlockInterval, clientOpts.T2Timeout)
	if err != nil {
		return nil, err
	}

	client, err := NewBFTClient(peer, net, signer, partitionID, shardID, shardConfHash, trustBaseStore, nil, log, clientOpts)
	if err != nil {
		return nil, fmt.Errorf("creating BFT client: %w", err)
	}
	if err := seedInstalledShardConfs(client, clientOpts.InstalledShardConfs); err != nil {
		return nil, err
	}

	round := NewRound(peer.ID().String(), partitionID, shardID, executor, disseminator, signer, client, log)
	if wait > 0 {
		round.certificationInterval = &certificationInterval{wait: wait}
		client.observeCertification = round.observeCertification
	}
	if source, ok := trustBaseStore.(interface{ RootActivationGate() *RootActivationGate }); ok {
		round.activation = source.RootActivationGate()
		client.activationGate = round.activation
	}

	if store != nil {
		luc, err := store.LoadLUC()
		if err != nil {
			return nil, fmt.Errorf("loading persisted certificate: %w", err)
		}
		if luc != nil {
			// Authenticate before seeding. The stored certificate becomes this node's
			// non-equivocation authority: every certificate arriving from the network is
			// judged against it, and a classification failure leaves it in place, so an
			// unauthenticated one wedges the node against genuine, correctly signed
			// certificates. It was previously installed on the strength of having decoded.
			//
			// The trust base comes from the configured store, never from the checkpoint —
			// the checkpoint names a root epoch, and that name is exactly what is in
			// question, so an unknown or untrusted epoch must fail rather than be adopted.
			if err := verifyRestoredLUCWithConfs(luc, trustBaseStore, partitionID, shardID, client.confs); err != nil {
				return nil, fmt.Errorf("authenticating persisted certificate (round %d, root round %d): %w",
					luc.GetRoundNumber(), luc.GetRootRoundNumber(), err)
			}
			resumeFrom(client, round, luc)
			if log != nil {
				log.Info("resumed from persisted certificate: with a local signing key this node is NON-VOTING for the rest of this process; through a signing authority it signs only what the authority's record admits, after P-id (#105)",
					slog.Uint64("round", luc.GetRoundNumber()), slog.Uint64("rootRound", luc.GetRootRoundNumber()))
			}
		}
	}

	client.SetDriver(&persistingDriver{driver: round, store: store})
	round.SetSupersessionWatch(client.WatchSupersession)

	health := NewHealth()
	client.SetHealth(health)
	round.SetHealth(health)

	return &Node{
		client: client, round: round, store: store, disseminator: disseminator, health: health, log: log,
		recoveryDeps: RecoveryDeps{
			Host:          peer,
			Executor:      executor,
			PartitionID:   partitionID,
			ShardID:       shardID,
			ShardConfHash: shardConfHash,
			ShardConfs:    client.confs,
			TrustBases:    trustBaseStore,
			Gate:          NewFinalityGate(),
			Log:           log,
		},
	}, nil
}

// ShardConfForEpoch is the installed shard configuration hash for a shard epoch (false when none is installed): what the configured
// admission and the journal authenticate a certificate's observation against, so they share this node's set.
func (n *Node) ShardConfForEpoch(epoch uint64) ([]byte, bool) {
	return n.client.installedConfForEpoch(epoch)
}

// InstallShardConf records the shard configuration hash in effect from a shard epoch, from a verified committed assignment step. See
// BFTClient.InstallShardConf.
func (n *Node) InstallShardConf(epoch uint64, hash []byte) error {
	return n.client.InstallShardConf(epoch, hash)
}

/*
resumeFrom installs an authenticated persisted certificate, and is the only place production code
calls SeedLUC.

The two calls are here together, in one function, on purpose. They are two halves of one decision —
"this process is a resumption" — and the defect they fix was precisely that the first half was
performed and the second was not: New verified the checkpoint, seeded the certificate cursor, and
then built an unrestricted Round that signed from the next certificate onward. Restoring the cursor
without applying the signing gate should not be expressible in this file, so it is not.

See Round.MarkRestored for why an authenticated checkpoint is not authorization to vote, and design
§6.1 for the contract (#105) that will eventually let a restored node vote again.
*/
func resumeFrom(client *BFTClient, round *Round, luc *types.UnicityCertificate) {
	client.SeedLUC(luc)
	round.MarkRestored(luc.GetRoundNumber())
}

// SetAwaitTimeout bounds how long this node waits for the round leader's disseminated block before
// abstaining. Call after New, before Run. Callers should derive it from the shard's T2 with
// AwaitTimeoutForT2 rather than picking a value: see that function for what a budget longer than T2
// does to a validator whose leader has gone quiet.
// SetFollowerRole makes the node a non-active follower while nonActive reports true: its client sends nothing to the roots and takes
// certificates from FollowCertificate, and its round executes what is certified but never builds or signs. Call before Run.
func (n *Node) SetFollowerRole(nonActive func() bool) { n.SetRole(funcRole{nonActive}) }

// SetRole installs the published role lease (see RoleLease) on the client and the round. Call before Run.
func (n *Node) SetRole(l RoleLease) {
	n.client.SetRole(l)
	n.round.SetRole(l)
}

// HeldPair is the certificate the node holds with its technical record (served to peers by the UC relay).
func (n *Node) HeldPair() (*types.UnicityCertificate, *certification.TechnicalRecord) {
	return n.client.Held()
}

// SetRelay enables the UC relay backup of the client (see BFTClient.SetRelay). Call before Run.
func (n *Node) SetRelay(host StreamOpener, sources func() []peer.ID, after time.Duration) {
	n.client.SetRelay(host, sources, after)
}

// RoleChanged tells the node that its follower predicate may have changed (see BFTClient.RoleChanged).
func (n *Node) RoleChanged() { n.client.RoleChanged() }

// Holds reports whether the node holds a durably admitted certificate at or past uc (see BFTClient.Holds).
func (n *Node) Holds(uc *types.UnicityCertificate) bool { return n.client.Holds(uc) }

// FollowCertificate offers a certificate from a non-root follow source (see BFTClient.FollowCertificate).
func (n *Node) FollowCertificate(uc *types.UnicityCertificate, tr *certification.TechnicalRecord) bool {
	return n.client.FollowCertificate(uc, tr)
}

func (n *Node) SetAwaitTimeout(d time.Duration) {
	n.round.SetAwaitTimeout(d)
}

// SetBlockInterval sets the best-effort minimum interval between this node's blocks (Round.SetBlockInterval); zero disables it.
func (n *Node) SetBlockInterval(d time.Duration) {
	n.round.SetBlockInterval(d)
	n.client.blockInterval.Store(int64(max(d, 0)))
	n.setInterval = d
}

// SetPaceSource makes the node take the block interval, T2 and the waits that follow from them from the timing record of the chain, for each
// block from the state of its certified parent. They replace SetBlockInterval, SetAwaitTimeout and the values of the options. On a chain
// without a record nothing changes. Call before Run.
func (n *Node) SetPaceSource(source PaceSource) {
	if n.round.certificationInterval == nil {
		n.round.certificationInterval = &certificationInterval{}
		n.client.observeCertification = n.round.observeCertification
	}
	n.round.setPaceSource(source, n.usePace)
}

func (n *Node) usePace(p certification.Pace) {
	n.client.recordedT2.Store(int64(p.T2))
	n.client.blockInterval.Store(int64(p.BlockInterval))
	if n.log == nil {
		return
	}
	if n.setInterval > 0 {
		n.log.Info("--target-block-interval has no effect: the registry has a timing record, which sets the interval", slog.Duration("flag", n.setInterval))
		n.setInterval = 0
	}
	n.log.Info("timing values of the chain", slog.Duration("blockInterval", p.BlockInterval), slog.Duration("t2Timeout", p.T2),
		slog.Duration("rootRound", p.RootRound), slog.Duration("earlyEnd", p.EarlyEnd), slog.Duration("leaderAwaitTimeout", AwaitTimeoutForT2(p.T2)))
	if err := CheckInactivityMargin(p.BlockInterval, p.T2, rootBlockRateOf(p), n.client.opts.InactivityTimeout); err != nil {
		n.log.Warn("the block interval is close to the inactivity timeout", slog.String("reason", err.Error()))
	}
}

// SetMetrics attaches an optional Metrics recorder to both the round loop
// and the root-chain client. Call after New, before Run.
func (n *Node) SetMetrics(m *Metrics) {
	n.client.SetMetrics(m)
	n.round.SetMetrics(m)
	n.metrics = m
}

// SetCertificationSigner routes this node's certification requests through the given signer. Call
// after New, before Run. See Round.SetCertificationSigner: it is an explicit deployment step, P-id
// still applies ahead of it, a refusal is an abstention, and a node resumed from its checkpoint signs
// only through a signer built by NewAuthoritySigner (Round.abstainRestored).
func (n *Node) SetCertificationSigner(s CertificationSigner) {
	n.round.SetCertificationSigner(s)
}

// SetProfile2Consumer selects the proof-gated certificate boundary before Run.
func (n *Node) SetProfile2Consumer(consumer *Profile2Consumer) error {
	return n.client.SetProfile2Consumer(consumer)
}

// SetJournalAdmission selects the v2 persistence-before-LUC path. Call only on a node built
// without a legacy LUC store. The same finality gate serializes progress commits and execution.
func (n *Node) SetJournalAdmission(factory CertificateAdmissionFactory) error {
	if _, ok := n.round.executor.(interface {
		CheckBlockBinding(context.Context, Block, RoundParams) error
	}); !ok {
		return errors.New("shardnode: execution journal requires an executor with raw block binding support")
	}
	n.round.SetFinalityGate(n.recoveryDeps.Gate)
	return n.client.SetCertificateAdmission(factory, n.recoveryDeps.Gate, n.round)
}

// MarkJournalRestored preserves the local-key non-voting rule when progress comes from the v2
// journal rather than the legacy LUC checkpoint. An external authority remains independently fenced.
func (n *Node) MarkJournalRestored(round uint64) {
	n.round.MarkRestored(round)
}

// SetCertifiedRecordStatus reports the outcome of reloading the certified-block record (#14) in health. It
// is a status only: nothing about rounds, voting or signing reads it.
func (n *Node) SetCertifiedRecordStatus(outcome, detail string) {
	n.health.updateCertifiedRecord(outcome, detail)
}

// SetCommitObserver attaches an observer told about every block the round commits on a certificate's
// authority (#14 W2). Call after New, before Run. It also installs the node's finality gate on the round, so
// the round's commits and builds are serialized with anything the observer decides under FinalityGate, whether
// or not recovery is enabled.
func (n *Node) SetCommitObserver(o CommitObserver) {
	n.round.SetFinalityGate(n.recoveryDeps.Gate)
	n.round.SetCommitObserver(o)
}

// SetCertificateObserver adds a receiver for every authenticated certificate and its bound technical
// record, beside the evidence buffer, when the record gate is enabled. Call after New, before Run. It
// authorizes nothing; see Round.SetCertificateObserver.
func (n *Node) SetCertificateObserver(o CertificateObserver) {
	n.round.SetCertificateObserver(o)
}

// SetChildReadiness installs the certified-record readiness gate on this node's round (#14 W3b-1).
// Call after New, before Run, and only alongside the record store: the gate withholds leadership and
// the signature until the record proves readiness for the held certificate's child.
func (n *Node) SetChildReadiness(c ChildReadiness) {
	n.round.SetChildReadiness(c)
}

// SetJournalRecovery installs the journal's single execution and readiness owner.
func (n *Node) SetJournalRecovery(c JournalRecovery, readiness ChildReadiness) {
	n.round.SetFinalityGate(n.recoveryDeps.Gate)
	n.round.SetJournalRecovery(c)
	n.round.SetChildReadiness(readiness)
	n.journalRecovery = c
}

// ReportJournalStop is the durable admission path's operator-visible stop.
func (n *Node) ReportJournalStop(err error) {
	if err == nil {
		return
	}
	n.health.updateExecutionRecovery("stopped", err.Error())
	n.metrics.recordRecoveryStop(context.Background())
}

// FinalityGate is the gate this node's round and recovery take for every finality-changing executor call.
func (n *Node) FinalityGate() *FinalityGate {
	return n.recoveryDeps.Gate
}

// Health returns this node's live status snapshot — see health.go. Always
// non-nil; wire it into an HTTP handler to expose it (see
// cli/ubft/cmd/shard_node_run.go).
func (n *Node) Health() *Health {
	return n.health
}

/*
EnableRecovery turns on authenticated-evidence anchor recovery (#92, design §6), either half of it.

Call after New, before Run. Serving and recovering are separate switches because they have different
costs: serving retains certificates this node has already authenticated and answers bounded requests,
taking no new dependency; recovering depends on peers answering and ends in a finality-changing
executor call. A node that enables neither behaves exactly as it did before any of this existed.

The finality gate is installed with the stack, and it is what keeps a recovery commit from
interleaving with the round's own (finality.go).
*/
// The shard configuration hash travels in RecoveryOptions rather than through New: New does not
// receive the shard configuration (the gap verifyRestoredLUC documents, F2/#10), and recovery refuses
// to start without it — an absent hash does not make that check lenient, it removes it.
func (n *Node) EnableRecovery(opts RecoveryOptions) error {
	stack, err := NewRecoveryStack(opts, n.recoveryDeps)
	if err != nil {
		return err
	}
	if stack == nil {
		return nil
	}
	n.recovery = stack
	n.round.SetRecovery(stack)
	return nil
}

// Run blocks until ctx is done or either the client or the disseminator's
// own delivery loop (if it has one — see runnable) hits a fatal error.
//
// The recovery lifecycle's background work is stopped on the way out, so a node that returns from
// Run leaves no fetch running against a peer that is no longer being listened to.
func (n *Node) Run(ctx context.Context) error {
	defer n.recovery.Close()
	opts := n.client.opts
	if err := CheckCertifiedBlockInterval(opts.MinCertifiedBlockInterval, n.round.pacer.interval, opts.T2Timeout, opts.RootBlockRate); err != nil {
		return err
	}
	g, gctx := errgroup.WithContext(ctx)
	if n.journalRecovery != nil {
		// The client must remain available to receive a missing root certificate
		// while recovery is unready. Revisit retained targets after RPC outages.
		g.Go(func() error {
			ticker := time.NewTicker(time.Second)
			defer ticker.Stop()
			last := ""
			lastState := ""
			var lastWarn time.Time
			for {
				_, err := n.journalRecovery.Recover(gctx, nil)
				pending, isPending := n.client.admissionPending()
				age := time.Duration(0)
				if isPending {
					age = time.Since(pending.Since)
				}
				n.metrics.recordPendingCatchUp(gctx, isPending, age)
				detail := ""
				if err == nil && isPending {
					detail = pending.Detail()
					n.health.updateExecutionRecovery("unready", detail)
				} else if err == nil {
					n.health.updateExecutionRecovery("ready", "")
				} else if n.journalRecovery.Terminal(err) {
					detail = err.Error()
					n.health.updateExecutionRecovery("stopped", err.Error())
					if last != err.Error() {
						n.metrics.recordRecoveryStop(gctx)
					}
				} else {
					detail = err.Error()
					if isPending {
						detail = pending.Detail() + "; recoveryError=" + detail
					}
					n.health.updateExecutionRecovery("unready", detail)
				}
				state := n.health.Snapshot().ExecutionRecovery
				if detail != "" && n.log != nil && (lastState != state || time.Since(lastWarn) >= 30*time.Second) {
					n.log.WarnContext(gctx, "certified execution remains unready", slog.String("reason", detail))
					lastWarn = time.Now()
				}
				last = detail
				lastState = state
				select {
				case <-gctx.Done():
					return nil
				case <-ticker.C:
				}
			}
		})
	}
	g.Go(func() error { return n.client.Run(gctx) })
	if r, ok := n.disseminator.(runnable); ok {
		g.Go(func() error { return r.Run(gctx) })
	}
	return g.Wait()
}

// persistingDriver wraps Round so every accepted certificate is durably
// saved (see store.go) after it's been handled — placed here rather than
// inside Round itself, since persistence is a CLI/deployment concern
// (where does the file live, is it configured at all) that the round logic
// itself has no opinion about and round_test.go should not need to set up.
type persistingDriver struct {
	driver RoundDriver
	store  *FileStore
}

func (p *persistingDriver) HandleCertificate(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	if err := p.driver.HandleCertificate(ctx, uc, tr); err != nil {
		return err
	}
	if p.store == nil {
		return nil
	}
	endSave := steptrace.From(ctx).Phase("certificateStore")
	err := p.store.SaveLUC(uc)
	endSave()
	if err != nil {
		return fmt.Errorf("persisting certificate: %w", err)
	}
	return nil
}

/*
verifyRestoredLUC authenticates a certificate loaded from local storage before it is
allowed to become this node's non-equivocation authority (issue #86, delivery step 4).

What it checks, via the same types.UnicityCertificate.Verify the network path uses: the
seal's root-quorum signatures against the trust base for the certificate's root epoch,
the shard-tree and unicity-tree inclusion paths against the sealed root hash, and that
the certificate is for this node's partition and shard.

The expected shard configuration hash is supplied from this node's startup configuration,
not the checkpoint. Both live delivery and restoration compare it through UC.Verify.
An absent or malformed expected hash is refused before it can disable that comparison.

The trust base is taken from the configured store, never from the checkpoint. An epoch
the store does not know is a failure, not a reason to trust the file: the checkpoint
names its own epoch, and that name is precisely what is in question.

Startup is a synchronous, local operation and the configured store is file-backed, so
this uses a background context rather than threading one through New.
*/
func verifyRestoredLUC(uc *types.UnicityCertificate, trustBaseStore TrustBaseStore, partitionID types.PartitionID, shardID types.ShardID, shardConfHash []byte) error {
	if trustBaseStore == nil {
		return errors.New("no trust base store configured")
	}
	// Without the configured hash the comparison is not lenient, it is absent (#134): the checkpoint
	// on disk is exactly the thing whose configuration is in question, so its own claim cannot supply
	// the expectation.
	if len(shardConfHash) == 0 {
		return errors.New("no shard configuration hash configured, so the certificate's shard configuration cannot be checked")
	}
	if err := validateShardConfHashWidth(shardConfHash); err != nil {
		return err
	}
	tb, err := trustBaseStore.GetByEpoch(context.Background(), uc.GetRootEpoch())
	if err != nil {
		return fmt.Errorf("loading trust base for root epoch %d: %w", uc.GetRootEpoch(), err)
	}
	if err := quorumweight.VerifyUC(uc, tb, crypto.SHA256, partitionID, shardID, shardConfHash); err != nil {
		return fmt.Errorf("verifying certificate: %w", err)
	}
	return nil
}

// seedInstalledShardConfs installs the verified assignment steps the caller replayed before building the node, ahead of the check of the
// persisted certificate.
func seedInstalledShardConfs(client *BFTClient, installed map[uint64][]byte) error {
	for epoch, hash := range installed {
		if err := client.InstallShardConf(epoch, hash); err != nil {
			return fmt.Errorf("installing verified shard configuration for epoch %d: %w", epoch, err)
		}
	}
	return nil
}

// ErrRestoredCertificateConf refuses a persisted certificate whose shard configuration is not one this node has installed for the shard
// epoch its input record names (or a later one): an unknown configuration, or an earlier epoch's configuration at a newer epoch.
var ErrRestoredCertificateConf = errors.New("persisted certificate's shard configuration is not an installed one for its shard epoch")

// verifyRestoredLUCWithConfs is verifyRestoredLUC against the node's configuration set rather than the genesis hash alone: the
// persisted certificate may be one of a successor assignment (the node restarted after a rotation). The certificate alone names its
// shard epoch only through its input record, so its configuration must be that of this epoch or of a later installed one (a
// successor certified but not yet acknowledged); the configuration of an earlier epoch is refused, and so is any unknown hash.
func verifyRestoredLUCWithConfs(uc *types.UnicityCertificate, trustBaseStore TrustBaseStore, partitionID types.PartitionID, shardID types.ShardID, confs *ShardConfSet) error {
	if confs == nil {
		return errors.New("no shard configuration set configured, so the certificate's shard configuration cannot be checked")
	}
	if uc == nil || uc.InputRecord == nil {
		return errors.New("persisted certificate is incomplete")
	}
	// The certificate names its own configuration; it is acceptable only if that is an installed one for this shard epoch (or a later
	// one), and then it must verify under exactly that hash, so a forged seal stays a forgery and is never reported as a configuration
	// refusal (nor the other way round).
	for _, conf := range confs.ForIREpoch(uc.InputRecord.Epoch) {
		if bytes.Equal(conf, uc.ShardConfHash) {
			return verifyRestoredLUC(uc, trustBaseStore, partitionID, shardID, conf)
		}
	}
	return fmt.Errorf("%w: the certificate carries %x at shard epoch %d", ErrRestoredCertificateConf, uc.ShardConfHash, uc.InputRecord.Epoch)
}

// validateShardConfHashWidth rejects malformed local expectations before network work.
// The certificate profile and configuration hash routine both use SHA-256.
func validateShardConfHashWidth(hash []byte) error {
	if len(hash) != crypto.SHA256.Size() {
		return fmt.Errorf("malformed shard configuration hash: got %d bytes, want %d", len(hash), crypto.SHA256.Size())
	}
	return nil
}
