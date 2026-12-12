package cmd

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// The Q3 acceptance lane's root node: a verified Q3 history, the install journal and the V3 handoff pipeline, enabled by --q3-lane and by
// nothing else. A node started without it constructs no runtime and behaves exactly as before.
const q3JournalDBFileName = "q3-journal.db"

// newRootQ3Runtime opens the install journal and rebuilds the verified history from the pinned genesis trust base and every staged bundle.
func newRootQ3Runtime(journal keyvaluedb.KeyValueDB, genesis *types.RootTrustBaseV1, protocol q3format.ProtocolConfig) (*q3active.Runtime, error) {
	rt, err := q3active.New(q3active.Config{DB: journal, Genesis: genesis, Protocol: protocol})
	if err != nil {
		return nil, fmt.Errorf("q3 runtime: %w", err)
	}
	return rt, nil
}

// attachRootQ3 wires the runtime's participants: the manager is the root installer and the safety module the signing gate. A root process
// hosts no shard node and no signing authority, so those two participants are the runtime's own guarded lookups, which are bound to it by
// construction. Recover completes any unfinished installation and checks every finished one before anything is admitted.
func attachRootQ3(ctx context.Context, rt *q3active.Runtime, cm *consensus.ConsensusManager, journal string) error {
	if err := rt.Attach(q3active.Participants{Root: cm, Safety: cm.SafetyModule(), Shard: rt.Trust(nil), Authority: rt.Trust(nil)}); err != nil {
		return fmt.Errorf("q3 runtime: %w", err)
	}
	if err := rt.Recover(ctx); err != nil {
		return fmt.Errorf("q3 runtime recovery: %w", storedPackageAdvice(err, journal))
	}
	return nil
}

// storedPackageAdvice adds to the refusal of a stored activation package the file it is in and where the handbook says what to do: that depends on the
// role and on where the node's signing key is. Every other error stays as it is.
func storedPackageAdvice(err error, journal string) error {
	if !errors.Is(err, q3active.ErrStoredRefused) {
		return err
	}
	return fmt.Errorf("%w. The package is in %s and the node does not start with it. Keep the data directory and see \"Refused activation package\" in docs/operations/validator-handbook.md", err, journal)
}

// q3BundleProvider serves the activation bundle of a successor epoch from this node's own committed old tip, or as the journal staged it.
type q3BundleProvider struct {
	cm q3EvidenceHolder
	rt *q3active.Runtime
}

// q3EvidenceHolder is what the provider asks of the consensus manager: this node's own evidence of the activation into an epoch.
type q3EvidenceHolder interface {
	Q3ActivationEvidence(epoch uint64) (q3format.Link, *abdrc.CommittedBlock, []byte, error)
}

func (p q3BundleProvider) Q3Bundle(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
	// an activation this node has already staged is served from the journal: once the roots have moved on, the committed tree no longer
	// holds the old tip its live evidence needs. It is one indexed, cancellation-aware read, so a request for a historical or absent epoch
	// costs the same whatever the journal holds.
	if b, ok, err := p.rt.StagedBundleAt(ctx, epoch); err != nil || ok {
		return b, err
	}
	link, head, candidate, err := p.cm.Q3ActivationEvidence(epoch)
	if err != nil {
		return q3active.Bundle{}, err
	}
	return p.rt.BundleFor(link, head, candidate)
}

// installQ3Epochs activates every successor epoch up to the target, each from this node's own committed evidence when it holds it and
// otherwise from a root peer, and always through the runtime's journal: nothing a peer serves is trusted before the runtime has verified
// it against the history and every participant has installed it.
//
// A root that does not hold the committed checkpoint itself waits for a peer that does (#1080): see awaitFromRootPeers.
//
// A voter of an epoch that endorses final handoffs (#1493) does not wait here: every old member that waits is a vote less for the endorsement, or for the
// certificate that makes the handoff final, and all of them may have been restarted with the same target. It asks its peers once, and with the in-process
// switch it then starts in the installed epoch, installs when it has the package itself or a peer serves it, and goes on to the target (#1611).
//
// Nothing is installed and nothing is signed while this root's own signing history says it must not be, and that fence is checked before every epoch and
// before every resume -- never only where a fetch failed, because a bundle that arrives later would otherwise walk straight past a conflict that was
// already confirmed.
func installQ3Epochs(ctx context.Context, log *slog.Logger, host handoffdelivery.Host, peers []peer.AddrInfo, rt *q3active.Runtime, cm *consensus.ConsensusManager,
	target uint64, retry installRetry, inProcessSwitch bool, faults *signingFaultLog) error {
	provider := q3BundleProvider{cm: cm, rt: rt}
	return installQ3EpochsInto(ctx, log, host, peers, q3installTarget{cm: cm, rt: rt, peerEvidence: func(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
		return awaitFromRootPeers(ctx, retry, peers, func(ctx context.Context, id peer.ID) (q3active.Bundle, error) {
			return q3delivery.Request(ctx, host, id, epoch)
		}, rt.Authenticate, installWaitLogger(log, "activation", epoch))
	}}, provider.Q3Bundle, target, retry, inProcessSwitch, faults)
}

// q3Installer is everything the installation loop drives, so that its ordering -- the fence, then the evidence, then the install, then the fence
// again before it resumes -- is testable without a runtime and a consensus manager.
type q3Installer interface {
	signingState
	// InstalledEpoch is the epoch this root runs in now.
	InstalledEpoch() uint64
	// MayResumeInInstalledEpoch says this root's key is in the installed epoch's roster, so it can run there and vote while the successor is
	// fetched: waiting for the successor would keep back votes the chain needs (#1493, #1611). The roster is the only thing that answers it, and a
	// roster this start cannot read is an error: the start then stays fenced instead of resuming on a lookup that is not evidence.
	MayResumeInInstalledEpoch() (bool, error)
	// PeerEvidence is a verified certificate-bearing activation another root serves for the epoch, used for the comparison a resume needs before it
	// votes again (#1611). It asks the peers, authenticates every answer against this root's own history and returns the first that does.
	PeerEvidence(context.Context, uint64) (q3active.Bundle, error)
	// Authenticate verifies a peer's activation against this root's own history without staging anything.
	Authenticate(q3active.Bundle) error
	// Activate installs a chosen activation through the runtime's journal.
	Activate(context.Context, q3active.Bundle) error
	// Await blocks until the in-process switch has installed the target.
	Await(uint64)
}

// q3installTarget is the manager and the runtime of a start, as the installation loop drives them.
type q3installTarget struct {
	cm *consensus.ConsensusManager
	rt *q3active.Runtime
	// peerEvidence asks the root peers for a verified activation of an epoch (q3delivery, authenticated against this root's own history).
	peerEvidence func(context.Context, uint64) (q3active.Bundle, error)
}

func (t q3installTarget) CheckSigningContinuity() error { return t.cm.CheckSigningContinuity() }
func (t q3installTarget) SigningConflict(c *drctypes.QuorumCert) error {
	return t.cm.SigningConflict(c)
}
func (t q3installTarget) HighestSignedRound() uint64 { return t.cm.HighestSignedRound() }
func (t q3installTarget) SigningKey() string         { return t.cm.NodeID() }
func (t q3installTarget) SigningEvidence(c *drctypes.QuorumCert) (string, string) {
	return t.cm.SigningEvidence(c)
}
func (t q3installTarget) CommittedPosition() (uint64, uint64) { return t.cm.CommittedPosition() }
func (t q3installTarget) InstalledEpoch() uint64              { return t.cm.InstalledRootEpoch() }
func (t q3installTarget) MayResumeInInstalledEpoch() (bool, error) {
	return t.cm.IsMemberOfInstalledEpoch()
}
func (t q3installTarget) PeerEvidence(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
	if t.peerEvidence == nil {
		return q3active.Bundle{}, errors.New("this start has no root peer to compare a certificate with")
	}
	return t.peerEvidence(ctx, epoch)
}
func (t q3installTarget) Authenticate(b q3active.Bundle) error { return t.rt.Authenticate(b) }
func (t q3installTarget) Activate(ctx context.Context, b q3active.Bundle) error {
	return t.rt.Activate(ctx, b)
}
func (t q3installTarget) Await(target uint64) { t.cm.AwaitEpoch(target) }

func installQ3EpochsInto(ctx context.Context, log *slog.Logger, host handoffdelivery.Host, peers []peer.AddrInfo, target q3Installer,
	own func(context.Context, uint64) (q3active.Bundle, error), want uint64, retry installRetry, inProcessSwitch bool, faults *signingFaultLog) error {
	installed := target.InstalledEpoch()
	for epoch := installed + 1; epoch <= want; epoch++ {
		// before this root can sign in any epoch: a conflict confirmed earlier is durable, so a restart with a bundle in hand is no way around it
		if err := holdSigning(ctx, log, target, faults, retry); err != nil {
			return err
		}
		member, err := target.MayResumeInInstalledEpoch()
		if err != nil {
			// eligibility that cannot be read is not a vote this root may cast: the start reports it instead of resuming
			return err
		}
		bundle, wait, err := q3InstallBundle(ctx, log, epoch, own, retry, member, inProcessSwitch, func(ctx context.Context, retry installRetry) (q3active.Bundle, error) {
			// each answer is authenticated against this root's history and install checks before it is chosen (Authenticate stages
			// nothing), so one peer serving an invalid bundle cannot mask a later honest one; Activate then re-verifies the chosen one
			return awaitFromRootPeers(ctx, retry, peers, func(ctx context.Context, id peer.ID) (q3active.Bundle, error) {
				return q3delivery.Request(ctx, host, id, epoch)
			}, target.Authenticate, installWaitLogger(log, "activation", epoch))
		})
		if err != nil {
			return err
		}
		if wait {
			// the temporary fence: the epoch to vote in is chosen, but nothing may be signed until the retained signing state is intact and at least
			// one other root has served a certificate for that epoch that does not contradict it (#1611). No peer answering is not a comparison: the
			// root stays up and fenced, and asks again.
			if err := holdSigning(ctx, log, target, faults, retry); err != nil {
				return err
			}
			if err := compareBeforeResume(ctx, log, target, faults, installed, retry); err != nil {
				return err
			}
			target.Await(want)
			return nil
		}
		if err := conflictOnInstallation(ctx, log, target, faults, epoch, bundle); err != nil {
			return err
		}
		if err := target.Activate(ctx, bundle); err != nil {
			return fmt.Errorf("install activation of epoch %d: %w", epoch, err)
		}
	}
	return nil
}

// signingState is what the start asks of the consensus manager about this root's own signing history before it may sign again (#1611).
type signingState interface {
	// CheckSigningContinuity reads the retained state: nil when it may sign, consensus.ErrSigningConflict when it must not, and
	// consensus.ErrSigningUnavailable when it cannot be read yet.
	CheckSigningContinuity() error
	// SigningConflict compares a certificate a peer served with the retained state.
	SigningConflict(*drctypes.QuorumCert) error
	HighestSignedRound() uint64
	CommittedPosition() (epoch, round uint64)
	// SigningKey names the signing key this root signs with, as the peer identity that serves it: a conflict record is bound to it.
	SigningKey() string
	// SigningEvidence renders both sides of a conflict with a certificate for the operator's record.
	SigningEvidence(*drctypes.QuorumCert) (ours, theirs string)
}

// signingFaultAction is the operator instruction recorded with a conflict.
const signingFaultAction = "keep this root stopped and re-provision it from the operator's records; do not restore an older copy of its home. " +
	"Clearing the conflict lets it sign again, so clear it only when the retained signing state is the original one"

// holdSigning refuses to go on while this root's own signing history says it must not sign: a conflict an operator has not cleared is durable (#1611),
// and a retained state that cannot be read is retried rather than trusted. It returns when the root may go on, and the error of the process when this
// root stops first.
func holdSigning(ctx context.Context, log *slog.Logger, cm signingState, faults *signingFaultLog, retry installRetry) error {
	if faults == nil {
		return errors.New("the signing conflict record is not open: this root cannot establish that it may sign")
	}
	for attempt := 1; ; attempt++ {
		active, err := faults.Active()
		if err != nil {
			log.Error("the signing conflict record cannot be read: this root signs nothing", "path", faults.Path(), "error", err)
			if err := retryBackoff(ctx, retry, attempt); err != nil {
				return err
			}
			continue
		}
		if active != nil {
			reportSigningFault(log, faults, active, cm.SigningKey())
			if err := faults.awaitClear(ctx, log, active); err != nil {
				return err
			}
			continue
		}
		if err := cm.CheckSigningContinuity(); err != nil {
			if errors.Is(err, consensus.ErrSigningConflict) {
				decided, derr := faults.Decided(faultFromState(cm, err))
				if derr != nil {
					return fmt.Errorf("reading the signing conflict record: %w", derr)
				}
				if decided {
					log.Info("this root's retained signing state still differs from what was recorded, and an operator has already cleared that conflict: it signs again")
					return nil
				}
				f, rerr := faults.Record(faultFromState(cm, err))
				if rerr != nil {
					return fmt.Errorf("recording the signing conflict: %w", rerr)
				}
				log.Error("this root's retained signing state cannot be used: it signs nothing until an operator clears it", "error", err,
					"id", f.ID, "path", faults.Path())
				if err := faults.awaitClear(ctx, log, &f); err != nil {
					return err
				}
				continue
			}
			log.Warn("this root's retained signing state cannot be read yet: it signs nothing while that lasts", "attempt", attempt, "error", err)
			if err := retryBackoff(ctx, retry, attempt); err != nil {
				return err
			}
			continue
		}
		return nil
	}
}

// conflictOnInstallation compares the certificate of the activation this root is about to install with its retained signing state, before the
// installation makes it a signer of the new epoch. A conflict is recorded and fenced, and nothing is installed.
func conflictOnInstallation(ctx context.Context, log *slog.Logger, cm signingState, faults *signingFaultLog, epoch uint64, bundle q3active.Bundle) error {
	if bundle.Snapshot == nil || bundle.Snapshot.CommitQc == nil {
		return nil
	}
	if faults == nil {
		return errors.New("the signing conflict record is not open: this activation cannot be compared and is not installed")
	}
	for attempt := 1; ; attempt++ {
		err := cm.SigningConflict(bundle.Snapshot.CommitQc)
		switch {
		case err == nil:
			return nil
		case !errors.Is(err, consensus.ErrSigningConflict):
			// an unreadable comparison is not a favourable one: the installation waits, and the root signs nothing meanwhile
			log.Warn("the certificate of the activation cannot be compared with the retained signing state yet: the installation waits", "epoch", epoch,
				"attempt", attempt, "error", err)
			if rerr := retryBackoff(ctx, installRetry{first: time.Second, max: time.Minute}, attempt); rerr != nil {
				return rerr
			}
			continue
		}
		candidate := faultFromCertificate(cm, epoch, bundle.Snapshot.CommitQc, err)
		if decided, derr := faults.Decided(candidate); derr != nil {
			return fmt.Errorf("reading the signing conflict record: %w", derr)
		} else if decided {
			// the operator has already judged this certificate against this state: the judgment stands, and the installation goes on
			log.Info("the certificate of the activation contradicts the retained state, and an operator has already cleared that conflict", "epoch", epoch)
			return nil
		}
		f, rerr := faults.Record(candidate)
		if rerr != nil {
			return fmt.Errorf("recording the signing conflict: %w", rerr)
		}
		// the conflict is durable before anything is logged or retried; holdSigning reports it once with the evidence and the operator action
		log.Error("the certificate of the activation contradicts this root's retained signing state: it is not installed", "id", f.ID, "epoch", epoch,
			"path", faults.Path())
		if herr := holdSigning(ctx, log, cm, faults, installRetry{first: time.Second, max: time.Minute}); herr != nil {
			return herr
		}
		// the operator cleared the conflict: they have decided that the retained state is the original one, which is exactly what overrules the
		// comparison here. Comparing again would fence the root on the same certificate for ever.
		return nil
	}
}

// compareBeforeResume asks the root peers for a certificate of the epoch this root is about to vote in, and compares it with the retained signing
// state before the start returns and the manager's first round begins (#1611). A resume rests on the original home; this only ever forbids, and an
// unreadable comparison or no answering peer keeps the root fenced and asking, never resumed.
func compareBeforeResume(ctx context.Context, log *slog.Logger, target q3Installer, faults *signingFaultLog, epoch uint64, retry installRetry) error {
	if faults == nil {
		return errors.New("the signing conflict record is not open: this root cannot establish that it may vote again")
	}
	for attempt := 1; ; attempt++ {
		bundle, err := target.PeerEvidence(ctx, epoch)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			log.Warn("no root peer served a certificate of the installed epoch to compare this root's retained signing state with: it stays fenced",
				"epoch", epoch, "attempt", attempt, "error", err)
			if rerr := retryBackoff(ctx, retry, attempt); rerr != nil {
				return rerr
			}
			continue
		}
		if bundle.Snapshot == nil || bundle.Snapshot.CommitQc == nil {
			// an authenticated activation always carries the certificate that committed it; one that does not is not a comparison
			log.Warn("a root peer served an activation without its commit certificate: this root stays fenced", "epoch", epoch)
			if rerr := retryBackoff(ctx, retry, attempt); rerr != nil {
				return rerr
			}
			continue
		}
		switch err := target.SigningConflict(bundle.Snapshot.CommitQc); {
		case err == nil:
			log.Info("a root peer's certificate of the installed epoch does not contradict this root's retained signing state: it may vote in it again",
				"epoch", epoch)
			return nil
		case !errors.Is(err, consensus.ErrSigningConflict):
			log.Warn("a root peer's certificate cannot be compared with the retained signing state yet: this root stays fenced", "epoch", epoch,
				"attempt", attempt, "error", err)
			if rerr := retryBackoff(ctx, retry, attempt); rerr != nil {
				return rerr
			}
		default:
			candidate := faultFromCertificate(target, epoch, bundle.Snapshot.CommitQc, err)
			if decided, derr := faults.Decided(candidate); derr != nil {
				return fmt.Errorf("reading the signing conflict record: %w", derr)
			} else if decided {
				log.Info("a root peer's certificate contradicts the retained state, and an operator has already cleared that conflict", "epoch", epoch)
				return nil
			}
			f, rerr := faults.Record(candidate)
			if rerr != nil {
				return fmt.Errorf("recording the signing conflict: %w", rerr)
			}
			log.Error("a root peer's certificate contradicts this root's retained signing state: it signs nothing until an operator clears it",
				"id", f.ID, "epoch", epoch, "error", err, "path", faults.Path())
			if herr := faults.awaitClear(ctx, log, &f); herr != nil {
				return herr
			}
			return nil // cleared: the caller compares again before it resumes
		}
	}
}

// reportSigningFault writes the one log line that names the conflict an operator has to look at, and says so plainly when the record names another
// key than this root's: a restored home must not look like a conflict of the key that now runs here.
func reportSigningFault(log *slog.Logger, faults *signingFaultLog, f *rootSigningFault, key string) {
	log.Error("a signing conflict is recorded for this root: it signs nothing until an operator clears it", "id", f.ID, "key", f.Key,
		"epoch", f.Epoch, "round", f.Round, "highestSignedRound", f.HighestSignedRound, "ours", f.Ours, "theirs", f.Theirs, "evidence", f.Evidence,
		"action", f.Action, "path", faults.Path())
	if key != "" && f.Key != "" && f.Key != key {
		log.Error("the record was written for another signing key than this root's: check which home this is. This root stays fenced", "recorded", f.Key,
			"thisRoot", key, "path", faults.Path())
	}
}

// faultFromState is the durable record of a conflict this root found in its own retained state.
func faultFromState(cm signingState, err error) rootSigningFault {
	epoch, round := cm.CommittedPosition()
	return rootSigningFault{Key: cm.SigningKey(), Kind: "retained state", Epoch: epoch, Round: round, HighestSignedRound: cm.HighestSignedRound(),
		Evidence: err.Error(), Action: signingFaultAction}
}

// faultFromCertificate is the durable record of a conflict between a certificate a peer served and this root's retained signing state.
func faultFromCertificate(cm signingState, epoch uint64, cert *drctypes.QuorumCert, err error) rootSigningFault {
	ours, theirs := cm.SigningEvidence(cert)
	round, evidence := uint64(0), err.Error()
	if cert != nil && cert.VoteInfo != nil {
		round = cert.VoteInfo.RoundNumber
		evidence = fmt.Sprintf("%s: a certificate for epoch %d round %d names this root", err, cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber)
	}
	return rootSigningFault{Key: cm.SigningKey(), Kind: "peer certificate", Epoch: epoch, Round: round, HighestSignedRound: cm.HighestSignedRound(),
		Ours: ours, Theirs: theirs, Evidence: evidence, Action: signingFaultAction}
}

// retryBackoff waits before the next attempt of a start that may not go on yet.
func retryBackoff(ctx context.Context, retry installRetry, attempt int) error {
	d := retry.first
	if d <= 0 {
		d = time.Second
	}
	for i := 1; i < attempt && (retry.max <= 0 || d < retry.max); i++ {
		d *= 2
	}
	if retry.max > 0 && d > retry.max {
		d = retry.max
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// neededVoterFetch bounds the one time a voter of the installed epoch asks its peers before it starts, so that slow peers do not keep its votes back.
const neededVoterFetch = 10 * time.Second

// q3InstallBundle is the bundle a start installs epoch from: this root's own, else a peer's. wait is true when there is none yet, this root's key is in the
// installed epoch's roster and it switches in process: it then starts in the installed epoch and votes there, and the switch installs the successor when the
// evidence exists (ConsensusManager.IsMemberOfInstalledEpoch, #1611).
//
// The three outcomes are separate. A bundle this root holds is installed whatever its role. A refusal that says this root holds nothing for the epoch is
// absence: the peers are asked, whatever the role and whether or not the switch is on, because an activation a peer serves is authenticated against this
// root's own history before anything is staged. A refusal that says something this root holds is wrong is terminal, and no peer is asked (#1611): the
// local state wins, and the start reports it.
func q3InstallBundle(ctx context.Context, log *slog.Logger, epoch uint64, own func(context.Context, uint64) (q3active.Bundle, error), retry installRetry, member, inProcessSwitch bool,
	fromPeers func(context.Context, installRetry) (q3active.Bundle, error)) (bundle q3active.Bundle, wait bool, err error) {
	if bundle, err = own(ctx, epoch); classifyQ3Evidence(err) != q3EvidenceAbsent {
		if err != nil {
			return q3active.Bundle{}, false, fmt.Errorf("this root's own evidence of the activation of epoch %d cannot be used: %w", epoch, err)
		}
		return bundle, false, nil
	}
	ownErr := err
	needed := member && inProcessSwitch
	fetch := ctx
	if needed {
		var done context.CancelFunc
		fetch, done = context.WithTimeout(ctx, neededVoterFetch)
		defer done()
		retry.wait = 0
	}
	bundle, fetchErr := fromPeers(fetch, retry)
	switch {
	case fetchErr == nil:
		return bundle, false, nil
	case needed && ctx.Err() == nil:
		log.Warn("no complete activation is available yet: starting in the installed epoch, which needs this root's votes; the switch follows in process",
			"target", epoch, "error", errors.Join(ownErr, fetchErr))
		return q3active.Bundle{}, true, nil
	case member && !inProcessSwitch:
		fetchErr = errors.Join(fetchErr, fmt.Errorf("this root must run in the old epoch until the activation exists (start it without --install-handoff-epoch): %w", ownErr))
	}
	return q3active.Bundle{}, false, fmt.Errorf("no root peer served verified activation of epoch %d: %w", epoch, errors.Join(fetchErr, ownErr, errNoQ3Bundle))
}

// q3EvidenceClass is what this root's own answer to an installation says: it holds the evidence, it holds nothing yet, or something it holds is wrong.
type q3EvidenceClass int

const (
	q3EvidenceHeld q3EvidenceClass = iota
	q3EvidenceAbsent
	q3EvidenceTerminal
)

// classifyQ3Evidence separates a refusal that a peer can make good from one that it cannot. Absence is a state of this root's store, not a verdict on
// the epoch: no committed handoff into it yet, a codec 4 endorsement that is still pending, or nothing retained at all. Everything else -- a retained
// certificate that does not verify, a committed record that does not decode, a body or receipt set that is not the committed one, an I/O error, a
// configuration the start cannot read -- is this root's own fault, and fetching from a peer would only hide it.
func classifyQ3Evidence(err error) q3EvidenceClass {
	switch {
	case err == nil:
		return q3EvidenceHeld
	case errors.Is(err, consensus.ErrQ3CertificateInvalid), errors.Is(err, consensus.ErrQ3CommittedRecordInvalid):
		return q3EvidenceTerminal
	case errors.Is(err, consensus.ErrQ3EvidenceAbsent), errors.Is(err, handoff.ErrNotEndorsed):
		return q3EvidenceAbsent
	default:
		return q3EvidenceTerminal
	}
}

var errNoQ3Bundle = errors.New("activation bundle unavailable")

// installWaitLogger reports an install that waits for a root peer: the first refusal, then about every tenth, so a long wait is visible
// without a line per attempt.
func installWaitLogger(log *slog.Logger, what string, epoch uint64) func(int, error) {
	if log == nil {
		return nil
	}
	return func(attempt int, err error) {
		if attempt == 1 || attempt%10 == 0 {
			log.Info("no root peer serves the "+what+" of the epoch yet: asking again (#1080)", "epoch", epoch, "attempt", attempt, "error", err)
		}
	}
}

// rootHandoffQ3Planner is the V3 plan of the operator endpoint, implemented by a manager wired to a verified Q3 history.
type rootHandoffQ3Planner interface {
	PlanHandoffV3(*types.RootTrustBaseV1, *assignment.Proposal, []byte) (abdrc.HandoffApprovalMsg, error)
}

// rootQ3CandidateResponse is a V3 candidate for the operator to collect readiness receipts over.
type rootQ3CandidateResponse struct {
	Body              hex.Bytes `json:"body"`
	Candidate         hex.Bytes `json:"candidate"`
	CandidatePreimage hex.Bytes `json:"candidatePreimage,omitempty"`
	Attempt           uint64    `json:"attempt"`
	ActivationRound   uint64    `json:"activationRound"`
}

// rootQ3CandidateHandler returns the candidate PlanV3Candidate derives from this validator's committed state. It registers nothing.
func rootQ3CandidateHandler(operator interface {
	PlanV3Candidate(*types.RootTrustBaseV1, *assignment.Proposal) (consensus.V3Candidate, error)
}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !localOperatorRequest(w, r) {
			return
		}
		var request rootHandoffPlanRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request) != nil {
			http.Error(w, "invalid candidate request", http.StatusBadRequest)
			return
		}
		c, err := operator.PlanV3Candidate(request.NextTrustBase, request.EVMAssignment)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnprocessableEntity)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rootQ3CandidateResponse{Body: c.Body.Encode(), Candidate: c.Candidate[:], CandidatePreimage: c.CandidatePreimage,
			Attempt: c.Attempt, ActivationRound: c.ActivationRound})
	}
}

// rootQ3StageRequest hands a root the candidate another validator derived.
type rootQ3StageRequest struct {
	Body      hex.Bytes `json:"body"`
	Candidate hex.Bytes `json:"candidate"`
	Attempt   uint64    `json:"attempt"`
	Preimage  hex.Bytes `json:"preimage,omitempty"` // the coupled candidate's canonical preimage; empty for a root-only change
}

// rootQ3StageHandler stages a candidate on this validator.
func rootQ3StageHandler(operator interface {
	StageV3Candidate(body []byte, candidate [32]byte, attempt uint64, preimage []byte) error
}) http.HandlerFunc {
	return q3Endpoint(func(_ context.Context, raw json.RawMessage) (any, error) {
		var req rootQ3StageRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, err
		}
		if len(req.Candidate) != 32 {
			return nil, errors.New("the candidate digest is not 32 bytes")
		}
		var digest [32]byte
		copy(digest[:], req.Candidate)
		if err := operator.StageV3Candidate(req.Body, digest, req.Attempt, req.Preimage); err != nil {
			return nil, err
		}
		return struct{}{}, nil
	})
}

// selectRootQ3RequestHistory selects the view-aware request branch from this root's verified history: a shard's requests are counted
// under the request view of the assignment the history activated for it (weighted for a coupled V3 assignment), never under the committed
// ShardInfo that may lag behind an activation. The anchor of a shard is its genesis configuration, the committed candidates are the
// manager's retained ones.
//
// Only a root whose verified history holds an activation selects it. Until then every shard is unit-weighted and the committed ShardInfo
// is the right (and only) context; the view-aware branch needs a certified parent state, which a shard does not have before its first
// certificate, so selecting it at genesis would refuse the very first blocks.
//
// The same history judges the request authority of a successor at H from the start, the first H included (SetSuccessorRequestHistory).
func selectRootQ3RequestHistory(rt *q3active.Runtime, cm *consensus.ConsensusManager, orchestration *partitions.Orchestration, network uint64) error {
	h, err := rt.RequestHistory(q3active.RequestHistoryConfig{Candidates: cm,
		Anchor: func(p types.PartitionID, s types.ShardID) (*types.PartitionDescriptionRecord, error) {
			return orchestration.ShardConfigByEpoch(p, s, 0)
		}, HashAlg: crypto.SHA256, Network: network, Version: q3RequestProtocolVersion})
	if err != nil {
		return fmt.Errorf("q3 request history: %w", err)
	}
	cm.SetSuccessorRequestHistory(h)
	if !rootQ3HasActivation(rt) {
		return nil
	}
	return cm.SelectRequestHistory(h)
}

// rootQ3HasActivation reports whether the verified history holds an activated epoch beyond the genesis one.
func rootQ3HasActivation(rt *q3active.Runtime) bool {
	_, ok := rt.Activated(2)
	return ok
}

// q3RequestProtocolVersion is the certified request protocol version the request contexts are labelled with.
const q3RequestProtocolVersion = 1
