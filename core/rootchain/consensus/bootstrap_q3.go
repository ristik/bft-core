package consensus

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrNotVerifiedEpoch is returned when an epoch is installed from an entry that is not a verified V3 activation: a legacy entry,
	// a zero entry, or one whose activation record the history did not mint.
	ErrNotVerifiedEpoch = errors.New("epoch is not a verified Q3 activation")
	// ErrStaleRootDatabase is returned when the root's safety record is behind an installation the journal holds as finished.
	ErrStaleRootDatabase = errors.New("the root database is older than the installed epoch")
	// ErrNotStopped is returned when an epoch is installed into a manager that is not the stopped profile-2 consensus the install
	// requires.
	ErrNotStopped = errors.New("epoch genesis requires stopped profile-2 consensus")
	// ErrQ3Candidate is returned for a V3 install whose candidate is not the one the committed record binds: a root-only record
	// installed with an assignment, an assignment record installed without or with another one, or a candidate that does not derive
	// the weighted coupled assignment the verified entry activates.
	ErrQ3Candidate = errors.New("the Q3 install's candidate is not the committed one")
	// ErrNoCheckpoint is returned for a V3 install whose handoff snapshot is absent or holds no shards: there is no committed
	// checkpoint to verify or to anchor the epoch on.
	ErrNoCheckpoint = errors.New("handoff snapshot is not a checkpoint")
)

// checkedQ3Epoch is what checkVerifiedEpoch established and InstallVerifiedEpoch installs from.
type checkedQ3Epoch struct {
	v          handoffmodel.VerifiedHandoff
	g          handoffstate.EpochGenesis
	cfg        q3format.ProtocolConfig
	oldID      []byte
	oldSigning votesig.Config
	state      *checkpoint.State // the verified state at H, on a chain of the checkpoint profile
}

// CheckVerifiedEpoch runs InstallVerifiedEpoch's checks of the bundle itself, and writes nothing: the candidate against the committed
// record, the old epoch's commit proof under its own keys and scheme, the snapshot against the proof and this root's shard configurations, and a coupled assignment against this
// store's committed history. The checks of this root's own durable state (the epoch-anchor safety record, the trust store's binding)
// stay in the install. An install that fetches its bundle from a root peer runs it on each answer (with the history's
// authentication, q3active.Runtime.Authenticate), so a peer serving an invalid bundle is passed over for the next one instead of failing the
// install. It does not need a stopped manager; the install still re-runs every check.
func (x *ConsensusManager) CheckVerifiedEpoch(entry q3format.Entry, proof handoff.OldCommitProof, head *abdrc.CommittedBlock, candidate []byte) error {
	if x.params.NetworkProfileVersion != storage.ProfileHandoff {
		return fmt.Errorf("%w: not the handoff profile", ErrNotStopped)
	}
	_, err := x.checkVerifiedEpoch(entry, proof, head, candidate)
	return err
}

func (x *ConsensusManager) checkVerifiedEpoch(entry q3format.Entry, proof handoff.OldCommitProof, head *abdrc.CommittedBlock, candidate []byte) (checkedQ3Epoch, error) {
	v, g, ok := entry.Handoff()
	if !ok {
		return checkedQ3Epoch{}, ErrNotVerifiedEpoch
	}
	cfg, _ := entry.Config() // an entry with a handoff is an activation: it has its tuple
	switch {
	case len(candidate) == 0 && !entry.RootOnly(): // the committed candidate is an assignment: omitting its preimage must not turn it into a root-only install
		return checkedQ3Epoch{}, fmt.Errorf("%w: the committed candidate is not the root-only operator candidate", ErrQ3Candidate)
	case len(candidate) != 0 && entry.RootOnly():
		return checkedQ3Epoch{}, fmt.Errorf("%w: the committed candidate is the root-only operator candidate", ErrQ3Candidate)
	case len(candidate) != 0:
		// the whole chain record <- body <- change-record hash <- candidate digest <- preimage, the entry's own committee and the
		// mirrored coupling, under the weighted rules: nothing about the candidate is taken from the caller
		// (the version only labels the activation built to check)
		if _, err := storage.ActivationFromVerifiedV3(entry, v.Record, candidate, x.params.HashAlgorithm, 1); err != nil {
			return checkedQ3Epoch{}, errors.Join(ErrQ3Candidate, err)
		}
	}
	if head == nil || len(head.ShardInfo) == 0 {
		return checkedQ3Epoch{}, fmt.Errorf("%w: no shards", ErrNoCheckpoint)
	}
	old, err := x.trustBaseStore.GetByEpoch(v.Epoch)
	if err != nil {
		return checkedQ3Epoch{}, fmt.Errorf("old root trust lineage: %w", err)
	}
	oldID, err := old.Hash(crypto.SHA256)
	if err != nil {
		return checkedQ3Epoch{}, err
	}
	oldSigning, err := x.trustBaseStore.SigningConfig(v.Epoch)
	if err != nil {
		return checkedQ3Epoch{}, fmt.Errorf("old root trust lineage: %w", err)
	}
	verified, _, err := handoff.VerifyActivationProof(proof, old, oldSigning)
	if err != nil {
		return checkedQ3Epoch{}, fmt.Errorf("old handoff commit proof: %w", err)
	}
	if !bytes.Equal(verified.RecordID[:], v.RecordID) { // the record commits to its body, boundary and control state, and the proof's QC to its root
		return checkedQ3Epoch{}, fmt.Errorf("%w: the proof is not the one that activated the epoch", ErrNotVerifiedEpoch)
	}
	first := head.ShardInfo[0]
	if _, err := handoffdelivery.VerifySnapshot(proof, verified, head, first.Partition, first.Shard, first.ShardConfHash); err != nil {
		return checkedQ3Epoch{}, err
	}
	if err := CheckHandoffCheckpoint(proof, verified, head, x.orchestration, x.trustBaseStore.GetByEpoch); err != nil {
		return checkedQ3Epoch{}, err
	}
	// the whole unsigned successor entry, from the verified snapshot of H on a chain of the checkpoint profile, before anything is installed or stopped
	state, err := x.installedCheckpointState(proof, verified, head)
	if err != nil {
		return checkedQ3Epoch{}, fmt.Errorf("signed trust-base entry: %w", err)
	}
	if oldSigning.UTBFinal {
		if err := x.checkInstalledUTB(v.Epoch, oldSigning, proof, utb.FromProjection(entry.Projection()), state); err != nil {
			return checkedQ3Epoch{}, fmt.Errorf("signed trust-base entry: %w", err)
		}
	}
	if len(candidate) != 0 {
		if err := x.blockStore().ValidateCommittedAssignment(head, v.Record, entry.BodyEncoding(), candidate,
			func(epoch uint64) (storage.VerifiedActivation, bool) {
				if x.q3 == nil {
					return nil, false
				}
				return x.q3.Activated(epoch)
			}); err != nil {
			return checkedQ3Epoch{}, errors.Join(ErrQ3Candidate, err)
		}
	}
	return checkedQ3Epoch{v: v, g: g, cfg: cfg, oldID: oldID, oldSigning: oldSigning, state: state}, nil
}

// InstallVerifiedEpoch installs the first epoch of a Q3 activation. Every fact it installs (the epoch, its weights and threshold,
// the activation boundary, the anchor identity and the signing configuration) is taken from the verified history's entry, never
// from the proof, the snapshot or the caller: the proof and the native snapshot are only re-authenticated against that entry. The
// old epoch's commit is verified once more under its own epoch's scheme and keys, because the installer must not depend on
// what any other component checked.
//
// It is the V3 counterpart of InstallEpochBundle for a root-only handoff, with the same stopped-consensus precondition. It does
// not append to the V1/V2 recovery history (that store holds no V3 body); the durable record is the Q3 history the caller retains,
// and the trust-base store accepts the projection only for a configuration the bound history holds (InstallVerified).
func (x *ConsensusManager) InstallVerifiedEpoch(entry q3format.Entry, proof handoff.OldCommitProof, head *abdrc.CommittedBlock, candidate []byte) (*rctypes.EpochAnchor, error) {
	if x.params.NetworkProfileVersion != storage.ProfileHandoff {
		return nil, fmt.Errorf("%w: not the handoff profile", ErrNotStopped)
	}
	// stopped: never started, or the worker stopped at an in-process epoch switch's barrier and quiesced (#1086)
	if x.pacemaker.GetCurrentRound() != 0 || x.workerRunning.Load() {
		return nil, fmt.Errorf("%w: consensus is running", ErrNotStopped)
	}
	c, err := x.checkVerifiedEpoch(entry, proof, head, candidate)
	if err != nil {
		return nil, err
	}
	v, g, cfg, oldID, oldSigning := c.v, c.g, c.cfg, c.oldID, c.oldSigning
	// the activation schedule's fence over the verified checkpoint, before the first durable write (safety read, trust entry, anchor)
	if err := x.FenceEpoch(g.Epoch, head); err != nil {
		return nil, err
	}
	projected := entry.Projection()
	projected.PreviousEntryHash = oldID
	signing := cfg.Signing()
	safetyStore, ok := x.blockStore().GetDB().(epochAnchorSafetyStore)
	if !ok {
		return nil, errors.New("durable epoch anchor safety store unavailable")
	}
	if existing, err := safetyStore.ReadEpochAnchorSafety(); err != nil {
		return nil, err
	} else if existing != nil && existing.Epoch >= g.Epoch && (existing.Epoch != g.Epoch || !bytes.Equal(existing.GenesisID, g.ID())) {
		return nil, rctypes.ErrEpochAnchor
	}
	endEntry := x.step.Phase("trustBaseEntryStore")
	err = x.retainInstalledUTB(v.Epoch, oldSigning, proof, utb.FromProjection(projected), c.state)
	endEntry()
	if err != nil {
		return nil, fmt.Errorf("signed trust-base entry: %w", err)
	}
	endTrust := x.step.Phase("trustBaseStore")
	newTrust, err := x.trustBaseStore.InstallVerified(projected, signing)
	endTrust()
	if err != nil {
		return nil, err
	}
	if len(candidate) != 0 { // retained before the anchor, which derives the activated configuration from the retained pair
		bodyID := entry.BodyID()
		endArtifacts := x.step.Phase("handoffArtifactsStore")
		err := x.blockStore().RetainHandoffArtifacts(bodyID[:], entry.BodyEncoding(), candidate)
		endArtifacts()
		if err != nil {
			return nil, fmt.Errorf("retain handoff candidate: %w", err)
		}
	}
	endAnchor := x.step.Phase("anchorStore")
	a, err := x.blockStore().InstallEpochAnchor(head, v, g)
	endAnchor()
	if err != nil {
		return nil, err
	}
	// the activated epoch is the old committee of any further handoff: its authority is the verified entry's, never a V2 body's
	if x.q3 != nil {
		bodyID := entry.BodyID()
		if err := x.blockStore().ConfigureHandoffV3Authority(newTrust, bodyID[:], x.q3.FreezeRules()); err != nil {
			return nil, fmt.Errorf("handoff authority of the activated epoch: %w", err)
		}
	}
	reqVerifier, err := NewIRChangeReqVerifier(x.params, x.blockStore())
	if err != nil {
		return nil, fmt.Errorf("successor request verifier: %w", err)
	}
	t2Timeouts, err := NewT2TimeoutGenerator(x.params)
	if err != nil {
		return nil, fmt.Errorf("successor T2 timeout generator: %w", err)
	}
	// the leader policy is a per-epoch property of the authenticated history, as in the V2 install: an epoch that activated the weighted
	// policy gets the weighted selector, every other the bootstrap one
	selector, err := newEpochLeader(x.trustBaseStore, g.Epoch, g.Start, newTrust.RootNodes,
		func() (Leader, error) { return newBootstrapLeader(x.leaderSelector, g.Start, newTrust.RootNodes) },
		func() (Leader, error) {
			return reputationLeader(x.params.NetworkProfileVersion, a, newTrust, x.trustBaseStore, func() leaderHeads { return x.blockStore() })
		})
	if err != nil {
		return nil, err
	}
	x.trustBase.Store(newTrust)
	x.handoffMu.Lock()
	x.handoffPlans = nil
	x.handoffIntent = nil
	x.handoffAborts = nil
	x.handoffMu.Unlock()
	x.leaderSelector = selector
	x.retained = nil // the shards resubmit under the successor: no root queue crosses an epoch
	carryRequestHistory(x.irReqVerifier, reqVerifier)
	x.irReqVerifier = reqVerifier
	x.t2Timeouts = t2Timeouts
	x.epochAnchor = a
	return a, nil
}

// RestoreVerifiedEpoch makes the signed trust-base entry of a finished installation durable again when this root's entry database does not hold it: the
// entry is in the package the journal keeps, and is verified like at the installation. The journal restores the epochs in order at a start, so a database
// restored from an older copy gets every missing entry from its own predecessor. Nothing else of a root is volatile, and a chain without the final-handoff
// rule has nothing to restore here.
func (x *ConsensusManager) RestoreVerifiedEpoch(entry q3format.Entry, proof handoff.OldCommitProof, head *abdrc.CommittedBlock, _ []byte) error {
	v, _, ok := entry.Handoff()
	if !ok {
		return ErrNotVerifiedEpoch
	}
	oldSigning, err := x.trustBaseStore.SigningConfig(v.Epoch)
	if err != nil || !oldSigning.UTBFinal {
		return err
	}
	old, err := x.trustBaseStore.GetByEpoch(v.Epoch)
	if err != nil {
		return err
	}
	verified, _, err := handoff.VerifyActivationProof(proof, old, oldSigning)
	if err != nil {
		return err
	}
	// the journal keeps the package's snapshot of H with the proof, so a restart derives the checkpoint entry from it again
	state, err := x.installedCheckpointState(proof, verified, head)
	if err != nil {
		return fmt.Errorf("signed trust-base entry of epoch %d: %w", entry.Epoch(), err)
	}
	if err := x.retainInstalledUTB(v.Epoch, oldSigning, proof, utb.FromProjection(entry.Projection()), state); err != nil {
		return fmt.Errorf("signed trust-base entry of epoch %d: %w", entry.Epoch(), err)
	}
	return nil
}

// HoldsVerifiedEpoch reports whether the manager's durable state is exactly the verified entry's installation: the trust-base
// store holds the entry's projection (members, exact weights, threshold, start) and the durable epoch-anchor record is that epoch's
// anchor, or a later epoch's, with a signing record that is not below it. A chain of the final-handoff rule also holds the epoch's signed entry. The install journal calls it to check, never to install.
//
// A database that is older than the journal's finished installation is refused, and is not brought forward by installing the epoch again: it does not know
// what the key has signed since it was written. An older copy of the same epoch cannot be told from the current one; only never restoring a root database
// protects against that.
func (x *ConsensusManager) HoldsVerifiedEpoch(entry q3format.Entry) error {
	_, g, ok := entry.Handoff()
	if !ok {
		return ErrNotVerifiedEpoch
	}
	have, err := x.trustBaseStore.GetByEpoch(entry.Epoch())
	if err != nil {
		return err
	}
	if !sameCommittee(have, entry.Projection()) {
		return fmt.Errorf("%w: the stored trust base of epoch %d is not the verified one", ErrNotVerifiedEpoch, entry.Epoch())
	}
	safetyStore, ok := x.blockStore().GetDB().(epochAnchorSafetyStore)
	if !ok {
		return errors.New("durable epoch anchor safety store unavailable")
	}
	anchor, err := safetyStore.ReadEpochAnchorSafety()
	if err != nil {
		return err
	}
	switch {
	case anchor == nil || (anchor.Epoch == g.Epoch && !bytes.Equal(anchor.GenesisID, g.ID())):
		return fmt.Errorf("%w: the durable epoch anchor is not epoch %d's", ErrNotVerifiedEpoch, entry.Epoch())
	case anchor.Epoch < g.Epoch:
		return fmt.Errorf("%w: the root database is of epoch %d and the installation of epoch %d is finished, the database is an older copy", ErrStaleRootDatabase, anchor.Epoch, g.Epoch)
	}
	voted, err := x.safety.storage.GetHighestVotedRound()
	if err != nil {
		return fmt.Errorf("reading highest voted round: %w", err)
	}
	if voted < anchor.Slot {
		return fmt.Errorf("%w: the highest voted round %d is below the anchor of epoch %d at %d", ErrStaleRootDatabase, voted, anchor.Epoch, anchor.Slot)
	}
	if signing, err := x.trustBaseStore.SigningConfig(g.Epoch - 1); err != nil {
		return err
	} else if signing.UTBFinal { // the entry was published with the installation (InstallVerifiedEpoch, RestoreVerifiedEpoch), and the next endorsement builds on it
		if x.utbStore == nil {
			return ErrUTBStoreMissing
		}
		if _, err := x.utbStore.Entry(g.Epoch); err != nil {
			return fmt.Errorf("the signed trust-base entry of epoch %d: %w", g.Epoch, err)
		}
	}
	return nil
}

// q3Activated reports whether the installed anchor is the anchor of an activated Q3 epoch of the verified history. An anchor that
// names an activated epoch but another genesis identity is not: it falls through to the V2 lineage check and fails there.
func q3Activated(a Q3Authority, anchor *rctypes.EpochAnchor) bool {
	if a == nil || anchor == nil {
		return false
	}
	entry, _ := a.Activated(anchor.Epoch) // not an activation: a zero entry, which has no handoff
	_, g, ok := entry.Handoff()
	return ok && bytes.Equal(g.ID(), anchor.GenesisID)
}

// sameCommittee compares two root trust bases by what authenticates with them: network, epoch, start, exact weights and keys in
// order, and the threshold.
func sameCommittee(a, b *basetypes.RootTrustBaseV1) bool {
	if a == nil || b == nil || a.NetworkID != b.NetworkID || a.Epoch != b.Epoch || a.EpochStart != b.EpochStart ||
		a.QuorumThreshold != b.QuorumThreshold || len(a.RootNodes) != len(b.RootNodes) {
		return false
	}
	for i, n := range a.RootNodes {
		m := b.RootNodes[i]
		if n == nil || m == nil || n.NodeID != m.NodeID || n.Stake != m.Stake || !bytes.Equal(n.SigKey, m.SigKey) {
			return false
		}
	}
	return true
}

// pinnedFreezeRules checks that storage and the history select the same protocol.
func pinnedFreezeRules(q3 Q3Authority) (q3format.ProtocolConfig, storage.V3FreezeRules, error) {
	cfg, err := q3.ProtocolConfig()
	if err != nil {
		return cfg, nil, fmt.Errorf("load pinned handoff protocol: %w", err)
	}
	rules := q3.FreezeRules()
	if rules == nil || rules.Derived() != cfg.Derived() {
		return cfg, nil, fmt.Errorf("%w: Freeze authority does not implement pinned revision %d", storage.ErrFreezeV3Disabled, cfg.Revision)
	}
	return cfg, rules, nil
}

// configureHandoffAuthorities gives a profile-3 block store the authority that orders its handoffs, from the committee it runs in: the
// genesis committee (no installed anchor) orders V2 handoffs or, when Q3 is configured, only the first V3 activation; the first epoch of a Q3
// activation orders V3 successors only; any other anchored epoch takes the verified lineage's V2 authority. Startup and the replacement
// store of a state-import recovery both use it, so a recovered root cannot lose a rule the started one has.
func configureHandoffAuthorities(bs *storage.BlockStore, tb *basetypes.RootTrustBaseV1, anchor *rctypes.EpochAnchor, q3 Q3Authority, history *trusthistorystore.Store) error {
	var cfg q3format.ProtocolConfig
	var freeze storage.V3FreezeRules
	if q3 != nil {
		var err error
		cfg, freeze, err = pinnedFreezeRules(q3)
		if err != nil {
			return err
		}
	}
	if cfg.Derived() {
		if err := bs.ValidateInstalledPrepareFreezeCadence(); err != nil {
			return err
		}
	}
	switch {
	case anchor == nil:
		if err := bs.ConfigureHandoffAuthority(tb); err != nil {
			return fmt.Errorf("handoff authority: %w", err)
		}
		if q3 != nil { // the genesis committee orders the first V3 activation, and no V2 handoff
			if err := bs.EnableV3Freeze(freeze); err != nil {
				return fmt.Errorf("handoff authority: %w", err)
			}
		}
	case q3Activated(q3, anchor):
		// The anchor is the first epoch of a Q3 activation: its lineage is the verified history, and the V2 handoff authority has no
		// body to be built from. Its authority is the verified entry's: the activated epoch orders V3 successors only.
		entry, ok := q3.Activated(anchor.Epoch)
		if !ok {
			return ErrNotVerifiedEpoch
		}
		bodyID := entry.BodyID()
		if err := bs.ConfigureHandoffV3Authority(tb, bodyID[:], freeze); err != nil {
			return fmt.Errorf("handoff authority: %w", err)
		}
	default:
		if cfg.Derived() {
			return fmt.Errorf("%w: installed anchor is outside the revision-4 history", ErrNotVerifiedEpoch)
		}
		if history == nil {
			return fmt.Errorf("handoff authority lineage: %w", abdrc.ErrHistoricalTrustBase)
		}
		prior, err := history.ByEpoch(anchor.Epoch)
		if err != nil {
			return fmt.Errorf("handoff authority lineage: %w", err)
		}
		if err := bs.ConfigureHandoffV2Authority(tb, prior); err != nil {
			return fmt.Errorf("handoff authority: %w", err)
		}
	}
	return nil
}
