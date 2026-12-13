package consensus

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-go-base/types"
)

// UTBHandoffState is what the successor entry is derived from: the committed handoff record of the executed block, and the successor body the
// Freeze retained on every root.
type UTBHandoffState interface {
	HandoffCommittedAt(round, epoch uint64, rootHash []byte) (handoffstate.OrderedHandoffRecord, bool, error)
	FinalHandoff(block *drctypes.BlockData) (handoffstate.OrderedHandoffRecord, bool, error)
	HandoffBody(id []byte) ([]byte, error)
}

// UTBSuccessor derives the unsigned successor trust-base entry of a committing vote, a certificate or a replay from the locally executed state only:
// the committed record of the committed round's executed block (the actual ActivationRound), the retained successor body (V2 or Q3, both through the
// one builder) and the finalized entry of the voting epoch. It returns nil, nil when that state holds no outgoing handoff of the epoch (including a
// later epoch whose control state still shows an earlier epoch's record). Anything unavailable is an error: no entry is guessed.
type UTBSuccessor struct {
	State    UTBHandoffState
	Previous func(epoch uint64) (*types.RootTrustBaseV2, error)
	// Profile is the chain's profile by its pinned tuple (ConsensusManager.utbProfile), the one the installers use too. On the checkpoint profile the
	// state must give the checkpoint state at H (checkpointSource), or nothing is derived. Nil is a chain without the checkpoint profile.
	Profile func() (checkpoint.Profile, error)
}

var ErrUTBSuccessor = errors.New("successor trust-base entry cannot be derived")

// Entry matches SafetyModule's UTBSource and the storage binding's entry source.
func (s UTBSuccessor) Entry(committed *drctypes.RoundInfo, epoch uint64) ([]byte, error) {
	record, ok, err := s.State.HandoffCommittedAt(committed.RoundNumber, committed.Epoch, committed.CurrentRootHash)
	if err != nil {
		return nil, err
	}
	if !ok || record.Epoch != epoch {
		return nil, nil
	}
	return s.entryOf(record, committed.RoundNumber, committed.CurrentRootHash)
}

// FinalEntry is the entry a vote for block endorses in an epoch configured with Config.UTBFinal: the same derivation, once the block's own justification
// proves the handoff final (storage.FinalHandoff), and nil before. It matches SafetyModule's UTBFinalSource and the storage binding's entry source, so
// live voting, recovery and the check of a certificate decide with one function.
func (s UTBSuccessor) FinalEntry(block *drctypes.BlockData) ([]byte, error) {
	record, ok, err := s.State.FinalHandoff(block)
	if err != nil || !ok {
		return nil, err
	}
	// FinalHandoff has checked that the block's QC certifies the executed parent and that the seal keeps H's state: the parent holds that state. A block
	// without them gives no state, which a chain of the checkpoint profile refuses (entryOf); no other profile reads it.
	var root []byte
	if block.Qc != nil && block.Qc.LedgerCommitInfo != nil {
		root = block.Qc.LedgerCommitInfo.Hash
	}
	return s.entryOf(record, block.Qc.GetRound(), root)
}

// checkpointSource is a handoff state that can give the checkpoint state of an executed block (storage.BlockStore).
type checkpointSource interface {
	HandoffState(round uint64, rootHash []byte) (checkpoint.State, error)
}

// entryOf derives the unsigned entry from the ordered handoff record and, on a chain of the checkpoint profile, the executed state at H, which the block of
// round with state root rootHash holds (H itself or a block of its state-preserving suffix: a later seal gives the same bytes). Nothing of the certificate
// or the signers that commit or endorse it is in the entry.
func (s UTBSuccessor) entryOf(record handoffstate.OrderedHandoffRecord, round uint64, rootHash []byte) ([]byte, error) {
	raw, err := s.State.HandoffBody(record.NextBodyID)
	if err != nil || len(raw) == 0 {
		return nil, fmt.Errorf("%w: successor body of the committed record: %w", ErrUTBSuccessor, errors.Join(err, errors.New("not retained")))
	}
	var facts utb.SuccessorFacts
	if v2, err2 := storage.DecodeHandoffBody(raw); err2 == nil {
		if id := v2.Identity(); !bytes.Equal(id[:], record.NextBodyID) {
			return nil, fmt.Errorf("%w: the retained body is not the committed one", ErrUTBSuccessor)
		}
		facts = utb.FromBodyV2(v2, record.ActivationRound)
	} else if v3, err3 := q3format.DecodeBody(raw); err3 == nil {
		if id := v3.Identity(); !bytes.Equal(id[:], record.NextBodyID) {
			return nil, fmt.Errorf("%w: the retained body is not the committed one", ErrUTBSuccessor)
		}
		facts = utb.FromWeightSet(v3.Network, v3.Epoch, record.ActivationRound, v3.Members, v3.RootThreshold, v3.StateSummary, v3.ChangeRecordHash)
	} else {
		return nil, fmt.Errorf("%w: the retained body decodes as neither version: %w", ErrUTBSuccessor, errors.Join(err2, err3))
	}
	prev, err := s.Previous(record.Epoch)
	if err != nil {
		return nil, fmt.Errorf("%w: finalized entry of epoch %d: %w", ErrUTBSuccessor, record.Epoch, err)
	}
	profile, state := checkpoint.IntentSummary, (*checkpoint.State)(nil)
	if s.Profile != nil {
		if profile, err = s.Profile(); err != nil {
			return nil, fmt.Errorf("%w: the chain's profile: %w", ErrUTBSuccessor, err)
		}
	}
	if profile == checkpoint.Checkpoint {
		src, ok := s.State.(checkpointSource)
		if !ok {
			return nil, fmt.Errorf("%w: the handoff state cannot give the state at H", ErrUTBSuccessor)
		}
		at, err := src.HandoffState(round, rootHash)
		if err != nil {
			return nil, fmt.Errorf("%w: the state at H: %w", ErrUTBSuccessor, err)
		}
		if !bytes.Equal(at.Record.ID(), record.ID()) {
			return nil, fmt.Errorf("%w: the state at round %d holds another handoff record", ErrUTBSuccessor, round)
		}
		state = &at
	}
	entry, err := checkpoint.Successor(profile, prev, facts, state)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUTBSuccessor, err)
	}
	return entry.SigBytes()
}

// utbBindingFor is the contextual check of a block store's certificates: in a UTB epoch the certificate that must carry the endorsement (by the epoch's rule,
// the one that commits the handoff or one of a block whose justification proves it final) carries exactly the entry the store's own executed state implies,
// derived like the endorsement a vote makes.
func utbBindingFor(cfgOf func(uint64) (votesig.Config, error), blocks *storage.BlockStore, previous func(uint64) (*types.RootTrustBaseV2, error),
	profile func() (checkpoint.Profile, error)) storage.UTBBinding {
	source := UTBSuccessor{State: blocks, Previous: previous, Profile: profile}
	committing, final := storage.NewUTBBinding(cfgOf, source.Entry), storage.NewUTBFinalBinding(blocks.Block, source.FinalEntry)
	return func(qc *drctypes.QuorumCert) error {
		if qc != nil && qc.VoteInfo != nil {
			if cfg, err := cfgOf(qc.VoteInfo.Epoch); err == nil && cfg.UTBFinal {
				return final(qc)
			}
		}
		return committing(qc) // it reports a configuration error itself
	}
}

// utbRetentionFor is what a block store does with a certificate that carries an endorsement before it applies it. By the committing-vote rule the
// certificate commits the handoff, and its entry is appended to the permanent store at once. By the final rule the certificate itself is kept, as the
// second proof of the activation: the entry is published by the installation, when both proofs are durable (retainInstalledUTB).
func utbRetentionFor(cfgOf func(uint64) (votesig.Config, error), trust *trustbase.TrustBaseStore, blocks *storage.BlockStore, store *utbstore.Store, log *slog.Logger) storage.UTBRetention {
	return func(qc *drctypes.QuorumCert) error {
		cfg, err := cfgOf(qc.VoteInfo.Epoch)
		switch {
		case err != nil:
			return err
		case cfg.UTBFinal:
			return retainEndorsement(trust, cfg, blocks, qc, log)
		case store == nil:
			return nil
		}
		return appendUTB(store, qc.UTB)
	}
}

// retainEndorsement makes the certificate durable as the second proof of the activation, if an installation would accept it: it is verified with the same
// function, against the handoff the certified block's own justification proves final. The first usable one is kept. A certificate that is valid in consensus
// and not for an installation is not stored and not refused either, because the chain goes on and a later certificate endorses the same entry.
func retainEndorsement(trust *trustbase.TrustBaseStore, cfg votesig.Config, blocks *storage.BlockStore, qc *drctypes.QuorumCert, log *slog.Logger) error {
	block, err := blocks.Block(qc.GetRound())
	if err != nil {
		return err
	}
	record, final, err := blocks.FinalHandoff(block.BlockData)
	if err != nil || !final {
		return errors.Join(fmt.Errorf("%w: no final handoff precedes the endorsement", storage.ErrUTBBinding), err)
	}
	tb, err := trust.GetByEpoch(record.Epoch)
	if err != nil {
		return err
	}
	qc = handoff.StrictCertificate(qc, tb, cfg)
	if err := handoff.VerifyEndorsement(qc, record, block.RootHash, tb, cfg); err != nil {
		log.Warn("an endorsement certificate is not usable for an installation, a later one is awaited", "round", qc.GetRound(), "error", err)
		return nil
	}
	if have, err := usableEndorsement(blocks, record, block.RootHash, tb, cfg); err == nil && have != nil {
		return nil
	}
	return blocks.StoreHandoffEndorsement(qc)
}

// usableEndorsement is the retained endorsement certificate of the handoff if an installation accepts it, nil when there is none, and an error when the
// stored copy is not usable.
func usableEndorsement(blocks *storage.BlockStore, record handoffstate.OrderedHandoffRecord, root []byte, tb *types.RootTrustBaseV1, cfg votesig.Config) (*drctypes.QuorumCert, error) {
	qc, err := blocks.HandoffEndorsement(record.Epoch + 1)
	if err != nil || qc == nil {
		return nil, err
	}
	return qc, handoff.VerifyEndorsement(qc, record, root, tb, cfg)
}

// appendUTB appends the signed entry of an endorsement to the permanent store. The store verifies it strictly from its own predecessor, so an entry that
// does not extend the finalized chain is refused here.
func appendUTB(store *utbstore.Store, endorsement *drctypes.UTBCertificate) error {
	signed, err := utb.Signed(endorsement.Unsigned, endorsement.Signatures)
	if err != nil {
		return err
	}
	_, err = store.Append(signed)
	return err
}

// handoffEndorsement is the endorsement certificate a package for the activation of the handoff carries: the retained one when the old epoch endorses final
// handoffs, handoff.ErrNotEndorsed while there is none or the retained one is not usable (nothing is served or installed then), and nil for any other epoch.
// A retained certificate that cannot be read is not ErrNotEndorsed: this root's own store is then at fault, and it must not go on as if it only lagged. The
// commit certificate is the one the package carries, which such an epoch's package needs in its strict form too.
func (x *ConsensusManager) handoffEndorsement(record handoffstate.OrderedHandoffRecord, commit *drctypes.QuorumCert) (strict, endorsement *drctypes.QuorumCert, err error) {
	cfg, err := x.trustBaseStore.SigningConfig(record.Epoch)
	if err != nil || !cfg.UTBFinal {
		return commit, nil, err
	}
	tb, err := x.trustBaseStore.GetByEpoch(record.Epoch)
	if err != nil {
		return nil, nil, err
	}
	endorsement, err = x.blockStore().HandoffEndorsement(record.Epoch + 1)
	switch {
	case err != nil:
		return nil, nil, fmt.Errorf("the retained endorsement certificate: %w", err)
	case endorsement == nil:
		return nil, nil, handoff.ErrNotEndorsed
	}
	if err := handoff.VerifyEndorsement(endorsement, record, commit.LedgerCommitInfo.Hash, tb, cfg); err != nil { // the next certificate of the suffix replaces it
		// a retained certificate that is present and does not verify is this root's own fault, not the absence of an endorsement: it is terminal,
		// and the epoch is not fetched from anywhere else (#1611)
		return nil, nil, errors.Join(ErrQ3CertificateInvalid, err)
	}
	return handoff.StrictCertificate(commit, tb, cfg), endorsement, nil
}

// signingRuleStore is the durable store of a root that can bind its signing state to a rule (storage.BoltDB).
type signingRuleStore interface{ BindSigningRule(rule []byte) error }

// bindSigningRule binds the root's signing state to the rule of the chain before the first signature, and checks it at every start. Under the final-handoff
// endorsement rule (#1493) it is named by the identity of the chain's protocol tuple, which names the network and the genesis too. A root that came back
// under the committing-vote rule by a missing flag would endorse an entry with the vote that commits the handoff, which the rule exists to prevent. A chain
// without the rule has no mark and gets none.
func bindSigningRule(db PersistentStore, trust *trustbase.TrustBaseStore, q3 Q3Authority) error {
	genesis, err := trust.LoadFirst()
	if err != nil {
		return err
	}
	cfg, err := trust.SigningConfig(genesis.Epoch)
	if err != nil {
		return fmt.Errorf("the signing rule of the genesis epoch: %w", err)
	}
	store, ok := db.(signingRuleStore)
	switch {
	case !cfg.UTBFinal && ok:
		return store.BindSigningRule(nil)
	case !cfg.UTBFinal:
		return nil
	case q3 == nil:
		return fmt.Errorf("epoch %d: %w", genesis.Epoch, handoff.ErrFinalNeedsV3)
	case !ok:
		return fmt.Errorf("%w: the root database cannot be bound to one", storage.ErrSigningRule)
	}
	tuple, err := q3.ProtocolConfig()
	if err != nil {
		return err
	}
	id := tuple.Identity()
	return store.BindSigningRule(id[:])
}

var (
	// ErrUTBStoreMissing: the old epoch is a UTB epoch but this root has no entry store, so it cannot retain the entry the install must leave behind.
	ErrUTBStoreMissing = errors.New("the old epoch is a UTB epoch and no trust-base entry store is configured")
	// ErrUTBMismatch: the old committee's endorsement is not of the entry the verified handoff implies.
	ErrUTBMismatch = errors.New("the old commit proof endorses another successor trust-base entry than the handoff implies")
)

// retainInstalledUTB is the installer's side of the endorsement: when the old epoch is a UTB epoch, the verified old commit proof must carry the old
// committee's endorsement of exactly the entry the installed epoch implies (derived from the verified body or history entry, the finalized entry of
// the old epoch and, on a chain of the checkpoint profile, the verified state at H), and that entry is made durable in the permanent store before the
// epoch is installed. The proof was already verified, strictly, by handoff.VerifyActivationProof; the store verifies the entry again from its own
// predecessor.
func (x *ConsensusManager) retainInstalledUTB(oldEpoch uint64, oldSigning votesig.Config, proof handoff.OldCommitProof, facts utb.SuccessorFacts, state *checkpoint.State) error {
	if !oldSigning.UTB {
		return nil
	}
	if err := x.checkInstalledUTB(oldEpoch, oldSigning, proof, facts, state); err != nil {
		return err
	}
	return appendUTB(x.utbStore, endorsementOf(oldSigning, proof))
}

// endorsementOf is the endorsement a proof carries, by the rule of the old epoch.
func endorsementOf(oldSigning votesig.Config, proof handoff.OldCommitProof) *drctypes.UTBCertificate {
	qc := proof.CommitQC
	if oldSigning.UTBFinal {
		qc = proof.Endorsement
	}
	if qc == nil {
		return nil
	}
	return qc.UTB
}

// utbProfile is the profile of this root's chain by its pinned tuple: the checkpoint profile only for the amended revision 4.
func (x *ConsensusManager) utbProfile() (checkpoint.Profile, error) {
	if x.q3 == nil {
		return checkpoint.IntentSummary, nil
	}
	cfg, err := x.q3.ProtocolConfig()
	if err != nil {
		return 0, err
	}
	return checkpoint.ProfileOfConfig(cfg), nil
}

// installedCheckpointState is the state at H an installer derives the successor entry from on a chain of the checkpoint profile, nil on any other: the
// snapshot of the activation package, verified against the old committee's verified commit (the complete tree under its root and its control leaf), and
// this root's configurations for H's round. Nothing of it is taken from the peer that served the package unverified.
func (x *ConsensusManager) installedCheckpointState(proof handoff.OldCommitProof, verified handoff.VerifiedRecord, head *abdrc.CommittedBlock) (*checkpoint.State, error) {
	profile, err := x.utbProfile()
	if err != nil || profile != checkpoint.Checkpoint {
		return nil, err
	}
	if head == nil || len(head.ShardInfo) == 0 {
		return nil, fmt.Errorf("%w: the package holds no snapshot of the state at H", ErrNoCheckpoint)
	}
	first := head.ShardInfo[0]
	if _, err := handoffdelivery.VerifySnapshot(proof, verified, head, first.Partition, first.Shard, first.ShardConfHash); err != nil {
		return nil, err
	}
	configs, err := x.orchestration.ShardConfigs(proof.Record.OrderedRound)
	if err != nil {
		return nil, err
	}
	state, err := storage.SnapshotCheckpointState(head, proof.Record, verified.StateRoot[:], configs)
	if err != nil {
		return nil, err
	}
	return &state, nil
}

// checkInstalledUTB is the read-only half of retainInstalledUTB: the endorsement is of the entry the handoff implies, the whole unsigned entry compared.
// An epoch that endorses final handoffs runs it in the check of a package too, before anything of the old epoch stops.
func (x *ConsensusManager) checkInstalledUTB(oldEpoch uint64, oldSigning votesig.Config, proof handoff.OldCommitProof, facts utb.SuccessorFacts, state *checkpoint.State) error {
	if x.utbStore == nil {
		return ErrUTBStoreMissing
	}
	endorsement := endorsementOf(oldSigning, proof)
	if endorsement == nil {
		return fmt.Errorf("%w: the proof carries no endorsement", ErrUTBMismatch)
	}
	prev, err := x.utbStore.Entry(oldEpoch)
	if err != nil {
		return fmt.Errorf("%w: finalized entry of epoch %d: %w", ErrUTBSuccessor, oldEpoch, err)
	}
	profile, err := x.utbProfile()
	if err != nil {
		return err
	}
	built, err := checkpoint.Successor(profile, prev, facts, state)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUTBSuccessor, err)
	}
	want, err := built.SigBytes()
	if err != nil {
		return err
	}
	if !bytes.Equal(want, endorsement.Unsigned) {
		return ErrUTBMismatch
	}
	return nil
}

// checkSuccessorEntry is ruling 3 of #1511 before a vote for a block of protocol revision 4 that orders the final handoff record H or follows it
// in the suffix: the unsigned successor entry the old committee will endorse once H is final is derived now, from the retained body and the
// real entry of this root's own epoch, with the function the endorsement uses (UTBSuccessor). This root made its own epoch's entry durable
// before the epoch started (InstallVerifiedEpoch, RestoreVerifiedEpoch, and the genesis entry at the first start), so a missing predecessor is
// a root that cannot endorse: it does not vote either. A missing body is fetched before the block is executed (ensureBlockEvidence).
func (x *ConsensusManager) checkSuccessorEntry(block *drctypes.BlockData, rootHash []byte) error {
	store := x.blockStore()
	if !store.DerivedRules() {
		return nil
	}
	record, ok, err := store.HandoffCommittedAt(block.Round, block.Epoch, rootHash)
	if err != nil || !ok || record.Epoch != block.Epoch {
		return err
	}
	if x.utbStore == nil {
		return ErrUTBStoreMissing
	}
	_, err = UTBSuccessor{State: store, Previous: x.utbStore.Entry, Profile: x.utbProfile}.entryOf(record, block.Round, rootHash)
	return err
}
