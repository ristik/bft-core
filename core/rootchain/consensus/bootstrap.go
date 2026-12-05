package consensus

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

type epochAnchorSafetyStore interface {
	ReadEpochAnchorSafety() (*rctypes.EpochAnchor, error)
}

// InstalledRootEpoch is the epoch selected by the verified local root lineage.
func (x *ConsensusManager) InstalledRootEpoch() uint64 {
	return x.trustBase.Load().Epoch
}

// InstallEpochGenesis is the local/test injection path until H4 provides
// transport. Call it before Run with a proof under the lineage-verified old
// trust base, the full native recovery checkpoint, and the successor body.
func (x *ConsensusManager) InstallEpochGenesis(proof handoff.OldCommitProof, head *abdrc.CommittedBlock, body trust.TrustBaseBodyV2) (*rctypes.EpochAnchor, error) {
	return x.InstallEpochBundle(handoffdelivery.Bundle{Proof: proof, Body: body, Snapshot: head})
}

// InstallEpochBundle installs a verified handoff bundle, including the H3 EVM
// assignment candidate it carries: the candidate is retained, the successor
// configuration is derived from it and checked against the committed record, and
// only then is the anchor installed.
func (x *ConsensusManager) InstallEpochBundle(incoming handoffdelivery.Bundle) (*rctypes.EpochAnchor, error) {
	proof, head, body, candidate := incoming.Proof, incoming.Snapshot, incoming.Body, incoming.Candidate
	if x.params.NetworkProfileVersion != storage.ProfileHandoff || x.pacemaker.GetCurrentRound() != 0 || x.workerRunning.Load() {
		return nil, errors.New("epoch genesis requires stopped profile-2 consensus")
	}
	c, err := x.checkEpochBundle(incoming)
	if err != nil {
		return nil, err
	}
	// the activation schedule's fence over the bundle's verified checkpoint, before the first durable write (bundle retention)
	if err := x.FenceEpoch(c.g.Epoch, head); err != nil {
		return nil, err
	}
	old, oldSigning, v, g, projected, bodyID, interval, bundle := c.old, c.oldSigning, c.v, c.g, c.projected, c.bodyID, c.interval, c.bundle
	if archive, ok := x.blockStore().GetDB().(handoffBundleArchive); ok {
		if err := retainEquivalentHandoffBundle(x.trustBaseStore, archive, g.Epoch, bundle, old, g.ID()); err != nil {
			return nil, err
		}
	}
	safetyStore, ok := x.blockStore().GetDB().(epochAnchorSafetyStore)
	if !ok {
		return nil, errors.New("durable epoch anchor safety store unavailable")
	}
	if existing, err := safetyStore.ReadEpochAnchorSafety(); err != nil {
		return nil, err
	} else if existing != nil && existing.Epoch >= g.Epoch && (existing.Epoch != g.Epoch || !bytes.Equal(existing.GenesisID, g.ID())) {
		return nil, rctypes.ErrEpochAnchor
	}
	proofBytes, err := basetypes.Cbor.Marshal(proof)
	if err != nil {
		return nil, err
	}
	if err = x.recoveryHistory.AppendVerified(context.Background(), interval, proofBytes); err != nil {
		if !errors.Is(err, trusthistorystore.ErrAlreadyExists) {
			return nil, fmt.Errorf("persist verified successor lineage: %w", err)
		}
		stored, lookupErr := x.recoveryHistory.ByEpoch(g.Epoch)
		if lookupErr != nil || stored.V2 == nil || stored.BodyID != bodyID || stored.Start != g.Start {
			return nil, fmt.Errorf("successor lineage differs from installed body: %w", err)
		}
	}
	if err := x.retainInstalledUTB(proof.Record.Epoch, oldSigning, proof, utb.FromBodyV2(body, g.Start)); err != nil {
		return nil, fmt.Errorf("signed trust-base entry: %w", err)
	}
	newTrust, err := x.trustBaseStore.InstallV2Projection(projected)
	if err != nil {
		return nil, err
	}
	if err := x.blockStore().RetainHandoffArtifacts(bodyID[:], body.Encode(), candidate); err != nil {
		return nil, fmt.Errorf("retain handoff candidate: %w", err)
	}
	a, err := x.blockStore().InstallEpochAnchor(head, v, g)
	if err != nil {
		return nil, err
	}
	installed, err := x.recoveryHistory.ByEpoch(g.Epoch)
	if err != nil {
		return nil, err
	}
	if err := x.blockStore().ConfigureHandoffV2Authority(newTrust, installed); err != nil {
		return nil, err
	}
	reqVerifier, err := NewIRChangeReqVerifier(x.params, x.blockStore())
	if err != nil {
		return nil, fmt.Errorf("successor request verifier: %w", err)
	}
	t2Timeouts, err := NewLucBasedT2TimeoutGenerator(x.params, x.blockStore())
	if err != nil {
		return nil, fmt.Errorf("successor T2 timeout generator: %w", err)
	}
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
	x.irReqVerifier = reqVerifier
	x.t2Timeouts = t2Timeouts
	x.epochAnchor = a
	return a, nil
}

// checkedEpochBundle is what checkEpochBundle established and InstallEpochBundle installs from.
type checkedEpochBundle struct {
	old        *basetypes.RootTrustBaseV1
	oldSigning votesig.Config
	v          handoffmodel.VerifiedHandoff
	g          handoffstate.EpochGenesis
	projected  *basetypes.RootTrustBaseV1
	bodyID     [32]byte
	interval   trust.TrustInterval
	bundle     handoffdelivery.Bundle
}

// CheckEpochBundle runs InstallEpochBundle's checks of the bundle itself, and writes nothing: the old commit proof under the verified old
// trust lineage and its own epoch's scheme, the derived epoch genesis, the successor committee and the bundle's snapshot. The checks of
// this root's own durable state (the retained bundle archive, the epoch-anchor safety record) stay in the install. An install that fetches its bundle from a root peer runs it on each answer, so a peer serving an invalid bundle is passed over
// for the next one instead of failing the install. It does not need a stopped manager; the install still re-runs every check.
func (x *ConsensusManager) CheckEpochBundle(incoming handoffdelivery.Bundle) error {
	if x.params.NetworkProfileVersion != storage.ProfileHandoff {
		return errors.New("epoch genesis requires profile-2 consensus")
	}
	_, err := x.checkEpochBundle(incoming)
	return err
}

func (x *ConsensusManager) checkEpochBundle(incoming handoffdelivery.Bundle) (checkedEpochBundle, error) {
	proof, head, body, candidate := incoming.Proof, incoming.Snapshot, incoming.Body, incoming.Candidate
	if !x.recoveryProfile2 || x.recoveryHistory == nil {
		return checkedEpochBundle{}, fmt.Errorf("epoch genesis requires profile 2 recovery: %w", abdrc.ErrRecoveryEpoch)
	}
	old, err := x.trustBaseStore.GetByEpoch(proof.Record.Epoch)
	if err != nil {
		return checkedEpochBundle{}, fmt.Errorf("old root trust lineage: %w", err)
	}
	prior, err := x.recoveryHistory.ByEpoch(proof.Record.Epoch)
	if err != nil {
		return checkedEpochBundle{}, fmt.Errorf("old root trust lineage: %w", err)
	}
	var predecessor []byte
	if prior.V1 != nil {
		predecessor, err = old.Hash(crypto.SHA256)
	} else if prior.V2 != nil {
		predecessor = prior.BodyID[:]
	} else {
		return checkedEpochBundle{}, errors.New("handoff predecessor has no verified trust body")
	}
	if err != nil || !bytes.Equal(predecessor, proof.Record.PredecessorBodyID) {
		return checkedEpochBundle{}, errors.New("handoff predecessor differs from verified old trust base")
	}
	oldID, err := old.Hash(crypto.SHA256)
	if err != nil {
		return checkedEpochBundle{}, err
	}
	// the old epoch's commit QC is verified by that epoch's own rule, in the wire form the epoch signs with
	oldSigning, err := x.trustBaseStore.SigningConfig(proof.Record.Epoch)
	if err != nil {
		return checkedEpochBundle{}, fmt.Errorf("old root trust lineage: %w", err)
	}
	if oldSigning.UTBFinal {
		return checkedEpochBundle{}, fmt.Errorf("old handoff commit proof: %w", handoff.ErrFinalNeedsV3)
	}
	verified, err := handoff.VerifyOldCommitProofSigning(proof, old, oldSigning)
	if err != nil {
		return checkedEpochBundle{}, fmt.Errorf("old handoff commit proof: %w", err)
	}
	v := handoffmodel.VerifiedHandoff{RecordID: bytes.Clone(verified.RecordID[:]), Root: bytes.Clone(verified.StateRoot[:]),
		ControlDigest: bytes.Clone(verified.ControlDigest[:]), OrderRound: verified.OrderRound,
		CommitSealRound: verified.CommitSealRound, Epoch: verified.SignerEpoch, Record: proof.Record}
	g, err := handoffmodel.DeriveEpochGenesis(v, body)
	if err != nil {
		return checkedEpochBundle{}, fmt.Errorf("derive epoch genesis: %w", err)
	}
	for _, member := range body.Members {
		if _, err := peer.Decode(member.NodeID); err != nil {
			return checkedEpochBundle{}, fmt.Errorf("invalid successor node ID %q: %w", member.NodeID, err)
		}
	}
	nodes := make([]*basetypes.NodeInfo, len(body.Members))
	for i, member := range body.Members {
		nodes[i] = &basetypes.NodeInfo{NodeID: member.NodeID, SigKey: bytes.Clone(member.ConsensusKey), Stake: member.Weight}
	}
	projected, err := quorumweight.NewTrustBase(old.NetworkID, nodes, basetypes.WithEpoch(g.Epoch),
		basetypes.WithEpochStart(g.Start), basetypes.WithQuorumThreshold(body.RootThreshold), basetypes.WithPreviousTrustBaseHash(oldID))
	if err != nil {
		return checkedEpochBundle{}, fmt.Errorf("project successor root committee: %w", err)
	}
	projected.StateHash = bytes.Clone(body.StateSummary)
	projected.ChangeRecordHash = bytes.Clone(body.ChangeRecordHash)
	bodyID := body.Identity()
	interval := trust.TrustInterval{Body: body, Activation: trust.ActivatedTrustBase{
		BodyIdentity: bodyID[:], EpochStart: g.Start, ActivationCommitID: bytes.Clone(verified.RecordID[:])}}
	bundle := handoffdelivery.Bundle{Proof: proof, Body: body, Snapshot: head, Candidate: bytes.Clone(candidate)}
	if head == nil || len(head.ShardInfo) == 0 {
		return checkedEpochBundle{}, errors.New("handoff snapshot has no shards")
	}
	first := head.ShardInfo[0]
	if _, err := verifyHandoffBundle(x.trustBaseStore, bundle, old, first.Partition, first.Shard, first.ShardConfHash); err != nil {
		return checkedEpochBundle{}, err
	}
	if err := CheckHandoffCheckpoint(proof, verified, head, x.orchestration, x.trustBaseStore.GetByEpoch); err != nil {
		return checkedEpochBundle{}, err
	}
	return checkedEpochBundle{old: old, oldSigning: oldSigning, v: v, g: g, projected: projected, bodyID: bodyID,
		interval: interval, bundle: bundle}, nil
}

// checkCheckpointTime requires the block of a verified checkpoint to carry the time its commit certificate's seal does, the rule root recovery
// has for a committed head (abdrc.StateMsg). The committed state root does not cover the block's time, and the epoch anchor takes it over: the
// first block of the new epoch must not be earlier.
//
// The seal is the one the old committee's commit proof verified (ruling 1 of #1511): the checkpoint's own certificate travels beside the
// proof, and nothing else authenticates its time. Its epoch and round are bound to the proof by the snapshot check.
func checkCheckpointTime(head *abdrc.CommittedBlock, proof handoff.OldCommitProof) error {
	if head == nil || head.Block == nil || proof.CommitQC == nil || proof.CommitQC.LedgerCommitInfo == nil || head.CommitQc == nil || head.CommitQc.LedgerCommitInfo == nil {
		return fmt.Errorf("%w: the checkpoint has no commit seal", handoffdelivery.ErrBundle)
	}
	verified := proof.CommitQC.LedgerCommitInfo
	if block, sealed := head.Block.Timestamp, verified.Timestamp; block != sealed {
		return fmt.Errorf("%w: the checkpoint block's time is %d, the verified commit seal's %d", handoffdelivery.ErrBundle, block, sealed)
	}
	if sealed := head.CommitQc.LedgerCommitInfo.Timestamp; sealed != verified.Timestamp {
		return fmt.Errorf("%w: the checkpoint's commit certificate has time %d, the verified commit seal %d", handoffdelivery.ErrBundle, sealed, verified.Timestamp)
	}
	if head.Block.Epoch != verified.Epoch || head.Block.Round != verified.RootChainRoundNumber {
		return fmt.Errorf("%w: the checkpoint block is %d/%d, the verified commit seal names %d/%d", handoffdelivery.ErrBundle, head.Block.Epoch,
			head.Block.Round, verified.Epoch, verified.RootChainRoundNumber)
	}
	return nil
}

// checkLastResponses requires the last response of every shard of a checkpoint: a well-formed certificate together with its technical record. Every shard of a
// committed head has one (storage.validateLastResponse). The root takes the responses over with the checkpoint, and the state root, which the old committee's
// commit proves, does not cover them. It is the first check of CheckHandoffCheckpoint on the shard entries; the rest binds each response to the checkpoint
// state and verifies its seal.
func checkLastResponses(head *abdrc.CommittedBlock) error {
	for i := range head.ShardInfo {
		si := &head.ShardInfo[i]
		if si.UC == nil || si.TR == nil {
			return fmt.Errorf("%w: shard %s - %s has no complete last response", handoffdelivery.ErrBundle, si.Partition, si.Shard)
		}
		if err := si.LastResponseIsValid(); err != nil {
			return fmt.Errorf("%w: last response of shard %s - %s: %w", handoffdelivery.ErrBundle, si.Partition, si.Shard, err)
		}
	}
	return nil
}

type handoffBundleArchive interface {
	HandoffBundle(uint64) ([]byte, error)
	StoreHandoffBundle(uint64, []byte) error
}

// A later empty old-epoch suffix can produce another valid commit QC for H.
// Both bundles derive the same genesis; retain the first served bundle so a
// shard that fetched it and a root that installs a later suffix agree.
func retainEquivalentHandoffBundle(trust *trustbase.TrustBaseStore, archive handoffBundleArchive, epoch uint64, incoming handoffdelivery.Bundle,
	old *basetypes.RootTrustBaseV1, genesisID []byte) error {
	existing, err := archive.HandoffBundle(epoch)
	if err != nil {
		return err
	}
	if len(existing) != 0 {
		stored, err := handoffdelivery.DecodeBundle(existing)
		if err != nil {
			return handoffdelivery.ErrBundle
		}
		if stored.Snapshot == nil || len(stored.Snapshot.ShardInfo) == 0 {
			return handoffdelivery.ErrBundle
		}
		first := stored.Snapshot.ShardInfo[0]
		verified, err := verifyHandoffBundle(trust, stored, old, first.Partition, first.Shard, first.ShardConfHash)
		if err != nil || stored.Body.Epoch != epoch || !bytes.Equal(verified.Genesis.ID(), genesisID) {
			return handoffdelivery.ErrBundle
		}
		return nil
	}
	encoded, err := handoffdelivery.EncodeBundle(incoming)
	if err != nil {
		return err
	}
	return archive.StoreHandoffBundle(epoch, encoded)
}

// InstalledEVMTransition derives the one acknowledgement payload from the
// signed old control state and this manager's durable installed anchor.
func (x *ConsensusManager) InstalledEVMTransition(proof handoff.OldCommitProof,
	body trust.TrustBaseBodyV2) ([]byte, error) {
	if x.params.NetworkProfileVersion != storage.ProfileHandoff || x.epochAnchor == nil {
		return nil, rctypes.ErrEpochAnchor
	}
	if err := x.blockStore().AnchoredFrozenParent(proof.Record.SuccessorTRHash, proof.Control.FrozenParent); err != nil {
		return nil, err
	}
	old, err := x.trustBaseStore.GetByEpoch(proof.Record.Epoch)
	if err != nil {
		return nil, fmt.Errorf("old root trust lineage: %w", err)
	}
	successorTR, err := x.blockStore().AnchoredTechnicalRecord(proof.Record.SuccessorTRHash)
	if err != nil {
		return nil, fmt.Errorf("verified successor shard assignment: %w", err)
	}
	step, err := x.blockStore().AnchoredAssignmentStep(proof.Record)
	if err != nil {
		return nil, err
	}
	transition, err := handoff.TransitionFromInstalledAnchor(proof, old, body, x.epochAnchor, successorTR, step)
	if err != nil {
		return nil, err
	}
	return transition.Encode()
}

// HandoffBundle serves a finalized bundle from durable archive, or assembles
// it from the current committed old tip while activation is still pending.
func (x *ConsensusManager) HandoffBundle(_ context.Context, epoch uint64) (*handoffdelivery.Bundle, error) {
	if x.params.NetworkProfileVersion != storage.ProfileHandoff || epoch < 2 {
		return nil, rctypes.ErrEpochAnchor
	}
	archive, ok := x.blockStore().GetDB().(handoffBundleArchive)
	if ok {
		raw, err := archive.HandoffBundle(epoch)
		if err != nil {
			return nil, err
		}
		if len(raw) != 0 {
			bundle, err := handoffdelivery.DecodeBundle(raw)
			if err != nil {
				return nil, err
			}
			if bundle.Body.Epoch != epoch || bundle.Proof.Record.Epoch+1 != epoch {
				return nil, handoffdelivery.ErrBundle
			}
			if bundle.Snapshot == nil || len(bundle.Snapshot.ShardInfo) == 0 {
				return nil, handoffdelivery.ErrBundle
			}
			old, err := x.trustBaseStore.GetByEpoch(bundle.Proof.Record.Epoch)
			if err != nil {
				return nil, handoffdelivery.ErrBundle
			}
			first := bundle.Snapshot.ShardInfo[0]
			if _, err := verifyHandoffBundle(x.trustBaseStore, bundle, old, first.Partition, first.Shard, first.ShardConfHash); err != nil {
				return nil, err
			}
			return &bundle, nil
		}
	}
	head, path, record, err := x.blockStore().HandoffCheckpoint()
	if err != nil || record.Epoch+1 != epoch {
		return nil, errors.Join(handoffdelivery.ErrBundle, fmt.Errorf("handoff checkpoint into epoch %d (record epoch %d)", epoch, record.Epoch), err)
	}
	rawBody, err := x.blockStore().HandoffBody(record.NextBodyID)
	if err != nil {
		return nil, err
	}
	body, err := storage.DecodeHandoffBody(rawBody)
	if err != nil {
		return nil, err
	}
	candidate, err := x.blockStore().HandoffCommittedPreimage(record.NextBodyID)
	if err != nil {
		return nil, err
	}
	bundle := handoffdelivery.Bundle{Proof: handoff.OldCommitProof{Profile: handoffstate.D4Profile,
		Record: record, Control: *head.Control, ControlPath: path, CommitQC: head.CommitQc}, Body: body, Snapshot: head,
		Candidate: candidate}
	old, err := x.trustBaseStore.GetByEpoch(record.Epoch)
	if err != nil || len(head.ShardInfo) == 0 {
		return nil, errors.Join(handoffdelivery.ErrBundle, errors.New("trust base of the old epoch or the checkpoint's shard entries unavailable"), err)
	}
	first := head.ShardInfo[0]
	if _, err := verifyHandoffBundle(x.trustBaseStore, bundle, old, first.Partition, first.Shard, first.ShardConfHash); err != nil {
		return nil, err
	}
	if ok {
		verified, err := verifyHandoffBundle(x.trustBaseStore, bundle, old, first.Partition, first.Shard, first.ShardConfHash)
		if err != nil {
			return nil, err
		}
		if err := retainEquivalentHandoffBundle(x.trustBaseStore, archive, epoch, bundle, old, verified.Genesis.ID()); err != nil {
			return nil, err
		}
	}
	return &bundle, nil
}

// ClosureWitness is the canonical witness of the terminal handoff into epoch: the V3 witness of a Q3 root (whose activation is not a V2
// bundle), the encoded V2 bundle otherwise.
func (x *ConsensusManager) ClosureWitness(ctx context.Context, epoch uint64) ([]byte, error) {
	if x.q3 == nil {
		bundle, err := x.HandoffBundle(ctx, epoch)
		if err != nil {
			return nil, err
		}
		return handoffdelivery.EncodeBundle(*bundle)
	}
	link, head, candidate, err := x.q3ClosureEvidence(ctx, epoch)
	if err != nil {
		return nil, err
	}
	var proof handoff.OldCommitProof
	if err := basetypes.Cbor.Unmarshal(link.Proof, &proof); err != nil {
		return nil, fmt.Errorf("retained commit proof: %w", err)
	}
	proof.Endorsement = nil // it authorises the activation; the closure is the final handoff itself
	return handoffdelivery.EncodeWitnessV3(handoffdelivery.WitnessV3{Proof: proof, Body: link.Body.Encode(), Snapshot: head, Candidate: candidate})
}

func (x *ConsensusManager) q3ClosureEvidence(ctx context.Context, epoch uint64) (q3format.Link, *abdrc.CommittedBlock, []byte, error) {
	link, head, candidate, err := x.Q3ActivationEvidence(epoch)
	if !errors.Is(err, ErrNoQ3Evidence) || epoch > x.InstalledRootEpoch() {
		return link, head, candidate, err
	}
	// A joining root can have installed the verified activation from a peer.
	// Its first proposal can use that same checkpoint from the install journal.
	journal, ok := x.q3.(interface {
		StagedBundleAt(context.Context, uint64) (q3active.Bundle, bool, error)
	})
	if !ok {
		return link, head, candidate, err
	}
	bundle, found, readErr := journal.StagedBundleAt(ctx, epoch)
	if readErr != nil || !found {
		return link, head, candidate, errors.Join(err, readErr)
	}
	envelope, decodeErr := q3format.DecodeEnvelope(bundle.Envelope)
	if decodeErr != nil || len(envelope.Links) == 0 {
		return link, head, candidate, errors.Join(err, decodeErr)
	}
	link = envelope.Links[len(envelope.Links)-1]
	entry, active := x.q3.Activated(epoch)
	if !active || link.Body.Epoch != epoch || link.Body.Identity() != entry.BodyID() {
		return q3format.Link{}, nil, nil, fmt.Errorf("%w: retained bundle does not name installed epoch %d", ErrNoQ3Evidence, epoch)
	}
	return link, bundle.Snapshot, bundle.Candidate, nil
}

func (x *ConsensusManager) matchesInstalledAnchor(a *rctypes.EpochAnchor) bool {
	return a != nil && x.epochAnchor != nil && a.Epoch == x.epochAnchor.Epoch && a.Slot == x.epochAnchor.Slot &&
		bytes.Equal(a.GenesisID, x.epochAnchor.GenesisID) && bytes.Equal(a.StateRoot, x.epochAnchor.StateRoot)
}

func (x *ConsensusManager) validateProposalParent(b *rctypes.BlockData) error {
	if b == nil {
		return errors.New("missing proposal block")
	}
	if x.epochAnchor == nil {
		if b.Anchor != nil {
			return rctypes.ErrEpochAnchor
		}
		return nil
	}
	if b.Epoch != x.epochAnchor.Epoch {
		return errors.New("proposal is outside installed epoch")
	}
	if b.Anchor != nil && !x.matchesInstalledAnchor(b.Anchor) {
		return rctypes.ErrEpochAnchor
	}
	if b.Qc != nil && (b.Qc.VoteInfo == nil || b.Qc.VoteInfo.Epoch != x.epochAnchor.Epoch) {
		return errors.New("old QC cannot parent successor proposal")
	}
	return nil
}

func (x *ConsensusManager) validateTimeoutParent(t *rctypes.Timeout) error {
	if t == nil {
		return errors.New("missing timeout")
	}
	if x.epochAnchor == nil {
		if t.Anchor != nil {
			return rctypes.ErrEpochAnchor
		}
		return nil
	}
	if t.Epoch != x.epochAnchor.Epoch {
		return errors.New("old timeout cannot advance successor pacemaker")
	}
	if t.Anchor != nil && !x.matchesInstalledAnchor(t.Anchor) {
		return rctypes.ErrEpochAnchor
	}
	if t.HighQc != nil && (t.HighQc.VoteInfo == nil || t.HighQc.VoteInfo.Epoch != x.epochAnchor.Epoch) {
		return errors.New("old timeout high QC cannot advance successor pacemaker")
	}
	return nil
}

func (x *ConsensusManager) validateTimeoutCert(tc *rctypes.TimeoutCert) error {
	if tc == nil {
		return nil
	}
	if err := x.validateTimeoutParent(tc.Timeout); err != nil {
		return err
	}
	for _, vote := range tc.Signatures {
		if vote == nil || (vote.Anchor != nil && !x.matchesInstalledAnchor(vote.Anchor)) {
			return rctypes.ErrEpochAnchor
		}
	}
	return nil
}

// reconcileAssignmentHistory re-derives every committed EVM assignment the
// durable bundle archive holds and makes the orchestration's derived index match
// it. The install is idempotent, so a crash between committed storage and the
// derived write is repaired here; an existing conflicting entry is corruption
// and refuses startup. Epochs without a retained bundle derive nothing, and the
// block tree's own check refuses any stored block whose configuration is not the
// derived one.
func reconcileAssignmentHistory(db any, trust *trustbase.TrustBaseStore, orchestration Orchestration) error {
	archive, ok := db.(handoffBundleArchive)
	_, installOK := orchestration.(storage.DerivedConfigInstaller)
	if !ok || !installOK {
		return nil
	}
	last, err := trust.LoadLast()
	if err != nil || last == nil {
		return nil
	}
	for epoch := uint64(2); epoch <= last.Epoch; epoch++ {
		raw, err := archive.HandoffBundle(epoch)
		if err != nil {
			return err
		}
		if len(raw) == 0 {
			continue
		}
		bundle, err := handoffdelivery.DecodeBundle(raw)
		if err != nil {
			return err
		}
		if len(bundle.Candidate) == 0 {
			continue
		}
		old, err := trust.GetByEpoch(bundle.Proof.Record.Epoch)
		if err != nil || bundle.Snapshot == nil || len(bundle.Snapshot.ShardInfo) == 0 {
			return fmt.Errorf("%w: epoch %d: old trust base unavailable", storage.ErrAssignmentHistory, epoch)
		}
		first := bundle.Snapshot.ShardInfo[0]
		if _, err := verifyHandoffBundle(trust, bundle, old, first.Partition, first.Shard, first.ShardConfHash); err != nil {
			return fmt.Errorf("%w: epoch %d: %w", storage.ErrAssignmentHistory, epoch, err)
		}
		// a VR handoff's root-side changes install against the configurations in effect at its ordering round
		installed, err := orchestration.ShardConfigs(bundle.Proof.Record.OrderedRound)
		if err != nil {
			return fmt.Errorf("epoch %d: %w", epoch, err)
		}
		confs, provenance, err := storage.DeriveActivatedConfigsAt(bundle.Proof.Record, bundle.Body.Encode(), bundle.Candidate, installed)
		if err != nil {
			return fmt.Errorf("epoch %d: %w", epoch, err)
		}
		if err := storage.InstallDerived(orchestration, confs, provenance); err != nil {
			return fmt.Errorf("epoch %d: %w", epoch, err)
		}
	}
	return nil
}

// verifyHandoffBundle is handoffdelivery.Verify by the rule of the old epoch the bundle's proof was committed in: the signing
// configuration of that epoch is resolved from the trust base store, so the commit QC must be in the wire form the epoch signs with.
func verifyHandoffBundle(trust *trustbase.TrustBaseStore, bundle handoffdelivery.Bundle, old *basetypes.RootTrustBaseV1, partition basetypes.PartitionID, shard basetypes.ShardID, conf []byte) (handoffdelivery.Verified, error) {
	cfg, err := trust.SigningConfig(old.Epoch)
	if err != nil {
		return handoffdelivery.Verified{}, err
	}
	return handoffdelivery.VerifySigning(bundle, old, cfg, partition, shard, conf)
}

// SetPosServices installs the P85 control executor's collaborators on the block store: the custody deployment, the closure authority
// and the closure proposer. It must be called before the manager starts.
func (x *ConsensusManager) SetPosServices(s *storage.PosServices) { x.blockStore().SetPosServices(s) }

// SetRecordFetcher names where an installed epoch checkpoint's missing source-log prefix is fetched from.
func (x *ConsensusManager) SetRecordFetcher(f storage.RecordFetcher) {
	x.blockStore().SetRecordFetcher(f)
}

// ControlCut is the retained control cut of the committed root block of the round, for the shards' authenticated record feed.
func (x *ConsensusManager) ControlCut(key storage.CutKey) (storage.ControlCut, error) {
	return x.blockStore().ControlCut(key)
}

// Records returns up to max records of the retained source log from the index.
func (x *ConsensusManager) Records(from uint64, max int) ([]rootrecords.Record, error) {
	return x.blockStore().Records(from, max)
}

// Witness is the WitnessSource of the retained control witnesses.
func (x *ConsensusManager) Witness(hash [32]byte) ([]byte, error) {
	data, err := x.blockStore().Witness(hash)
	if err != nil {
		// the same content-addressed protocol serves a handoff's evidence: the successor body by its identity, a retained candidate by its
		// committed digest (#1381); also on a root without a control witness store
		if evidence, eerr := x.blockStore().HandoffEvidence(hash); eerr == nil {
			return evidence, nil
		}
	}
	return data, err
}
