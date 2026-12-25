package abdrc

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase/history"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	ErrHistoricalTrustBase = errors.New("historical trust base unavailable or unverified")
	ErrHistoricalUC        = errors.New("historical certificate invalid")
	ErrRecoveryEpoch       = errors.New("pending consensus recovery crosses epoch")
	// ErrRecoveryState refuses a recovery state that is malformed: a field that must be present is nil. A peer chooses every field of
	// the message, so each is checked before it is used.
	ErrRecoveryState = errors.New("recovery state is malformed")
)

// HistoricalTrustBases returns only lineage-verified epoch bodies.
type HistoricalTrustBases interface {
	ByEpoch(epoch uint64) (trusthistorystore.Record, error)
}

// The largest encodings of the recovery messages. Every root refuses a larger frame before it reads the payload.
//
// A state answer always holds the committed head, the certified blocks above it and the block it was asked for. In a running chain these are
// three blocks, each at most MaxProposalFrame. MaxStateFrame has room for a fourth. Other blocks without a certificate take a small, fixed
// part of it (storage.BlockStore.RecoveryAnswer).
const (
	MaxStateRequestFrame = 1 << 10
	MaxStateFrame        = 4 * MaxProposalFrame
	MaxCommitCertFrame   = 256 << 10
)

// CommitCertRequestMsg asks a root for the certificate that commits its last committed block.
type CommitCertRequestMsg struct {
	_      struct{} `cbor:",toarray"`
	NodeId string   // the node that asks: the answer is sent to it
}

// CommitCertMsg answers a CommitCertRequestMsg.
type CommitCertMsg struct {
	_        struct{} `cbor:",toarray"`
	CommitQc *rctypes.QuorumCert
}

type StateRequestMsg struct {
	_ struct{} `cbor:",toarray"`
	// ID of the node which requested the state, ie response should
	// be sent to that node
	NodeId string
	// Round of the certificate it recovers to, zero without one. The block of this round is part of the answer even if the
	// root that answers does not know the certificate.
	Round uint64
}

type CommittedBlock struct {
	_         struct{} `cbor:",toarray"`
	Block     *rctypes.BlockData
	ShardInfo []ShardInfo
	Qc        *rctypes.QuorumCert        // block's quorum certificate (from next view)
	CommitQc  *rctypes.QuorumCert        // commit certificate
	Control   *handoffstate.ControlState // version 2 checkpoint control leaf
	Anchor    *rctypes.EpochAnchor       // verified, noncommittable successor root
	Leader    *rctypes.LeaderState       // the leader-state leaf of an epoch with committed reputation history: the state root binds it, like Control
}

func (r CommittedBlock) MarshalCBOR() ([]byte, error) {
	if r.Leader != nil {
		version := uint64(4)
		if r.Leader.Service != nil {
			version = 5
		}
		return types.Cbor.Marshal([]any{version, r.Block, r.ShardInfo, r.Qc, r.CommitQc, r.Control, r.Anchor, r.Leader})
	}
	if r.Anchor != nil {
		return types.Cbor.Marshal([]any{uint64(3), r.Block, r.ShardInfo, r.Qc, r.CommitQc, r.Control, r.Anchor})
	}
	if r.Control == nil {
		return types.Cbor.Marshal([]any{r.Block, r.ShardInfo, r.Qc, r.CommitQc})
	}
	return types.Cbor.Marshal([]any{uint64(2), r.Block, r.ShardInfo, r.Qc, r.CommitQc, r.Control})
}

func (r *CommittedBlock) UnmarshalCBOR(data []byte) error {
	var v4 struct {
		_         struct{} `cbor:",toarray"`
		Version   uint64
		Block     *rctypes.BlockData
		ShardInfo []ShardInfo
		Qc        *rctypes.QuorumCert
		CommitQc  *rctypes.QuorumCert
		Control   *handoffstate.ControlState
		Anchor    *rctypes.EpochAnchor
		Leader    *rctypes.LeaderState
	}
	if err := types.Cbor.Unmarshal(data, &v4); err == nil {
		if v4.Control == nil || v4.Leader == nil ||
			(v4.Version != 4 && v4.Version != 5) || (v4.Version == 5) != (v4.Leader.Service != nil) {
			return errors.New("invalid leader-state checkpoint")
		}
		*r = CommittedBlock{Block: v4.Block, ShardInfo: v4.ShardInfo, Qc: v4.Qc, CommitQc: v4.CommitQc, Control: v4.Control, Anchor: v4.Anchor, Leader: v4.Leader}
		return nil
	}
	var v3 struct {
		_         struct{} `cbor:",toarray"`
		Version   uint64
		Block     *rctypes.BlockData
		ShardInfo []ShardInfo
		Qc        *rctypes.QuorumCert
		CommitQc  *rctypes.QuorumCert
		Control   *handoffstate.ControlState
		Anchor    *rctypes.EpochAnchor
	}
	if err := types.Cbor.Unmarshal(data, &v3); err == nil {
		if v3.Version != 3 || v3.Control == nil || v3.Anchor == nil {
			return errors.New("invalid anchor checkpoint")
		}
		*r = CommittedBlock{Block: v3.Block, ShardInfo: v3.ShardInfo, Qc: v3.Qc, CommitQc: v3.CommitQc, Control: v3.Control, Anchor: v3.Anchor}
		return nil
	}
	var v2 struct {
		_         struct{} `cbor:",toarray"`
		Version   uint64
		Block     *rctypes.BlockData
		ShardInfo []ShardInfo
		Qc        *rctypes.QuorumCert
		CommitQc  *rctypes.QuorumCert
		Control   *handoffstate.ControlState
	}
	if err := types.Cbor.Unmarshal(data, &v2); err == nil {
		if v2.Version != 2 || v2.Control == nil {
			return errors.New("invalid control checkpoint")
		}
		*r = CommittedBlock{Block: v2.Block, ShardInfo: v2.ShardInfo, Qc: v2.Qc, CommitQc: v2.CommitQc, Control: v2.Control}
		return nil
	}
	var v1 struct {
		_         struct{} `cbor:",toarray"`
		Block     *rctypes.BlockData
		ShardInfo []ShardInfo
		Qc        *rctypes.QuorumCert
		CommitQc  *rctypes.QuorumCert
	}
	if err := types.Cbor.Unmarshal(data, &v1); err != nil {
		return err
	}
	*r = CommittedBlock{Block: v1.Block, ShardInfo: v1.ShardInfo, Qc: v1.Qc, CommitQc: v1.CommitQc}
	return nil
}

type ShardInfo struct {
	_         struct{} `cbor:",toarray"`
	Partition types.PartitionID
	Shard     types.ShardID
	T2Timeout time.Duration
	RootHash  []byte // last certified root hash

	// statistical record of the previous epoch. As we only need
	// it for hashing we keep it in serialized representation
	PrevEpochStat []byte

	// statistical record of the current epoch
	Stat certification.StatisticalRecord

	// per validator total, invariant fees of the previous epoch
	// but as with statistical record of the previous epoch we need it
	// for hashing so we keep it in serialized representation
	PrevEpochFees []byte

	Fees map[string]uint64 // per validator summary fees of the current epoch

	// last CertificationResponse
	UC *types.UnicityCertificate
	TR *certification.TechnicalRecord

	// input data of the block
	IR              *types.InputRecord
	IRTR            certification.TechnicalRecord
	ShardConfHash   []byte
	LastQualityPair []byte `cbor:"-"`
	// Reference is the seal the shard is judged against. The state root binds it; an entry without it is refused, never read as "nothing pending".
	Reference       *rctypes.ShardReference
	AssignmentStart uint64 `cbor:"-"`
}

type nativeShardInfo ShardInfo

func (si ShardInfo) MarshalCBOR() ([]byte, error) {
	if si.AssignmentStart != 0 {
		if si.AssignmentStart > si.IRTR.Round || (si.Stat.Summary == nil && si.LastQualityPair != nil) {
			return nil, ErrRecoveryState
		}
		return types.Cbor.Marshal([]any{uint64(3), nativeShardInfo(si), si.LastQualityPair, si.AssignmentStart})
	}
	if si.Stat.Summary != nil {
		return types.Cbor.Marshal([]any{uint64(2), nativeShardInfo(si), si.LastQualityPair})
	}
	if si.LastQualityPair != nil {
		return nil, ErrRecoveryState
	}
	return types.Cbor.Marshal(nativeShardInfo(si))
}

func (si *ShardInfo) UnmarshalCBOR(raw []byte) error {
	var native nativeShardInfo
	if len(raw) != 0 && raw[0] == 0x84 {
		var ordered struct {
			_       struct{} `cbor:",toarray"`
			Version uint64
			Native  nativeShardInfo
			Pair    []byte
			Start   uint64
		}
		if err := types.Cbor.Unmarshal(raw, &ordered); err != nil {
			return err
		}
		if ordered.Version != 3 || ordered.Start == 0 || (ordered.Native.Stat.Summary == nil && ordered.Pair != nil) {
			return ErrRecoveryState
		}
		native = ordered.Native
		native.LastQualityPair, native.AssignmentStart = ordered.Pair, ordered.Start
	} else if len(raw) != 0 && raw[0] == 0x83 {
		var governed struct {
			_       struct{} `cbor:",toarray"`
			Version uint64
			Native  nativeShardInfo
			Pair    []byte
		}
		if err := types.Cbor.Unmarshal(raw, &governed); err != nil {
			return err
		}
		if governed.Version != 2 || governed.Native.Stat.Summary == nil {
			return ErrRecoveryState
		}
		native = governed.Native
		native.LastQualityPair = governed.Pair
	} else {
		if err := types.Cbor.Unmarshal(raw, &native); err != nil {
			return err
		}
		if native.Stat.Summary != nil {
			return ErrRecoveryState
		}
	}
	*si = ShardInfo(native)
	return nil
}

type StateMsg struct {
	_             struct{} `cbor:",toarray"`
	CommittedHead *CommittedBlock
	Pending       []*rctypes.BlockData
}

// RecoveryAnchorVerifier checks an anchor against a locally installed,
// proof-verified genesis and reconstructs its native checkpoint tree.
type RecoveryAnchorVerifier interface {
	VerifyRecoveryAnchor(*CommittedBlock) error
}

/*
CanRecoverToRound returns non-nil error when the state message is not suitable for recovery into round "round".
*/
func (sm *StateMsg) CanRecoverToRound(round uint64) error {
	if sm.CommittedHead == nil {
		return fmt.Errorf("committed block is nil")
	}
	if round < sm.CommittedHead.Block.GetRound() {
		return fmt.Errorf("can't recover to round %d with committed block for round %d", round, sm.CommittedHead.Block.GetRound())
	}
	// commit head matches recover round
	if round == sm.CommittedHead.Block.GetRound() {
		return nil
	}
	if !slices.ContainsFunc(sm.Pending, func(b *rctypes.BlockData) bool { return b != nil && b.GetRound() == round }) {
		return fmt.Errorf("state has no data block for round %d", round)
	}

	return nil
}

// EpochSigning resolves the signing configuration of a root epoch: the scheme its certificates are in. A nil EpochSigning is the
// legacy configuration for every epoch (the verification paths that predate scheme 2).
type EpochSigning interface {
	SigningConfig(epoch uint64) (votesig.Config, error)
}

func (sm *StateMsg) Verify(hashAlgorithm crypto.Hash, tb types.RootTrustBase, pin ...*trustbase.GenesisPin) error {
	return sm.verify(hashAlgorithm, tb, nil, nil, nil, pin)
}

// VerifyWithHistory verifies inherited LastCRs under their own signer epochs.
// Consensus certificates remain on the current, same-epoch recovery path.
func (sm *StateMsg) VerifyWithHistory(hashAlgorithm crypto.Hash, tb types.RootTrustBase, history HistoricalTrustBases, pin ...*trustbase.GenesisPin) error {
	if history == nil {
		return ErrHistoricalTrustBase
	}
	return sm.verify(hashAlgorithm, tb, history, nil, nil, pin)
}

// VerifyWithAnchor is the profile-2 recovery path after local proof and
// snapshot installation. Ordinary recovery remains on VerifyWithHistory.
func (sm *StateMsg) VerifyWithAnchor(hashAlgorithm crypto.Hash, tb types.RootTrustBase, history HistoricalTrustBases, anchor RecoveryAnchorVerifier, pin ...*trustbase.GenesisPin) error {
	if history == nil || anchor == nil {
		return ErrHistoricalTrustBase
	}
	return sm.verify(hashAlgorithm, tb, history, anchor, nil, pin)
}

// VerifyWithAnchorSigning is VerifyWithAnchor with the signing configuration of each certificate's own epoch: every QC of the state
// is verified in the wire form its epoch signs with, and a certificate of the other scheme is refused with votesig.ErrScheme.
func (sm *StateMsg) VerifyWithAnchorSigning(hashAlgorithm crypto.Hash, tb types.RootTrustBase, history HistoricalTrustBases, anchor RecoveryAnchorVerifier, signing EpochSigning, pin ...*trustbase.GenesisPin) error {
	if history == nil || anchor == nil {
		return ErrHistoricalTrustBase
	}
	return sm.verify(hashAlgorithm, tb, history, anchor, signing, pin)
}

// VerifySigning is Verify with the signing configuration of each certificate's own epoch.
func (sm *StateMsg) VerifySigning(hashAlgorithm crypto.Hash, tb types.RootTrustBase, signing EpochSigning, pin ...*trustbase.GenesisPin) error {
	return sm.verify(hashAlgorithm, tb, nil, nil, signing, pin)
}

// verifyStateQC verifies one QC of a state by the rule of its epoch.
func verifyStateQC(qc *rctypes.QuorumCert, tb types.RootTrustBase, signing EpochSigning, pin []*trustbase.GenesisPin) error {
	var cfg votesig.Config
	if signing != nil && qc != nil && qc.VoteInfo != nil {
		var err error
		if cfg, err = signing.SigningConfig(qc.VoteInfo.Epoch); err != nil {
			return err
		}
	}
	if qc == nil {
		return qc.Verify(tb, pin...) // the nil QC's own refusal
	}
	return qc.VerifyScheme(tb, cfg, pin...)
}

func (sm *StateMsg) verify(hashAlgorithm crypto.Hash, tb types.RootTrustBase, history HistoricalTrustBases, anchor RecoveryAnchorVerifier, signing EpochSigning, pin []*trustbase.GenesisPin) error {
	if sm.CommittedHead == nil {
		return recoveryStateError("commit head is nil")
	}
	if err := sm.CommittedHead.IsValid(); err != nil {
		return fmt.Errorf("invalid commit head: %w", err)
	}
	for i, block := range sm.Pending {
		if block == nil {
			return fmt.Errorf("%w: pending block %d is nil", ErrRecoveryState, i)
		}
	}
	anchorHead := sm.CommittedHead.Anchor != nil
	// The first committed successor may be the only state a returning voter
	// can obtain. Its parent is the receiver's verified anchor, never a QC
	// supplied by the peer. Keep both QCs of the head and all suffix checks.
	first := !anchorHead && sm.CommittedHead.Block.Anchor != nil
	if first {
		local, ok := anchor.(interface{ RootAnchor() *rctypes.EpochAnchor })
		if !ok || history == nil || !local.RootAnchor().Matches(sm.CommittedHead.Block.Anchor) ||
			!isEmptyCommitInfo(sm.CommittedHead.Qc.LedgerCommitInfo) {
			return ErrRecoveryEpoch
		}
	}
	if anchorHead {
		if history == nil || anchor == nil {
			return ErrRecoveryEpoch
		}
		if err := anchor.VerifyRecoveryAnchor(sm.CommittedHead); err != nil {
			return fmt.Errorf("invalid recovery anchor: %w", err)
		}
	}
	if history != nil {
		epoch := tb.GetEpoch()
		// The head's commit QC commits the head, so the empty seal of a QC that commits nothing is never valid there. A QC elsewhere in the
		// state may carry it (recoveryQCEpoch); refusing it here keeps the typed epoch refusal this slot had before the empty seal was
		// admitted, instead of leaving the root to find the inconsistency when it builds the head (NewRootBlock).
		if !anchorHead && sm.CommittedHead.CommitQc != nil && isEmptyCommitInfo(sm.CommittedHead.CommitQc.LedgerCommitInfo) {
			return fmt.Errorf("%w: the committed head's commit QC commits nothing", ErrRecoveryEpoch)
		}
		if sm.CommittedHead.Block.Epoch != epoch ||
			(!anchorHead && (!recoveryQCEpoch(sm.CommittedHead.Block.Qc, epoch) ||
				!recoveryQCEpoch(sm.CommittedHead.Qc, epoch) ||
				!recoveryQCEpoch(sm.CommittedHead.CommitQc, epoch))) {
			return ErrRecoveryEpoch
		}
		for _, block := range sm.Pending {
			if block == nil || block.Epoch != epoch || (block.Anchor == nil && !recoveryQCEpoch(block.Qc, epoch)) ||
				(block.Anchor != nil && (!anchorHead || block.Anchor.Epoch != sm.CommittedHead.Anchor.Epoch ||
					block.Anchor.Slot != sm.CommittedHead.Anchor.Slot ||
					!slices.Equal(block.Anchor.GenesisID, sm.CommittedHead.Anchor.GenesisID) ||
					!slices.Equal(block.Anchor.StateRoot, sm.CommittedHead.Anchor.StateRoot))) {
				return ErrRecoveryEpoch
			}
		}
	}
	// Block from genesis round does not have a Qc
	if !anchorHead && !first && sm.CommittedHead.GetRound() > rctypes.GenesisRootRound {
		if err := verifyStateQC(sm.CommittedHead.Block.Qc, tb, signing, pin); err != nil {
			return fmt.Errorf("block qc verification error: %w", err)
		}
	}
	if !anchorHead {
		if err := verifyStateQC(sm.CommittedHead.Qc, tb, signing, pin); err != nil {
			return fmt.Errorf("qc verification error: %w", err)
		}
		if err := verifyStateQC(sm.CommittedHead.CommitQc, tb, signing, pin); err != nil {
			return fmt.Errorf("commit qc verification error: %w", err)
		}
	}
	// verify node blocks
	for _, n := range sm.Pending {
		if n == nil {
			return errors.New("invalid block node: block is nil")
		}
		if err := n.IsValid(); err != nil {
			return fmt.Errorf("invalid block node: %w", err)
		}
		if n.Qc != nil {
			if err := verifyStateQC(n.Qc, tb, signing, pin); err != nil {
				return fmt.Errorf("block node qc verification error: %w", err)
			}
		}
	}
	if err := sm.verifyTimestamps(); err != nil {
		return err
	}
	for _, c := range sm.CommittedHead.ShardInfo {
		// IsValid above permits absent LastCRs (a shard which has not been certified yet): there is no UC to verify in that case.
		if c.UC == nil {
			continue
		}
		ucTrust := tb
		if history != nil {
			historical, err := history.ByEpoch(c.UC.GetRootEpoch())
			if err != nil {
				return fmt.Errorf("%w for epoch %d: %w", ErrHistoricalTrustBase, c.UC.GetRootEpoch(), err)
			}
			if historical.Epoch != c.UC.GetRootEpoch() {
				return fmt.Errorf("%w for epoch %d: returned epoch %d", ErrHistoricalTrustBase, c.UC.GetRootEpoch(), historical.Epoch)
			}
			if historical.Verified != nil {
				// an epoch the verified Q3 history activated: its own projection, with its own weights, never a V1 or V2 body
				if historical.V1 != nil || historical.V2 != nil || historical.Verified.Epoch != historical.Epoch {
					return fmt.Errorf("%w for epoch %d: invalid body variant", ErrHistoricalTrustBase, historical.Epoch)
				}
				ucTrust = historical.Verified
			} else if historical.V1 != nil && historical.V2 == nil {
				ucTrust = historical.V1
			} else if historical.V2 != nil && historical.V1 == nil {
				ucTrust, err = v2UCTrustBase(historical)
				if err != nil {
					return fmt.Errorf("%w for epoch %d: %w", ErrHistoricalTrustBase, historical.Epoch, err)
				}
			} else {
				return fmt.Errorf("%w for epoch %d: invalid body variant", ErrHistoricalTrustBase, historical.Epoch)
			}
		}
		if err := verifyRecoveryUC(c, ucTrust, hashAlgorithm, history != nil); err != nil {
			if history != nil {
				return fmt.Errorf("%w for %s-%s: %w", ErrHistoricalUC, c.Partition, c.Shard, err)
			}
			return fmt.Errorf("certificate for %s is invalid: %w", c.Partition, err)
		}
	}
	return nil
}

func verifyRecoveryUC(c ShardInfo, trust types.RootTrustBase, hashAlgorithm crypto.Hash, historical bool) error {
	// ShardInfo.IsValid permits an absent last certificate and has refused every incomplete one; only the legacy path, which has no
	// shard without a certificate, would dereference the absent one.
	if c.UC == nil {
		return fmt.Errorf("%w: shard %s-%s has no certificate", ErrRecoveryState, c.Partition, c.Shard)
	}
	if c.UC.UnicityTreeCertificate == nil {
		return fmt.Errorf("%w: shard %s-%s: %w", ErrRecoveryState, c.Partition, c.Shard, types.ErrUnicityTreeCertificateIsNil)
	}
	partition, shard, conf := c.UC.GetPartitionID(), c.UC.GetShardID(), []byte(nil)
	if historical {
		partition, shard, conf = c.Partition, c.Shard, c.ShardConfHash
	}
	return quorumweight.VerifyUC(c.UC, trust, hashAlgorithm, partition, shard, conf)
}

// v2UCTrustBase adapts an authenticated WP1 body to the legacy UC signature
// verifier. The synthetic value is used only to verify historical seal bytes;
// it is never installed as a current consensus or consumer trust base.
func v2UCTrustBase(record trusthistorystore.Record) (*types.RootTrustBaseV1, error) {
	body := record.V2
	if body == nil || body.Epoch != record.Epoch {
		return nil, errors.New("invalid v2 body")
	}
	if err := body.Validate(); err != nil {
		return nil, fmt.Errorf("invalid v2 body: %w", err)
	}
	if body.Identity() != record.BodyID {
		return nil, errors.New("v2 body identity mismatch")
	}
	nodes := make([]*types.NodeInfo, 0, len(body.Members))
	for _, member := range body.Members {
		nodes = append(nodes, &types.NodeInfo{NodeID: member.NodeID, SigKey: member.ConsensusKey, Stake: member.Weight})
	}
	return quorumweight.NewTrustBase(types.NetworkID(body.NetworkID), nodes,
		types.WithEpoch(body.Epoch), types.WithEpochStart(record.Start), types.WithQuorumThreshold(body.RootThreshold))
}

// recoveryQCEpoch reports whether a QC of recovery state belongs to the receiver's epoch. The epoch of what the QC votes for is always
// required. The epoch of what it commits is required whenever it commits something; a QC that commits nothing carries the empty seal
// (isEmptyCommitInfo) and has no committed block that could cross an epoch. QuorumCert.Verify binds the vote info, and so its epoch, to the
// signed commit info, so skipping the commit epoch for the empty seal accepts nothing that names an old-epoch block.
func recoveryQCEpoch(qc *rctypes.QuorumCert, epoch uint64) bool {
	return qc == nil || (qc.VoteInfo != nil && qc.LedgerCommitInfo != nil &&
		qc.VoteInfo.Epoch == epoch && (isEmptyCommitInfo(qc.LedgerCommitInfo) || qc.LedgerCommitInfo.Epoch == epoch))
}

// isEmptyCommitInfo is the commit info of a QC that commits nothing, exactly as SafetyModule.constructCommitInfo builds it: a seal that
// names no committed block (epoch 0, root round 0, no hash) and no network or time. Every other field of the seal that identifies a
// commit is zero; matching only the epoch would let a seal that names a round or a root hash skip the epoch check.
func isEmptyCommitInfo(seal *types.UnicitySeal) bool {
	return seal != nil && seal.Epoch == 0 && seal.RootChainRoundNumber == 0 && len(seal.Hash) == 0 &&
		seal.NetworkID == 0 && seal.Timestamp == 0
}

func (r *CommittedBlock) GetRound() uint64 {
	if r != nil {
		return r.Block.GetRound()
	}
	return 0
}

func (r *CommittedBlock) IsValid() error {
	if r == nil || r.Block == nil {
		return errors.New("block data is nil")
	}
	if (r.Block.GetVersion() == rctypes.VersionHandoff) != (r.Control != nil) {
		return errors.New("missing or unexpected control checkpoint")
	}
	if r.Anchor != nil {
		if err := r.Anchor.IsValid(); err != nil {
			return err
		}
		if r.Block.Version != rctypes.VersionHandoff || r.Block.Payload == nil || !r.Block.Payload.IsEmpty() ||
			r.Block.Payload.Version != rctypes.VersionHandoff || r.Block.Anchor == nil || r.Block.Qc != nil ||
			r.Block.Round != r.Anchor.Slot || r.Block.Epoch != r.Anchor.Epoch ||
			!slices.Equal(r.Block.Anchor.GenesisID, r.Anchor.GenesisID) || !slices.Equal(r.Block.Anchor.StateRoot, r.Anchor.StateRoot) ||
			r.Block.Anchor.Slot != r.Anchor.Slot || r.Block.Anchor.Epoch != r.Anchor.Epoch ||
			r.Qc != nil || r.CommitQc != nil || r.Control == nil || r.Control.Epoch+1 != r.Anchor.Epoch {
			return ErrRecoveryEpoch
		}
	}
	if r.Control != nil {
		if (r.Anchor == nil && r.Control.Epoch != r.Block.Epoch) || r.Control.Network == 0 || len(r.Control.PredecessorBodyID) != 32 {
			return errors.New("invalid control checkpoint")
		}
	}
	if r.Leader != nil {
		if r.Control == nil || r.Leader.Epoch != r.Control.Epoch {
			return errors.New("leader state without the control state of its epoch")
		}
		if err := r.Leader.Valid(); err != nil {
			return err
		}
	}
	for _, si := range r.ShardInfo {
		if r.Control != nil && rctypes.ReservedPartition(si.Partition) {
			return errors.New("reserved root partition cannot be shard info")
		}
		if err := si.IsValid(); err != nil {
			return fmt.Errorf("invalid ShardInfo[%s - %s]: %w", si.Partition, si.Shard, err)
		}
	}
	if r.Block == nil {
		return fmt.Errorf("block data is nil")
	}
	if r.Anchor == nil {
		if err := r.Block.IsValid(); err != nil {
			return fmt.Errorf("invalid block data: %w", err)
		}
	}
	if r.Anchor != nil {
		return nil
	}

	if r.Qc == nil {
		return recoveryStateError("commit head is missing qc certificate")
	}
	if r.CommitQc == nil {
		return recoveryStateError("commit head is missing commit qc certificate")
	}
	return nil
}

func (si *ShardInfo) IsValid() error {
	if si.AssignmentStart != 0 && (si.AssignmentStart > si.IRTR.Round) {
		return ErrRecoveryState
	}
	if si.Partition == 0 {
		return errors.New("missing partition id")
	}
	if len(si.PrevEpochStat) == 0 {
		return errors.New("missing PrevEpochStat")
	}
	if len(si.PrevEpochFees) == 0 {
		return errors.New("missing PrevEpochFees")
	}
	if len(si.Fees) == 0 {
		return errors.New("missing Fees")
	}

	if err := si.IR.IsValid(); err != nil {
		return fmt.Errorf("invalid input record: %w", err)
	}
	if len(si.ShardConfHash) == 0 {
		return errors.New("shard conf hash not set")
	}

	return si.LastResponseIsValid()
}

// LastResponseIsValid checks the form of the shard's retained last response: there is none, or it is a well-formed certificate together with its
// technical record. The state root does not cover the response, so whoever takes a shard info from a peer needs this check besides the root's.
func (si *ShardInfo) LastResponseIsValid() error {
	if si.UC != nil {
		// The retained UC is the last response of the shard: when the info has moved on to the next epoch before
		// the shard certified in it, the UC still carries the configuration hash of the epoch it was issued in, so
		// it can not be compared with the one of the info here (the recovery binding checks it against the
		// configurations of the shard, see storage.validateRecoveredShard).
		if err := certification.CheckShardID(si.Shard); err != nil {
			return err
		}
		if err := certification.CheckCertificateStructure(si.UC); err != nil {
			return fmt.Errorf("invalid UC: %w", err)
		}
		if err := si.UC.IsValid(si.Partition, si.Shard, nil); err != nil {
			return fmt.Errorf("invalid UC: %w", err)
		}
		if si.TR == nil {
			return fmt.Errorf("%w: missing TR of CertificationResponse", ErrRecoveryState)
		}
		if err := si.TR.IsValid(); err != nil {
			return fmt.Errorf("invalid TR of CertificationResponse: %w", err)
		}
	}

	return si.QualityPreimagesValid()
}

// QualityPreimagesValid checks the bounded native records and both TR
// commitments. Restoring roots additionally validate their historic
// assignment contexts and live measurement windows.
func (si *ShardInfo) QualityPreimagesValid() error {
	if si.Stat.Summary == nil {
		if si.LastQualityPair != nil {
			return quality.ErrMismatch
		}
		return nil
	}
	current, err := types.Cbor.Marshal(si.Stat)
	if err != nil {
		return err
	}
	if len(si.PrevEpochStat) > quality.MaxRecordBytes || len(current) > quality.MaxRecordBytes {
		return quality.ErrLength
	}
	previous, err := quality.DecodeRecord(si.PrevEpochStat)
	if err != nil {
		return err
	}
	record, err := quality.DecodeRecord(current)
	if err != nil {
		return err
	}
	if record.Summary.ShardEpoch != si.IRTR.Epoch ||
		previous.Summary.RootEpoch > record.Summary.RootEpoch ||
		previous.Summary.ShardEpoch > record.Summary.ShardEpoch {
		return quality.ErrMismatch
	}
	pairBytes, err := quality.EncodePair(previous, record)
	if err != nil {
		return err
	}
	pair, err := quality.DecodePair(pairBytes)
	if err != nil {
		return err
	}
	digest := pair.StatHash()
	if !bytes.Equal(digest[:], si.IRTR.StatHash) {
		return quality.ErrMismatch
	}
	if si.UC == nil || si.UC.UnicitySeal == nil || si.TR == nil {
		return quality.ErrMissing
	}
	last, err := quality.DecodePair(si.LastQualityPair)
	if err != nil {
		return err
	}
	digest = last.StatHash()
	if !bytes.Equal(digest[:], si.TR.StatHash) {
		return quality.ErrMismatch
	}
	trHash, err := si.TR.Hash()
	if err != nil || !bytes.Equal(trHash, si.UC.TRHash) {
		return quality.ErrMismatch
	}
	summary := last.Current().Summary
	previousSummary := last.Previous().Summary
	if summary.RootEpoch != si.UC.UnicitySeal.Epoch || summary.ShardEpoch != si.TR.Epoch ||
		summary.ObservationRound > si.UC.UnicitySeal.RootChainRoundNumber ||
		previousSummary.RootEpoch > summary.RootEpoch || previousSummary.ShardEpoch > summary.ShardEpoch ||
		previousSummary.ObservationRound > si.UC.UnicitySeal.RootChainRoundNumber {
		return quality.ErrMismatch
	}
	return nil
}

// malformedRecoveryState is an ErrRecoveryState refusal whose message is the bare detail, as the checks that predate the sentinel
// reported it: errors.Is reaches ErrRecoveryState while the text stays unchanged.
type malformedRecoveryState string

func (e malformedRecoveryState) Error() string { return string(e) }

func (e malformedRecoveryState) Unwrap() error { return ErrRecoveryState }

func recoveryStateError(detail string) error { return malformedRecoveryState(detail) }
