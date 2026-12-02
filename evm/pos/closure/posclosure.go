// Package posclosure connects the root's P85 CloseLiability executor to the history it must be judged against: the closed epoch's own
// trust base, and the EVM assignment the orchestration installed when H was ordered. It owns no rule; storage decides.
package posclosure

import (
	"context"
	"crypto"
	"crypto/sha256"
	"errors"
	"fmt"

	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/evm/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrHistory reports history the closure cannot be judged against.
var ErrHistory = errors.New("posclosure: closure history unavailable")

// TrustBases is the root's trust base store.
type TrustBases interface {
	GetByEpoch(epoch uint64) (*types.RootTrustBaseV1, error)
	SigningConfig(epoch uint64) (votesig.Config, error)
}

// Orchestration is the shard configuration history with the retained identity records.
type Orchestration interface {
	ShardConfig(partition types.PartitionID, shard types.ShardID, rootRound uint64) (*types.PartitionDescriptionRecord, error)
	AcknowledgedIdentities(partition types.PartitionID, shard types.ShardID, epoch uint64) ([]assignment.Identity, [32]byte, error)
	// CustodyAssignmentID is the key custody holds that epoch's assignment under (a primary result's is derived from its result id).
	CustodyAssignmentID(partition types.PartitionID, shard types.ShardID, epoch uint64) ([32]byte, error)
}

// History implements ClosureHistory over the root's stores for the EVM shard.
type History struct {
	Partition     types.PartitionID
	Shard         types.ShardID
	TrustBases    TrustBases
	Orchestration Orchestration
}

func (h History) TrustBase(epoch uint64) (*types.RootTrustBaseV1, votesig.Config, error) {
	tb, err := h.TrustBases.GetByEpoch(epoch)
	if err != nil || tb == nil {
		return nil, votesig.Config{}, errors.Join(ErrHistory, fmt.Errorf("trust base of epoch %d", epoch), err)
	}
	cfg, err := h.TrustBases.SigningConfig(epoch)
	if err != nil {
		return nil, votesig.Config{}, errors.Join(ErrHistory, fmt.Errorf("signing configuration of epoch %d", epoch), err)
	}
	return tb, cfg, nil
}

// Assignment is the configuration installed at the root round H was ordered, and its identity records: the EVM assignment the handoff
// terminates (acknowledged or still pending, whichever the root's committee of that epoch was installed with).
func (h History) Assignment(orderRound uint64) ([]byte, []assignment.Identity, [32]byte, error) {
	var none [32]byte
	conf, err := h.Orchestration.ShardConfig(h.Partition, h.Shard, orderRound)
	if err != nil || conf == nil {
		return nil, nil, none, errors.Join(ErrHistory, fmt.Errorf("shard configuration at round %d", orderRound), err)
	}
	confHash, err := conf.Hash(crypto.SHA256)
	if err != nil {
		return nil, nil, none, errors.Join(ErrHistory, err)
	}
	ids, _, err := h.Orchestration.AcknowledgedIdentities(h.Partition, h.Shard, conf.Epoch)
	if err != nil {
		return nil, nil, none, errors.Join(ErrHistory, err)
	}
	assignment, err := h.Orchestration.CustodyAssignmentID(h.Partition, h.Shard, conf.Epoch)
	if err != nil {
		return nil, nil, none, errors.Join(ErrHistory, err)
	}
	return confHash, ids, assignment, nil
}

// Authority is the storage.ClosureAuthority over a verifier.
type Authority struct {
	Verifier ClosureVerifier
}

// New builds the authority of the EVM shard.
func New(history History) Authority {
	return Authority{Verifier: ClosureVerifier{Partition: history.Partition, Shard: history.Shard, History: history}}
}

func (a Authority) VerifyClosure(witness []byte, closedEpoch uint64, domain assignment.Deployment) (storage.ClosureFacts, error) {
	ev, err := a.Verifier.Verify(witness, closedEpoch)
	if err != nil {
		return storage.ClosureFacts{}, err
	}
	facts := storage.ClosureFacts{ClosedEpoch: ev.ClosedEpoch, BundleID: ev.BundleID, HRecordID: ev.HRecordID, HRound: ev.HRound,
		TerminalRoot: ev.TerminalRoot, AssignmentID: ev.AssignmentID, Closed: ev.Closed}
	facts.ExposureDigest, facts.DigestError = evmassign.AssignmentExposureDigest(domain, facts.AssignmentID, facts.Closed)
	if facts.DigestError == nil {
		facts.KeyHistoryDigest, facts.DigestError = evmassign.KeyHistoryDigest(facts.Closed)
	}
	return facts, nil
}

var _ storage.ClosureAuthority = Authority{}
var _ ClosureHistory = History{}

// BundleSource serves the finalized terminal bundle of a handoff: the bundle that opens epoch (so closes epoch-1). The consensus manager
// is one.
type BundleSource interface {
	HandoffBundle(ctx context.Context, epoch uint64) (*handoffdelivery.Bundle, error)
}

// Proposer builds the mandatory CloseLiability control a leader includes, from the root's own retained bundle. The witness is the exact
// canonical bundle bytes; the control commits to their SHA-256 and to the closure the verifier establishes from them, and the digests
// are derived from the frozen identity records, never read from the bundle's submitter.
//
// On a validator-registry chain Registry is set and Deployment names VR: its network and chain id words, and VR's address in place of
// custody's. The control is then a UNICITY_VR_CONTROL op 1 whose exposure digest is formed in the VR domain (design section 5.6).
type Proposer struct {
	Source     BundleSource
	Authority  Authority
	Deployment storage.PosDeployment
	Registry   bool
}

// WitnessSource is a BundleSource that serves the canonical witness itself, whatever the body version of the handoff.
type WitnessSource interface {
	ClosureWitness(ctx context.Context, epoch uint64) ([]byte, error)
}

func (p Proposer) witness(closedEpoch uint64) ([]byte, error) {
	if src, ok := p.Source.(WitnessSource); ok {
		return src.ClosureWitness(context.Background(), closedEpoch+1)
	}
	bundle, err := p.Source.HandoffBundle(context.Background(), closedEpoch+1)
	if err != nil || bundle == nil {
		return nil, errors.Join(ErrHistory, err)
	}
	return handoffdelivery.EncodeBundle(*bundle)
}

func (p Proposer) Closure(closedEpoch, orderingEpoch, orderingRound uint64) (rctypes.PosControl, []byte, error) {
	raw, err := p.witness(closedEpoch)
	if err != nil {
		return rctypes.PosControl{}, nil, errors.Join(ErrHistory, fmt.Errorf("terminal bundle of epoch %d", closedEpoch), err)
	}
	ev, err := p.Authority.Verifier.Verify(raw, closedEpoch)
	if err != nil {
		return rctypes.PosControl{}, nil, err
	}
	exposure, err := evmassign.AssignmentExposureDigest(p.Deployment.Deployment, ev.AssignmentID, ev.Closed)
	if err != nil {
		return rctypes.PosControl{}, nil, err
	}
	keys, err := evmassign.KeyHistoryDigest(ev.Closed)
	if err != nil {
		return rctypes.PosControl{}, nil, err
	}
	data := storage.ClosureData{AssignmentID: ev.AssignmentID, HRound: ev.HRound, HRecordID: ev.HRecordID, TerminalRoot: ev.TerminalRoot,
		ExposureDigest: exposure, KeyHistoryDigest: keys}
	return rctypes.PosControl{Registry: p.Registry, Network: p.Deployment.RootNetwork, ChainID: p.Deployment.ChainID, Custody: p.Deployment.Custody,
		OrderingEpoch: orderingEpoch, OrderingRound: orderingRound, Op: rctypes.OpCloseLiability,
		Close: &rctypes.CloseContext{ClosedEpoch: closedEpoch, BundleSemanticID: ev.BundleID}, Data: data.Encode(),
		WitnessHash: sha256.Sum256(raw)}, raw, nil
}

var _ storage.ClosureProposer = Proposer{}
