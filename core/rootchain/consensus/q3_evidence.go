package consensus

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"

	basetypes "github.com/unicitynetwork/bft-go-base/types"
)

// ErrNoQ3Evidence is returned when this validator holds no committed V3 activation for the epoch: no Q3 history, no committed
// checkpoint of the handoff into it, or a retained body or receipt set that is not the V3 one.
var ErrNoQ3Evidence = errors.New("no committed Q3 activation evidence for the epoch")

// Q3ActivationEvidence assembles, from this validator's own committed old tip and the artifacts it retained when it admitted the
// Freeze, everything the activation of the successor epoch needs beyond the verified history: the link (V3 body, the evidence its
// candidate rests on, the old committee's commit proof and the readiness receipts of every member), the committed checkpoint the
// successor's root anchor is installed from, and the candidate preimage of a coupled change (nil for a root-only one).
//
// Nothing here is trusted by the receiver: the link's claim is left empty, the history derives it, and the checkpoint is
// re-authenticated against the verified entry. The evidence is the leader's and every endorser's identical retained copy, so any root
// peer can serve it.
//
// Out of an epoch that endorses final handoffs there is no evidence until this validator also holds the endorsement certificate: handoff.ErrNotEndorsed then
// says that it does hold the committed handoff. A validator without the handoff gets ErrNoQ3Evidence alone.
func (x *ConsensusManager) Q3ActivationEvidence(epoch uint64) (q3format.Link, *abdrc.CommittedBlock, []byte, error) {
	if x.q3 == nil || x.params.NetworkProfileVersion != storage.ProfileHandoff || epoch < 2 {
		return q3format.Link{}, nil, nil, fmt.Errorf("%w: epoch %d", ErrNoQ3Evidence, epoch)
	}
	return q3ActivationEvidence(x.blockStore(), epoch, x.handoffEndorsement)
}

// q3EvidenceSource is what the evidence is assembled from: the committed checkpoint of the handoff and the artifacts retained when the
// Freeze was admitted (the block store).
type q3EvidenceSource interface {
	HandoffCheckpoint() (*abdrc.CommittedBlock, *basetypes.UnicityTreeCertificate, handoffstate.OrderedHandoffRecord, error)
	HandoffBody(id []byte) ([]byte, error)
	HandoffReceipts(id []byte) ([]byte, error)
	// HandoffCommittedPreimage is the committed candidate the body binds: a VR handoff's candidate v6, never its retained v5 view.
	HandoffCommittedPreimage(id []byte) ([]byte, error)
}

// endorse gives the two certificates of the package (ConsensusManager.handoffEndorsement) and is asked once the committed handoff is there; nil takes the
// checkpoint's own and no endorsement.
func q3ActivationEvidence(src q3EvidenceSource, epoch uint64, endorse func(handoffstate.OrderedHandoffRecord, *drctypes.QuorumCert) (commit, endorsement *drctypes.QuorumCert, err error)) (q3format.Link, *abdrc.CommittedBlock, []byte, error) {
	none := q3format.Link{}
	head, path, record, err := src.HandoffCheckpoint()
	if err != nil || head == nil || head.Control == nil || head.CommitQc == nil || record.Epoch+1 != epoch {
		return none, nil, nil, fmt.Errorf("%w: no committed checkpoint into epoch %d", ErrNoQ3Evidence, epoch)
	}
	var endorsement *drctypes.QuorumCert
	if endorse != nil {
		strict := *head
		if strict.CommitQc, endorsement, err = endorse(record, head.CommitQc); err != nil {
			return none, nil, nil, fmt.Errorf("%w: epoch %d: %w", ErrNoQ3Evidence, epoch, err)
		}
		head = &strict
	}
	rawBody, err := src.HandoffBody(record.NextBodyID)
	if err != nil || len(rawBody) == 0 {
		return none, nil, nil, fmt.Errorf("%w: no retained body", ErrNoQ3Evidence)
	}
	body, err := q3format.DecodeBody(rawBody)
	if err != nil {
		return none, nil, nil, errors.Join(ErrNoQ3Evidence, err)
	}
	if id := body.Identity(); string(id[:]) != string(record.NextBodyID) {
		return none, nil, nil, fmt.Errorf("%w: the retained body is not the committed one", ErrNoQ3Evidence)
	}
	rawReceipts, err := src.HandoffReceipts(record.NextBodyID)
	if err != nil {
		return none, nil, nil, fmt.Errorf("%w: no retained readiness receipts", ErrNoQ3Evidence)
	}
	candidate, err := src.HandoffCommittedPreimage(record.NextBodyID)
	if err != nil {
		return none, nil, nil, errors.Join(ErrNoQ3Evidence, err)
	}
	// An exact recovery K retained no receipts; the link then carries its preimage, from which the history re-derives the exemption. Every
	// other activation needs the retained receipt set.
	var receipts []q3format.Receipt
	if len(rawReceipts) != 0 {
		if receipts, err = q3format.DecodeReceipts(rawReceipts); err != nil {
			return none, nil, nil, errors.Join(ErrNoQ3Evidence, err)
		}
	} else if len(candidate) == 0 {
		return none, nil, nil, fmt.Errorf("%w: no retained readiness receipts", ErrNoQ3Evidence)
	}
	var digest []byte
	if len(candidate) != 0 {
		sum := sha256.Sum256(candidate)
		digest = sum[:]
	} else {
		operator, err := handoffstate.D4OperatorCandidateDigest(body.Members)
		if err != nil {
			return none, nil, nil, errors.Join(ErrNoQ3Evidence, err)
		}
		digest = operator[:]
	}
	// The exported preimage and its digest are the ones the committed body binds: never a view of them (a VR handoff's retained v5 view
	// hashes to another digest), so nothing is served that the receiver's history must refuse.
	if !bytes.Equal(body.ChangeRecordHash, handoffstate.D4CandidateContextHash(record.Network, record.PredecessorBodyID, record.Attempt, digest, body.EarliestActivation)) {
		return none, nil, nil, fmt.Errorf("%w: the retained candidate is not the one the committed body binds", ErrNoQ3Evidence)
	}
	proof, err := basetypes.Cbor.Marshal(handoff.OldCommitProof{Profile: handoffstate.D4Profile, Record: record, Control: *head.Control, ControlPath: path, CommitQC: head.CommitQc,
		Endorsement: endorsement})
	if err != nil {
		return none, nil, nil, err
	}
	link := q3format.Link{Body: body, Proof: proof, Receipts: receipts, Preimage: append([]byte(nil), candidate...),
		Evidence: q3format.Evidence{Summary: body.StateSummary, FrozenParent: append([]byte(nil), head.Control.FrozenParent...), CandidateDigest: digest}}
	return link, head, candidate, nil
}

// SafetyModule is the manager's safety module: the participant a q3active.Runtime requires to be bound to its history.
func (x *ConsensusManager) SafetyModule() *SafetyModule { return x.safety }
