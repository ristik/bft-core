package posclosure

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrClosure reports a terminal bundle that does not establish a closure.
var ErrClosure = errors.New("handoff delivery: bundle does not establish a closure")

// ClosureHistory is the root's committed history a closure is judged against. Nothing in it comes from the bundle's submitter.
type ClosureHistory interface {
	// TrustBase is the trust base of the closed root epoch and the signing configuration of its commit certificates.
	TrustBase(epoch uint64) (*types.RootTrustBaseV1, votesig.Config, error)
	// Assignment is the EVM shard's installed configuration hash at the root round the handoff was ordered, with the frozen identity
	// records and the assignment hash of the assignment that configuration carries (the one H terminates).
	Assignment(orderRound uint64) (confHash []byte, identities []assignment.Identity, assignmentID [32]byte, err error)
}

// ClosureEvidence is what a verified terminal bundle establishes about the closed epoch (see storage.ClosureFacts).
type ClosureEvidence struct {
	ClosedEpoch  uint64
	BundleID     [32]byte
	HRecordID    [32]byte
	HRound       uint64
	TerminalRoot [32]byte
	AssignmentID [32]byte
	Closed       []assignment.Identity
}

// ClosureVerifier verifies terminal bundles of the (one) EVM shard.
type ClosureVerifier struct {
	Partition types.PartitionID
	Shard     types.ShardID
	History   ClosureHistory
}

// Verify checks the canonical bundle bytes against the closed epoch's own committee and the shard configuration installed when H was
// ordered. The committee that signed the committed record must be the closed epoch's (the proof verifier binds the record's epoch to the
// trust base it is given), so a bundle of another handoff, or one signed by a later committee, is not a closure of this epoch.
func (v ClosureVerifier) Verify(witness []byte, closedEpoch uint64) (ClosureEvidence, error) {
	if w, ok := handoffdelivery.DecodeWitnessV3(witness); ok {
		return v.verifyV3(w, closedEpoch)
	}
	bundle, err := handoffdelivery.DecodeBundle(witness)
	if err != nil {
		return ClosureEvidence{}, errors.Join(ErrClosure, err)
	}
	old, cfg, err := v.History.TrustBase(closedEpoch)
	if err != nil {
		return ClosureEvidence{}, errors.Join(ErrClosure, err)
	}
	confHash, ids, assignmentID, err := v.History.Assignment(bundle.Proof.Record.OrderedRound)
	if err != nil {
		return ClosureEvidence{}, errors.Join(ErrClosure, err)
	}
	verified, err := handoffdelivery.VerifySigning(bundle, old, cfg, v.Partition, v.Shard, confHash)
	if err != nil {
		return ClosureEvidence{}, errors.Join(ErrClosure, err)
	}
	if verified.Record.SignerEpoch != closedEpoch {
		return ClosureEvidence{}, fmt.Errorf("%w: the record was committed by epoch %d, not the closed epoch %d", ErrClosure, verified.Record.SignerEpoch, closedEpoch)
	}
	identity, err := handoffdelivery.SemanticIdentity(bundle)
	if err != nil {
		return ClosureEvidence{}, errors.Join(ErrClosure, err)
	}
	return ClosureEvidence{ClosedEpoch: closedEpoch, BundleID: identity, HRecordID: verified.Record.RecordID, HRound: verified.Record.OrderRound,
		TerminalRoot: verified.Record.StateRoot, AssignmentID: assignmentID, Closed: ids}, nil
}

// verifyV3 is Verify for a V3 witness: the same judgement against the closed epoch's own committee and the configuration installed when
// H was ordered, with the V3 body's bindings (body identity, frozen identity, candidate context) in place of the V2 successor body's.
func (v ClosureVerifier) verifyV3(w handoffdelivery.WitnessV3, closedEpoch uint64) (ClosureEvidence, error) {
	fail := func(err error) (ClosureEvidence, error) { return ClosureEvidence{}, errors.Join(ErrClosure, err) }
	body, err := q3format.DecodeBody(w.Body)
	if err != nil {
		return fail(err)
	}
	if err := body.Validate(); err != nil {
		return fail(err)
	}
	if body.Epoch != closedEpoch+1 {
		return fail(fmt.Errorf("the body opens epoch %d, not the epoch after the closed epoch %d", body.Epoch, closedEpoch))
	}
	if w.Snapshot == nil || w.Snapshot.Control == nil || len(w.Snapshot.ShardInfo) == 0 {
		return fail(errors.New("no checkpoint"))
	}
	old, cfg, err := v.History.TrustBase(closedEpoch)
	if err != nil {
		return fail(err)
	}
	r := w.Proof.Record
	confHash, ids, assignmentID, err := v.History.Assignment(r.OrderedRound)
	if err != nil {
		return fail(err)
	}
	verified, err := handoff.VerifyOldCommitProofSigning(w.Proof, old, cfg)
	if err != nil {
		return fail(err)
	}
	if verified.SignerEpoch != closedEpoch {
		return fail(fmt.Errorf("the record was committed by epoch %d, not the closed epoch %d", verified.SignerEpoch, closedEpoch))
	}
	if id := body.Identity(); !bytes.Equal(r.NextBodyID, id[:]) {
		return fail(errors.New("the record names another body"))
	}
	var digest [32]byte
	if len(w.Candidate) != 0 {
		digest = sha256.Sum256(w.Candidate)
	} else if digest, err = handoffstate.D4OperatorCandidateDigest(body.Members); err != nil {
		return fail(err)
	}
	ev := q3format.Evidence{Summary: body.StateSummary, FrozenParent: w.Snapshot.Control.FrozenParent, CandidateDigest: digest[:]}
	if err := q3format.BindCandidate(body, r, ev); err != nil {
		return fail(err)
	}
	if _, err := handoffdelivery.VerifySnapshot(w.Proof, verified, w.Snapshot, v.Partition, v.Shard, confHash); err != nil {
		return fail(err)
	}
	id, err := handoffdelivery.WitnessV3Identity(w)
	if err != nil {
		return fail(err)
	}
	return ClosureEvidence{ClosedEpoch: closedEpoch, BundleID: id, HRecordID: verified.RecordID, HRound: verified.OrderRound,
		TerminalRoot: verified.StateRoot, AssignmentID: assignmentID, Closed: ids}, nil
}
