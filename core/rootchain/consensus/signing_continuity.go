package consensus

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrSigningConflict is a confirmed conflict between this root's retained signing state and a certificate a peer served: this root must not sign
// again until an operator has seen it (#1611). Nothing automatic clears it, and retrying an installation never restores signing under it.
var ErrSigningConflict = errors.New("the retained signing state conflicts with a peer's certificate")

// ErrSigningUnavailable is a retained signing state that cannot be read right now. It is transient: a start that meets it signs nothing, stays
// up and asks again.
var ErrSigningUnavailable = errors.New("the retained signing state cannot be read")

// SigningConflict compares a certificate a peer served with this root's retained signing state, and reports a conflict -- or a state it could not
// read -- when there is one. It can only ever refuse: a certificate that does not contradict the retained state is no evidence that the state is
// the original one, so this is a cross-check before an installation resume (#1611), never a clearance.
//
// Two things are compared, and nothing else:
//
//   - the round. This root records every decision it releases, and raises its highest signed round with it, before the signature leaves, so a
//     certificate that names this root's key at a round above that mark proves that signatures above the mark exist. That is the conflict.
//   - the statement of a slot this root still retains. A vote and a timeout are different statements and may both exist for one round, and a
//     slot this root retains nothing for says nothing at all: decisions are compacted, and legacy signing keeps one high-water mark and the last
//     vote instead of a row per timeout. Only the same slot with a different statement is a conflict.
func (x *ConsensusManager) SigningConflict(cert *drctypes.QuorumCert) error {
	if cert == nil || cert.VoteInfo == nil || x.safety == nil {
		return nil
	}
	author := x.safety.peerID
	if author == "" || !namesSigner(cert, author) {
		return nil
	}
	epoch, round := cert.VoteInfo.Epoch, cert.VoteInfo.RoundNumber
	if highest := x.HighestSignedRound(); round > highest {
		return fmt.Errorf("%w: a certificate names this root in epoch %d round %d, above the highest round this root recorded signing (%d)",
			ErrSigningConflict, epoch, round, highest)
	}
	_, message, err := x.retainedDecision(storage.DecisionVote, epoch, round)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSigningUnavailable, err)
	}
	if message == nil {
		return nil // not retained, or a timeout at the same round: neither is a conflict
	}
	var vote abdrc.VoteMsg
	if err := types.Cbor.Unmarshal(message, &vote); err != nil {
		return fmt.Errorf("%w: the vote this root retained for epoch %d round %d cannot be decoded: %v", ErrSigningConflict, epoch, round, err)
	}
	if v := vote.VoteInfo; v == nil || v.Epoch != epoch || v.RoundNumber != round || v.ParentRoundNumber != cert.VoteInfo.ParentRoundNumber ||
		!bytes.Equal(v.CurrentRootHash, cert.VoteInfo.CurrentRootHash) {
		return fmt.Errorf("%w: this root retained a different vote for epoch %d round %d than the certificate carries", ErrSigningConflict, epoch, round)
	}
	return nil
}

// HighestSignedRound is the highest round this root durably recorded a decision for: it is raised in the same write as the decision, before the
// signature is released, so it never runs behind what this root may have signed.
func (x *ConsensusManager) HighestSignedRound() uint64 {
	if x.safety == nil || x.safety.storage == nil {
		return 0
	}
	return x.safety.storage.GetHighestVotedRound()
}

// CheckSigningContinuity reads this root's retained signing state without comparing it with anything. An unreadable store is
// ErrSigningUnavailable and a retained decision that does not decode is ErrSigningConflict, so that a state that must not sign is never resumed
// on the strength of its own silence.
func (x *ConsensusManager) CheckSigningContinuity() error {
	if x.HighestSignedRound() == 0 {
		return nil // nothing recorded: nothing to read and nothing to contradict
	}
	reader, ok := x.safety.storage.(interface{ ReadLastVote() (any, error) })
	if !ok {
		return nil // a store that keeps no last vote has nothing this check can read
	}
	_, err := reader.ReadLastVote()
	switch {
	case err == nil, errors.Is(err, storage.ErrNoLastVote):
		return nil
	case errors.Is(err, storage.ErrCorruptVote):
		return fmt.Errorf("%w: %v", ErrSigningConflict, err)
	default:
		return fmt.Errorf("%w: %v", ErrSigningUnavailable, err)
	}
}

// CommittedPosition is the epoch and round of the committed head.
func (x *ConsensusManager) CommittedPosition() (epoch, round uint64) {
	blocks := x.blockStore()
	if blocks == nil {
		return 0, 0
	}
	return blocks.CommittedPosition()
}

// retainedDecision is the decision this root retained for a slot, nil when it retains none.
func (x *ConsensusManager) retainedDecision(kind storage.DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
	decisions, err := x.safety.decisions()
	if err != nil {
		return nil, nil, err
	}
	return decisions.SignedDecision(kind, epoch, round)
}

// namesSigner reports whether the certificate carries a signature of the node: the seal signatures of a committing scheme 2 certificate carry the
// same signers, so either one names a root that signed the round.
func namesSigner(cert *drctypes.QuorumCert, author string) bool {
	if _, ok := cert.Signatures[author]; ok {
		return true
	}
	_, ok := cert.SealSignatures[author]
	return ok
}
