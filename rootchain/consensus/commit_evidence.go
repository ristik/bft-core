package consensus

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/evmroot"
	"github.com/unicitynetwork/bft-core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/rootchain/consensus/types"
)

// commitEvidenceHolder is the part of the block store that holds the assignment evidence of H (bft-core#1381).
type commitEvidenceHolder interface {
	MissingCommitEvidence(c *evmroot.ControlState) (bodyID, digest []byte, missing bool, err error)
	RetainCommitEvidence(bodyID, digest, preimage []byte) error
}

// fetchCommitEvidence makes the candidate an endorsed control binds for its H available to the store before a block extending that control
// is executed: a root that never executed the Freeze (it recovered from a committed head past it) holds the authenticated control but not
// the candidate, and the executor refuses H without it rather than executing it as root-only. The bytes are content-addressed by the
// digest the control commits, so any root can serve them; they are checked and retained before the block is executed. A candidate that
// cannot be had defers H (the executor refuses it as unavailable, the node does not vote), and the node asks again on the next proposal
// or recovery. One deadline bounds the step, as for the witnesses.
func (x *ConsensusManager) fetchCommitEvidence(ctx context.Context, store commitEvidenceHolder, control *evmroot.ControlState, peers func() []peer.ID) error {
	if store == nil || control == nil {
		return nil
	}
	bodyID, digest, missing, err := store.MissingCommitEvidence(control)
	if err != nil || !missing {
		return err
	}
	if x.witnesses == nil {
		return storage.ErrAssignmentEvidence
	}
	budget := 5 * time.Second
	if x.params != nil && x.params.LocalTimeout > 0 {
		budget = x.params.LocalTimeout / 2
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var hash [32]byte
	copy(hash[:], digest)
	data, err := x.witnesses(ctx, hash, peers(), storage.MaxCandidateBytes)
	if err != nil {
		return errors.Join(storage.ErrAssignmentEvidence, err)
	}
	if sha256.Sum256(data) != hash {
		return errors.Join(storage.ErrAssignmentEvidence, errors.New("the fetched bytes are not the bound candidate"))
	}
	return store.RetainCommitEvidence(bodyID, digest, data)
}

// fetchBlockCommitEvidence is fetchCommitEvidence for a block about to be executed on its parent in the store, when the block carries a
// Commit: an Abort or any other block executes from the authenticated parent alone and never waits for the candidate.
func (x *ConsensusManager) fetchBlockCommitEvidence(ctx context.Context, store *storage.BlockStore, block *drctypes.BlockData) error {
	if store == nil || block == nil || block.Payload == nil || len(block.Payload.HandoffRecords) == 0 || !storage.IsCommitRecord(block.Payload.HandoffRecords[0]) {
		return nil
	}
	parent, err := store.Block(block.GetParentRound())
	if err != nil || parent == nil {
		return nil // the executor refuses a block without its parent
	}
	return x.fetchCommitEvidence(ctx, store, parent.ShardState.Control, func() []peer.ID { return x.witnessPeers(block) })
}
