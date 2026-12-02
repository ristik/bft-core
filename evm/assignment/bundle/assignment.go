// Package assignmentbundle projects a subsequently activated configuration from a handoff bundle.
package assignmentbundle

import (
	"errors"

	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-go-base/types"
)

// AssignmentStepOf derives the EVM assignment context of one verified bundle: from
// its candidate for an assignment handoff, from the checkpoint's own installed
// configuration for a root-only one. The candidate was bound by the old root
// quorum through the successor body, and its claim of the replaced assignment is
// checked against the verified checkpoint's shard, so a bundle cannot name an
// assignment the old committee never installed.
func AssignmentStepOf(b handoffdelivery.Bundle, v handoffdelivery.Verified) (handoff.AssignmentStep, error) {
	var step handoff.AssignmentStep
	if len(v.Shard.ShardConfHash) != 32 {
		return step, handoffdelivery.ErrBundle
	}
	installed := [32]byte(v.Shard.ShardConfHash)
	if len(b.Candidate) == 0 {
		step.OldShardEpoch, step.NewShardEpoch = v.Shard.IRTR.Epoch, v.Shard.IRTR.Epoch
		step.OldActiveConfHash, step.NewActiveConfHash = installed, installed
		return step, nil
	}
	c, err := assignment.DecodeCommittedCandidate(b.Candidate)
	if err != nil {
		return step, errors.Join(handoffdelivery.ErrBundle, err)
	}
	succ, err := c.Successor()
	if err != nil {
		return step, errors.Join(handoffdelivery.ErrBundle, err)
	}
	activated, err := epochtrust.Activate(succ, b.Proof.Record.ActivationRound)
	if err != nil {
		return step, errors.Join(handoffdelivery.ErrBundle, err)
	}
	newHash, err := epochtrust.PDRHash(activated)
	if err != nil || len(c.OldActiveHash) != 32 || c.OldShardEpoch != v.Shard.IRTR.Epoch || [32]byte(c.OldActiveHash) != installed {
		return step, errors.Join(handoffdelivery.ErrBundle, errors.New("candidate does not replace the checkpoint's installed assignment"))
	}
	return handoff.AssignmentStep{Assignment: true, OldShardEpoch: c.OldShardEpoch, NewShardEpoch: succ.Epoch,
		OldActiveConfHash: installed, NewActiveConfHash: newHash}, nil
}

// AssignmentValidators is the validator set and shard epoch of the EVM assignment a bundle's candidate installs, for a bundle that
// carries one (ok false for a root-only handoff, which leaves the shard's validators unchanged). The candidate is the one the verified
// successor body binds (Verify checked it), so call this on a verified bundle.
func AssignmentValidators(b handoffdelivery.Bundle) (epoch uint64, validators []*types.NodeInfo, ok bool, err error) {
	activated, ok, err := AssignmentConf(b)
	if err != nil || !ok {
		return 0, nil, false, err
	}
	return activated.Epoch, activated.Validators, true, nil
}

// AssignmentConf is the full shard configuration the EVM assignment of a bundle activates (validators, keys, parameters), for a bundle
// that carries one. Its hash is the NextConfHash Verify checked against the root-certified change record, so call this on a verified
// bundle and compare the hash with the configuration hash installed for the epoch before relying on any field of it.
func AssignmentConf(b handoffdelivery.Bundle) (*types.PartitionDescriptionRecord, bool, error) {
	if len(b.Candidate) == 0 {
		return nil, false, nil
	}
	_, activated, err := assignment.ActivatedFromPreimage(b.Candidate, b.Proof.Record.ActivationRound)
	if err != nil {
		return nil, false, errors.Join(handoffdelivery.ErrBundle, err)
	}
	return activated, true, nil
}
