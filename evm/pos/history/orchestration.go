package poshistory

import (
	"errors"

	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/rootchain/partitions"
	possign "github.com/unicitynetwork/bft-core/core/signingauthority/possession"
	"github.com/unicitynetwork/bft-go-base/types"
)

// OrchestrationHistory interprets committed root history for custody closures.
type OrchestrationHistory struct{ *partitions.Orchestration }

// CustodyAssignmentID is the identifier custody keys the shard epoch's assignment by. The genesis assignment and a recovery are keyed by
// their assignment hash (AcknowledgedIdentities' second value); a primary election result is keyed by PrimaryAssignmentID(result), which the
// contracts derive from the result id alone. The P85 closure of an epoch must name the custody's key, or custody does not know the
// assignment it closes (P85 run 27: J's closure named J's hash while custody held J under its result-derived id).
// A committed candidate without an authorization is not a P85 election result: custody holds no assignment for it, and its closure would
// revert whatever id it named; the P85 profile admits only elected primaries and their recoveries (see evmassign.VerifyPrimary).
func (o OrchestrationHistory) CustodyAssignmentID(partitionID types.PartitionID, shardID types.ShardID, epoch uint64) ([32]byte, error) {
	var none [32]byte
	_, hash, err := o.AcknowledgedIdentities(partitionID, shardID, epoch)
	if err != nil {
		return none, err
	}
	conf, err := o.ShardConfigByEpoch(partitionID, shardID, epoch)
	if err != nil || conf == nil {
		return none, errors.Join(partitions.ErrNoBaseline, err)
	}
	raw, err := o.DerivedProvenance(conf)
	if err != nil {
		return none, err
	}
	if raw == nil {
		return hash, nil
	}
	p, err := assignment.DecodeProvenance(raw)
	if err != nil {
		return none, partitions.ErrDerivedConflict
	}
	c, err := assignment.DecodeCommittedCandidate(p.Preimage)
	if err != nil {
		return none, partitions.ErrDerivedConflict
	}
	return custodyAssignmentOf(c, hash), nil
}

// custodyAssignmentOf is the key custody holds a committed candidate's assignment under: a primary's is derived from its election result.
func custodyAssignmentOf(c assignment.Candidate, hash [32]byte) [32]byte {
	if c.Kind != assignment.KindRecovery && c.Authorization != nil {
		return possign.PrimaryAssignmentID(c.ResultID())
	}
	return hash
}
