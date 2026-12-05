package consensus

import (
	"bytes"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	handoffmodel "github.com/unicitynetwork/bft-core/core/handoff/model"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

// CheckHandoffCheckpoint is the whole check of the checkpoint in an activation package, and writes nothing. v is what the package's own commit proof was verified
// to prove, and orchestration holds the shard configurations this node has installed before it. The state root that the old committee signed does not cover
// every field an installation takes over (a shard's timeout, say), so the checkpoint is rebuilt here from those configurations, as the installation does it.
//
// Every way into the next epoch runs it before the journal stores the package and before the old epoch's signatures end, whatever the package changes: a stored
// package is what every restart installs, and the journal takes no other one for the same activation. The exit check runs it too, so that a root leaves only
// when a successor serves a package that installs.
func CheckHandoffCheckpoint(proof handoff.OldCommitProof, v handoff.VerifiedRecord, head *abdrc.CommittedBlock, orchestration storage.Orchestration) error {
	if err := checkCheckpointTime(head); err != nil {
		return err
	}
	for i := range head.ShardInfo {
		// the state root does not cover a shard's last response, and what rebuilds the checkpoint reads the record of every certificate
		if si := &head.ShardInfo[i]; si.UC != nil && si.TR == nil {
			return fmt.Errorf("%w: the last certificate of shard %s - %s has no technical record", handoffdelivery.ErrBundle, si.Partition, si.Shard)
		}
	}
	proven := handoffmodel.VerifiedHandoff{RecordID: bytes.Clone(v.RecordID[:]), Root: bytes.Clone(v.StateRoot[:]), ControlDigest: bytes.Clone(v.ControlDigest[:]),
		OrderRound: v.OrderRound, CommitSealRound: v.CommitSealRound, Epoch: v.SignerEpoch, Record: proof.Record}
	if err := (storage.RecoveryHandoffSnapshot{Head: head, Orchestration: orchestration}).VerifyHandoffSnapshot(proven); err != nil {
		return fmt.Errorf("%w: %w", handoffdelivery.ErrBundle, err)
	}
	return nil
}
