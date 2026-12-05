package storage

import (
	"crypto"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ValidateCheckpointResponses binds the last response of every shard of a handoff checkpoint to the checkpoint's own state, with the rule root
// recovery has for a committed head (validateLastResponse): the certificate is of that shard, under one of its configurations, certifies the
// input record the checkpoint holds, and carries the technical record the checkpoint holds. The state root the old committee signed covers
// neither, so a package could otherwise carry any pair; two honest holders may carry different valid ones. The signature of each certificate
// is the caller's, with the trust base of the certificate's own epoch (consensus.CheckHandoffCheckpoint). It writes nothing.
func ValidateCheckpointResponses(head *abdrc.CommittedBlock, orchestration Orchestration) error {
	if head == nil || head.Block == nil {
		return ErrControlCheckpoint
	}
	round := head.GetRound()
	if c := head.Control; c != nil && c.Phase == "committed" && c.OrderedRound != 0 && c.OrderedRound <= round {
		round = c.OrderedRound // the configurations NewRootBlock rebuilds the checkpoint with
	}
	confs, err := orchestration.ShardConfigs(round)
	if err != nil {
		return err
	}
	for i := range head.ShardInfo {
		d := &head.ShardInfo[i]
		conf := confs[types.PartitionShardID{PartitionID: d.Partition, ShardID: d.Shard.Key()}]
		if conf == nil {
			return fmt.Errorf("%w: shard %s - %s is not active in the local orchestration", ErrControlCheckpoint, d.Partition, d.Shard)
		}
		if d.IR == nil {
			return fmt.Errorf("%w: shard %s - %s has no input record", ErrControlCheckpoint, d.Partition, d.Shard)
		}
		if err := validateLastResponse(d, conf, orchestration, crypto.SHA256); err != nil {
			return fmt.Errorf("%w: shard %s - %s: %w", ErrControlCheckpoint, d.Partition, d.Shard, err)
		}
	}
	return nil
}
