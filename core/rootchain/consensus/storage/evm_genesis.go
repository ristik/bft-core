package storage

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"

	"github.com/unicitynetwork/bft-core/core/continuity/evmorder"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Independent shards commit the numeric IDs in validator order in the shard
// configuration itself. They have no root bindings or handoff authorization.
const EVMStakingIDsParam = "evm_staking_ids"

// AssignIndependentEVMIDs runs only at configuration generation. Never infer
// missing IDs from local keys or a validator index during execution or restore.
func AssignIndependentEVMIDs(conf *types.PartitionDescriptionRecord) error {
	if !usesEVMOrder(conf) || len(conf.Validators) <= 1 || epochtrust.CouplingRequired(conf) {
		return nil
	}
	if conf.PartitionParams == nil {
		conf.PartitionParams = make(map[string]string)
	}
	if _, supplied := conf.PartitionParams[EVMStakingIDsParam]; !supplied {
		fields := make([]string, len(conf.Validators))
		for i, v := range conf.Validators {
			digest := sha256.Sum256([]byte("staking/" + v.NodeID))
			fields[i] = strconv.FormatUint(binary.BigEndian.Uint64(digest[24:]), 10)
		}
		conf.PartitionParams[EVMStakingIDsParam] = strings.Join(fields, ":")
	}
	return ValidateEVMStakingIDs(conf, nil)
}

// IndependentEVMIdentities projects only the fields used for leader selection.
func IndependentEVMIdentities(conf *types.PartitionDescriptionRecord) ([]assignment.Identity, error) {
	if !usesEVMOrder(conf) || len(conf.Validators) <= 1 {
		return nil, nil
	}
	fields := strings.SplitN(conf.PartitionParams[EVMStakingIDsParam], ":", evmorder.MaxSeats+1)
	if epochtrust.CouplingRequired(conf) || len(fields) != len(conf.Validators) || len(fields) > evmorder.MaxSeats {
		return nil, ErrAssignmentHistory
	}
	ids := make([]assignment.Identity, len(fields))
	for i, s := range fields {
		n, err := strconv.ParseUint(s, 10, 64)
		v := conf.Validators[i]
		if err != nil || v == nil || strconv.FormatUint(n, 10) != s {
			return nil, ErrAssignmentHistory
		}
		word := make([]byte, assignment.StakingIDLen)
		binary.BigEndian.PutUint64(word[24:], n)
		ids[i] = assignment.Identity{StakingID: word, EVMNodeID: v.NodeID, EVMKey: v.SigKey, Weight: v.Stake}
	}
	return ids, nil
}

// ValidateEVMStakingIDs checks exactly the same seats as the first shard state.
func ValidateEVMStakingIDs(conf *types.PartitionDescriptionRecord, ids []assignment.Identity) error {
	if !usesEVMOrder(conf) || len(conf.Validators) <= 1 {
		return nil
	}
	source := "--genesis-identities or --pos-genesis-identities"
	if !epochtrust.CouplingRequired(conf) {
		source = EVMStakingIDsParam + " in the shard configuration"
		ids, _ = IndependentEVMIdentities(conf)
	}
	if _, err := newEVMOrder(conf, ids); err != nil {
		return fmt.Errorf("EVM partition %d shard %s requires a unique nonzero uint64 staking ID per validator in %s: %w", conf.PartitionID, conf.ShardID, source, err)
	}
	return nil
}
