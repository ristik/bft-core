package registry

import (
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

// PartitionCeiling is the maximum number of partitions in a validator-registry epoch.
const PartitionCeiling = 64

// Deployment names the VR generation the roots judge: the root network id, VR's network word and chain id word (the EVM-side
// deployment domain), VR's address and code hash (pinned in the genesis EVM PDR).
type Deployment struct {
	RootNetwork     uint64
	NetworkWord     vrword.Word
	ChainID         vrword.Word
	Registry        [20]byte
	RegistryCode    [32]byte
	StandingConsent bool
	// GenesisCadenceSeconds is the proposer policy input projected by genesis verification.
	GenesisCadenceSeconds uint64
}

// ShardKey names one installed shard: the partition and the shard id bytes (bft-go-base ShardID.Bytes()).
type ShardKey struct {
	Partition uint32
	Shard     string
}

// FoldInput is everything the verdicts read (design section 3.5.4). It changes only at a committed handoff.
type FoldInput struct {
	Network            uint64 // root network id
	SuccessorRootEpoch uint64
	Installed          map[ShardKey]*types.PartitionDescriptionRecord
	ReservedPartitions []uint32 // 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, the EVM partition, the control partition
	PartitionCeiling   uint32   // 64
	Schedule           []epochrules.Activation
	Timing             Timing
	// Quality is the governed result that carries the changes, nil if there is none. A SetStakeValues is judged against its committees.
	Quality *assignment.QualityResult
}

// Timing holds the timing values a new record is judged against: those in force and those before them, which are the same until a first record
// is acknowledged.
type Timing struct {
	Current, Preceding certification.Pace
}

// FoldContext is the committed root state the verdicts read; it changes only at a committed handoff (design section 3.5.4), so the
// fold gives the same verdicts at intent, at Freeze and on replay.
type FoldContext struct {
	Network            uint64
	SuccessorRootEpoch uint64
	Installed          map[types.PartitionShardID]*types.PartitionDescriptionRecord
	EVMPartition       types.PartitionID
	ControlPartition   types.PartitionID
	Schedule           []epochrules.Activation
	Timing             Timing
}

// Input is the vrschema FoldInput of the committed state: the installed configurations keyed by (partition, ShardID.Bytes()), the
// reserved partition ids (0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, the EVM and the control partition) and the ceiling of 64.
func (f FoldContext) Input() FoldInput {
	in := FoldInput{Network: f.Network, SuccessorRootEpoch: f.SuccessorRootEpoch, Installed: map[ShardKey]*types.PartitionDescriptionRecord{},
		ReservedPartitions: []uint32{0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, uint32(f.EVMPartition), uint32(f.ControlPartition)},
		PartitionCeiling:   PartitionCeiling, Schedule: append([]epochrules.Activation(nil), f.Schedule...), Timing: f.Timing}
	for _, pdr := range f.Installed {
		if pdr == nil {
			continue
		}
		in.Installed[ShardKey{Partition: uint32(pdr.PartitionID), Shard: string(pdr.ShardID.Bytes())}] = pdr
	}
	return in
}
