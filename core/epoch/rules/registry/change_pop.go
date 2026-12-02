package registry

import (
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ChangePoPMessage is the VR-context possession message one validator key signs at queue time: CBOR(["UNICITY_VR_CHANGE_POP", 1,
// network, VR, changeId, partition, shard, keccak256(pdr), nodeId]) with network the root network id, VR the 20-byte address and
// keccak256 over the exact canonical PDR bytes carried in the payload.
func ChangePoPMessage(network uint64, registry [20]byte, changeID uint64, partition uint32, shard []byte, pdr []byte, nodeID string) ([]byte, error) {
	h := vrword.Keccak(pdr)
	if shard == nil {
		shard = []byte{}
	}
	return types.Cbor.Marshal([]any{"UNICITY_VR_CHANGE_POP", uint64(1), network, registry[:], changeID, uint64(partition), shard, h[:], nodeID})
}
