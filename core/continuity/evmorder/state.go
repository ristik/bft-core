package evmorder

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"slices"

	"github.com/unicitynetwork/bft-go-base/types"
)

// Start is the assignment's first authorized shard round, committed in the
// root's EVM-order leaf. It is not part of the shard's technical record wire format.
type Start struct {
	Partition    types.PartitionID
	Shard        types.ShardID
	Epoch, Round uint64
}

// Commitment returns nil when there are no EVM assignments. The leaf commits
// the sorted positions and their initial rounds. The domain and count separate
// it from a proposer-order hash. A duplicate position is malformed.
func Commitment(starts []Start) ([]byte, error) {
	if len(starts) == 0 {
		return nil, nil
	}
	ordered := slices.Clone(starts)
	slices.SortFunc(ordered, func(a, b Start) int {
		if a.Partition < b.Partition {
			return -1
		}
		if a.Partition > b.Partition {
			return 1
		}
		return bytes.Compare(a.Shard.Bytes(), b.Shard.Bytes())
	})
	b := binary.BigEndian.AppendUint32([]byte("unicity/evm-order-start/v1"), uint32(len(ordered)))
	for i, s := range ordered {
		if s.Partition == 0 || s.Round == 0 || len(s.Shard.Bytes()) > 255 || (i > 0 && s.Partition == ordered[i-1].Partition && s.Shard.Equal(ordered[i-1].Shard)) {
			return nil, ErrOrder
		}
		b = append(b, positionBytes(s.Partition, s.Shard, s.Epoch)...)
		b = binary.BigEndian.AppendUint64(b, s.Round)
	}
	h := sha256.Sum256(b)
	return h[:], nil
}
