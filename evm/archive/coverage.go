// Package evmarchive binds generic archive storage to EVM record formats.
package evmarchive

import (
	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/unicitynetwork/bft-core/core/archive"
)

// Coverage supplies the EVM header decoder for archive writes and seed export.
func Coverage() archive.Coverage {
	return archive.Coverage{DecodeHeader: func(raw []byte) (uint64, [32]byte, error) {
		var header gethtypes.Header
		if err := rlp.DecodeBytes(raw, &header); err != nil {
			return 0, [32]byte{}, err
		}
		if header.Number == nil || !header.Number.IsUint64() {
			return 0, [32]byte{}, archive.ErrCorrupt
		}
		return header.Number.Uint64(), header.ParentHash, nil
	}}
}
