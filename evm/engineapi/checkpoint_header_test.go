package engineapi

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strconv"
	"testing"

	gethtypes "github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/stretchr/testify/require"
)

// The core package reads a block header with its own small RLP reader, because core does not import go-ethereum. The header in the shared checkpoint vectors
// is a header to go-ethereum too, with the hash, state root, number and time the vectors state.
func TestCheckpointVectorHeaderIsAGethHeader(t *testing.T) {
	file, err := os.ReadFile("../../testvectors/utb-checkpoint/vectors.json")
	require.NoError(t, err)
	var v struct {
		Descriptors []struct {
			Fields struct{ BlockHash, StateRoot string }
		}
		Evidence []struct{ Header, BlockNumber, BlockTimestamp string }
		Ancestry []struct {
			Name, Boundary, Recent, BoundaryID, RecentID string
			Between                                      []string
			Linked                                       bool
		}
	}
	require.NoError(t, json.Unmarshal(file, &v))
	raw, err := hex.DecodeString(v.Evidence[0].Header)
	require.NoError(t, err)
	var h gethtypes.Header
	require.NoError(t, rlp.DecodeBytes(raw, &h))
	require.Equal(t, v.Descriptors[0].Fields.BlockHash, hex.EncodeToString(h.Hash().Bytes()))
	require.Equal(t, v.Descriptors[0].Fields.StateRoot, hex.EncodeToString(h.Root.Bytes()))
	require.Equal(t, v.Evidence[0].BlockNumber, h.Number.String())
	require.Equal(t, v.Evidence[0].BlockTimestamp, strconv.FormatUint(h.Time, 10))

	read := func(encoded string) gethtypes.Header {
		b, err := hex.DecodeString(encoded)
		require.NoError(t, err)
		var header gethtypes.Header
		require.NoError(t, rlp.DecodeBytes(b, &header))
		return header
	}
	for _, c := range v.Ancestry {
		t.Run(c.Name, func(t *testing.T) {
			parent, recent := read(c.Boundary), read(c.Recent)
			require.Equal(t, "0x"+c.BoundaryID, parent.Hash().Hex())
			require.Equal(t, "0x"+c.RecentID, recent.Hash().Hex())
			linked := true
			for _, encoded := range append(c.Between, c.Recent) {
				child := read(encoded)
				linked = linked && child.ParentHash == parent.Hash() && child.Number.Uint64() == parent.Number.Uint64()+1
				parent = child
			}
			require.Equal(t, c.Linked, linked)
		})
	}
}
