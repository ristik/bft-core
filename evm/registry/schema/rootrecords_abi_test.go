package vrschema_test

import (
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

func TestRecordIDMatchesAbiEncode(t *testing.T) {
	u64, _ := abi.NewType("uint64", "", nil)
	b32, _ := abi.NewType("bytes32", "", nil)
	u8, _ := abi.NewType("uint8", "", nil)
	byt, _ := abi.NewType("bytes", "", nil)
	args := abi.Arguments{{Type: u64}, {Type: b32}, {Type: u8}, {Type: u64}, {Type: u64}, {Type: byt}}
	data := make([]byte, 128)
	data[5] = 9
	pred := [32]byte{0x77}
	enc, err := args.Pack(uint64(3), pred, uint8(rootrecords.KindAck), uint64(11), uint64(1_700_000_000), data)
	require.NoError(t, err)
	want := ethcrypto.Keccak256(enc)
	got := rootrecords.RecordID(3, pred, rootrecords.KindAck, 11, 1_700_000_000, data)
	require.Equal(t, want, got[:])
	// full-width numbers and payloads that are not a whole number of words
	for _, n := range []int{0, 31, 33} {
		d := make([]byte, n)
		enc, err := args.Pack(uint64(1<<63+5), pred, uint8(rootrecords.KindClosure), uint64(1<<62+1), uint64(1<<57), d)
		require.NoError(t, err)
		g := rootrecords.RecordID(1<<63+5, pred, rootrecords.KindClosure, 1<<62+1, 1<<57, d)
		require.Equal(t, ethcrypto.Keccak256(enc), g[:], "len %d", n)
	}
}
