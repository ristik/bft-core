package vrclient

import (
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/accounts/abi"
	ethcommon "github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

// The custody registration digest is StakeCustody's abi.encode of its typed fields; the shared builder (which a signer custody home uses
// as well) gives exactly those bytes.
func TestCustodyRegisterDigestIsTheABIEncoding(t *testing.T) {
	args := abi.Arguments{{Type: mustT("bytes32")}, {Type: mustT("bytes32")}, {Type: mustT("uint256")}, {Type: mustT("address")}, {Type: mustT("address")},
		{Type: mustT("address")}, {Type: mustT("bytes32")}, {Type: mustT("uint64")}}
	network, chain := [32]byte{1, 2}, big.NewInt(1234567)
	custody, owner, withdrawal := ethcommon.Address{0xc1}, ethcommon.Address{0x0a}, ethcommon.Address{0xd1}
	rootKey := append([]byte{2}, make([]byte, 32)...)
	b, err := args.Pack([32]byte(ethcrypto.Keccak256([]byte("unicity.p85.pop.register"))), network, chain, custody, owner, withdrawal,
		[32]byte(ethcrypto.Keccak256(rootKey)), uint64(7))
	require.NoError(t, err)
	got, err := CustodyRegisterDigest(network, chain, custody, owner, withdrawal, rootKey, 7)
	require.NoError(t, err)
	require.Equal(t, [32]byte(ethcrypto.Keccak256(b)), got)
	_, err = CustodyRegisterDigest(network, nil, custody, owner, withdrawal, rootKey, 7)
	require.ErrorIs(t, err, ErrVR)
}
