package main

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
)

func TestVerifiedIDsIgnoreOnlyValidSignatureDifferences(t *testing.T) {
	chain := utbchain.New(t, 3)
	genesis, err := chain.Genesis.MarshalCBOR()
	require.NoError(t, err)
	bundle := func(second []byte) []byte {
		raw, err := types.EncodeTrustBaseBundle([][]byte{genesis, second, chain.Entries[1]})
		require.NoError(t, err)
		return raw
	}
	first := bundle(chain.Entries[0])
	ids, err := verifiedIDs(first, chain.Pin(t))
	require.NoError(t, err)
	require.Len(t, ids, 3)

	second, err := types.DecodeRootTrustBaseV2(chain.Entries[0])
	require.NoError(t, err)
	m := chain.Members[3]
	require.NoError(t, second.Sign(m.ID, m.Signer))
	other, err := second.MarshalCBOR()
	require.NoError(t, err)
	require.NotEqual(t, first, bundle(other))
	same, err := verifiedIDs(bundle(other), chain.Pin(t))
	require.NoError(t, err)
	require.Equal(t, ids, same)

	_, err = verifiedIDs(first, [32]byte{})
	require.Error(t, err)
	_, err = verifiedIDs(first[:len(first)-1], chain.Pin(t))
	require.Error(t, err)
}
