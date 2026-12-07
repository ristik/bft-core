package vrregistration

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

func TestStandingProofGethVectors(t *testing.T) {
	decode := func(s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	// Generated with go-ethereum v1.14.11 using test scalar 1 and Keccak256
	// of "standing consent vector 0" and "standing consent vector 3".
	// The signatures are crypto.Sign's R||S with 27 added to its final byte.
	owner := [20]byte(decode("7e5f4552091a69125d5dfcb7b8c2659029395bdf"))
	key := decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
	digest := vrword.Word(decode("6dbf7c4ae6d70e73d404f8129ef4d18517bca0ecdea89bd2085b2154d322bbd7"))
	sig := decode("192ebe23e3c7868cb94ae2cd64e3490da9a48d415b08cde596396d5d71bb3b3a1b4d640d15cdad66621764886ae507579791059d86360cccfaf27c90865e7fe91b")
	digest28 := vrword.Word(decode("1608f0270aff1d1f31af168bbcd198c2ea71da28d7a6b8f9a9b5739f0294cdb9"))
	sig28 := decode("255c3471feb0ea7145cf5f6ebc250356fa66f0f704f5735f71a0d69458a3ffe950340548af1bc4a77bf2e7e1f2903d0240d6468f499aa6f5f77f5bdff96973511c")
	require.NoError(t, VerifyStandingOwner(digest, owner, sig))
	require.NoError(t, VerifyStandingOwner(digest28, owner, sig28))
	require.True(t, verifyStandingKey(digest, key, sig))
	require.True(t, verifyStandingKey(digest28, key, sig28))

	replace := func(offset int, value []byte) []byte {
		mutated := bytes.Clone(sig)
		copy(mutated[offset:], value)
		return mutated
	}
	n := decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
	// For the twin, s = n - s and the recovery parity is flipped. It
	// still recovers owner, but go-ethereum's Homestead check rejects it.
	highS := decode("192ebe23e3c7868cb94ae2cd64e3490da9a48d415b08cde596396d5d71bb3b3ae4b29bf2ea3252999de89b77951af8a7231dd7492912936ec4dfe1fc49d7c1581c")
	for _, tc := range []struct {
		name string
		sig  []byte
	}{
		{"swapped v", replace(64, []byte{28})},
		{"v below range", replace(64, []byte{26})},
		{"v above range", replace(64, []byte{29})},
		{"high-s twin", highS},
		{"r zero", replace(0, make([]byte, 32))},
		{"s zero", replace(32, make([]byte, 32))},
		{"r equals n", replace(0, n)},
		{"s equals n", replace(32, n)},
		{"truncated", sig[:64]},
		{"oversized", append(bytes.Clone(sig), 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, VerifyStandingOwner(digest, owner, tc.sig), ErrStandingProof)
			require.False(t, verifyStandingKey(digest, key, tc.sig))
		})
	}
	require.ErrorIs(t, VerifyStandingOwner(digest, [20]byte{1}, sig), ErrStandingProof)
	require.ErrorIs(t, VerifyStandingOwner(digest, [20]byte{}, sig), ErrStandingProof)
	require.False(t, verifyStandingKey(digest, append([]byte{2}, bytes.Repeat([]byte{0xff}, 32)...), sig), "invalid compressed point")
	uncompressed := decode("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
	require.False(t, verifyStandingKey(digest, uncompressed, sig), "uncompressed encoding of the same key")
}
