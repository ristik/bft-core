package vrschema

import (
	"bytes"
	"errors"
	"math/big"

	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

// Error codes shared by every strict decoder. A decoder never panics and never accepts a second encoding of the same value.
var (
	ErrEnvelope = errors.New("vrschema: malformed ABI bytes envelope")
)

func keccak(parts ...[]byte) (out vrword.Word) {
	copy(out[:], ethcrypto.Keccak256(parts...))
	return out
}

// Keccak is keccak256 over the concatenation of parts.
func Keccak(parts ...[]byte) vrword.Word { return keccak(parts...) }

// DomainWord is keccak256 of a domain text, the first ABI word of every EVM-side digest.
func DomainWord(text string) vrword.Word { return keccak([]byte(text)) }

// AddrWord is an address left-padded to a word.

// BoolWord is a canonical bool word.

// WordU64 reads a uint64 word and refuses nonzero high bytes.

// WordUint reads an unsigned integer of `bits` width (8..64) from a word.

// WordAddr reads an address word.

// WordBool reads a canonical bool word.

// ---- slot arithmetic ----

// Erc7201 is keccak256(abi.encode(uint256(keccak256(id)) - 1)) & ~bytes32(uint256(0xff)).
func Erc7201(id string) vrword.Word {
	h := new(big.Int).SetBytes(ethcrypto.Keccak256([]byte(id)))
	h.Sub(h, big.NewInt(1))
	var w vrword.Word
	h.FillBytes(w[:])
	out := keccak(w[:])
	out[31] = 0
	return out
}

// SlotAdd is base + k as a 256-bit integer (mod 2^256).
func SlotAdd(base vrword.Word, k uint64) vrword.Word {
	x := new(big.Int).SetBytes(base[:])
	x.Add(x, new(big.Int).SetUint64(k))
	x.Mod(x, new(big.Int).Lsh(big.NewInt(1), 256))
	var w vrword.Word
	x.FillBytes(w[:])
	return w
}

// MapSlot is the Solidity mapping slot keccak256(abi.encode(key, base)) for a key already encoded as a word.
func MapSlot(key vrword.Word, base vrword.Word) vrword.Word { return keccak(key[:], base[:]) }

// BytesDataSlot is the first data slot keccak256(slot) of a long Solidity bytes value stored at slot.
func BytesDataSlot(slot vrword.Word) vrword.Word { return keccak(slot[:]) }
