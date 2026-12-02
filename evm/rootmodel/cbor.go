package evmroot

import "github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"

type (
	cborItem = canonicalcbor.Item
	cUint    = canonicalcbor.Uint
	cBytes   = canonicalcbor.Bytes
	cText    = canonicalcbor.Text
	cArray   = canonicalcbor.Array
	cTag     = canonicalcbor.Tag
	cNull    = canonicalcbor.Null
)

func optBytes(b []byte) cborItem     { return canonicalcbor.OptionalBytes(b) }
func marshalCBOR(it cborItem) []byte { return canonicalcbor.Marshal(it) }
