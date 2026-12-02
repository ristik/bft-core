package vrschema

import (
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
)

// ChangesDigestOf is the VR changesDigest of the list (id, kind, keccak256(payload)).
func ChangesDigestOf(rc []rootregistry.RegistryChange) (vrword.Word, error) {
	bc := make([]BoundChange, 0, len(rc))
	for _, c := range rc {
		bc = append(bc, BoundChange{ID: c.ID, Kind: uint8(c.Kind), PayloadHash: PayloadHash(c.Payload)})
	}
	return ChangesDigest(bc)
}
