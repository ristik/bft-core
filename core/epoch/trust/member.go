package trust

// RootMember is one successor root-chain member, bound so a candidate names both halves of the one coupled operation.
type RootMember struct {
	_      struct{} `cbor:",toarray"`
	NodeID string
	Key    []byte
	Weight uint64
}
