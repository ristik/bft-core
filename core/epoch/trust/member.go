package trust

import (
	"errors"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-go-base/types"
)

// MaxNodeIDLen is the longest node ID that a successor body can carry.
const MaxNodeIDLen = 64

// ErrNodeID is returned for a successor node ID that no node can install.
var ErrNodeID = errors.New("the node ID is not a peer ID in its canonical form")

// RootMember is one successor root-chain member, bound so a candidate names both halves of the one coupled operation.
type RootMember struct {
	_      struct{} `cbor:",toarray"`
	NodeID string
	Key    []byte
	Weight uint64
}

// CheckNodeID refuses a node ID that the installation of an epoch fails on: the leader selection and the peer sets decode every member's
// node ID, and look it up by its canonical text.
func CheckNodeID(id string) error {
	if len(id) > MaxNodeIDLen {
		return fmt.Errorf("%w: %d bytes, limit %d", ErrNodeID, len(id), MaxNodeIDLen)
	}
	p, err := peer.Decode(id)
	if err != nil {
		return fmt.Errorf("%w: %q: %w", ErrNodeID, id, err)
	}
	if canonical := p.String(); canonical != id {
		return fmt.Errorf("%w: %q, want %q", ErrNodeID, id, canonical)
	}
	return nil
}

// CheckNodeIDs is CheckNodeID of every successor root member and EVM validator. It must hold before an epoch change is committed, because
// a committed one can't be aborted.
func CheckNodeIDs(root []RootMember, evm *types.PartitionDescriptionRecord) error {
	for _, m := range root {
		if err := CheckNodeID(m.NodeID); err != nil {
			return fmt.Errorf("root member: %w", err)
		}
	}
	if evm == nil {
		return nil
	}
	for _, v := range evm.Validators {
		if v == nil {
			return fmt.Errorf("%w: no validator", ErrNodeID)
		}
		if err := CheckNodeID(v.NodeID); err != nil {
			return fmt.Errorf("EVM validator: %w", err)
		}
	}
	return nil
}
