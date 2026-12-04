// Package nodeid gives tests readable node IDs that are canonical peer IDs.
package nodeid

import (
	"bytes"

	"github.com/libp2p/go-libp2p/core/peer"
)

var prefix = []byte{0x00, 0x25, 0x08, 0x02, 0x12, 0x21, 0x02}

// Named is the node ID of a name of at most 32 bytes: a peer ID with the name in place of the key. Node IDs sort as their names do.
func Named(name string) string {
	var key [32]byte
	if copy(key[:], name) != len(name) {
		panic("nodeid: the name is too long")
	}
	return peer.ID(append(bytes.Clone(prefix), key[:]...)).String()
}

// Name is the name that Named made the node ID of.
func Name(id string) string {
	p, err := peer.Decode(id)
	if err != nil || !bytes.HasPrefix([]byte(p), prefix) {
		panic("nodeid: no named node ID: " + id)
	}
	return string(bytes.TrimRight([]byte(p)[len(prefix):], "\x00"))
}
