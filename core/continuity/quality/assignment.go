// Package quality implements the deterministic validator service measurements
// and evidence codecs. Its callers supply authenticated assignments, scheduled
// leaders, verified vote signers and committed resolution events.
package quality

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/unicitynetwork/bft-core/core/continuity"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	"github.com/unicitynetwork/bft-core/core/weightcap"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
)

const (
	MinMembers         = 4
	MaxMembers         = 16
	MaxAssignmentBytes = 1 + MaxMembers*(1+34+130+35+130+35+9)
)

var (
	ErrLength    = errors.New("quality: length")
	ErrCanonical = errors.New("quality: canonical")
	ErrBounds    = errors.New("quality: bounds")
	ErrMismatch  = errors.New("quality: mismatch")
	ErrStale     = errors.New("quality: stale")
	ErrMissing   = errors.New("quality: missing")
)

// Profile identifies the release's fixed observation windows.
type Profile uint8

const (
	TestProfile Profile = 1
	MainProfile Profile = 2
)

func (p Profile) limits() (turns, collectorMin int, err error) {
	switch p {
	case TestProfile:
		return 8, 4, nil
	case MainProfile:
		return 64, 32, nil
	default:
		return 0, 0, fmt.Errorf("%w: profile %d", ErrBounds, p)
	}
}

// Assignment is immutable. Its member indices are in staking identity order;
// the caller checks the registered binding preimages and both installed role
// projections before constructing it. The codec checks the representable
// form, distinct credentials and the protocol weight cap.
type Assignment struct {
	ids      []uint64
	weights  []uint64
	total    uint64
	preimage []byte
	digest   [32]byte
	// credentials identify a member by identity, nodes and keys, without its weight.
	credentials [][32]byte
}

func NewAssignment(members []continuity.Member) (*Assignment, error) {
	if len(members) < MinMembers || len(members) > MaxMembers {
		return nil, fmt.Errorf("%w: assignment size %d", ErrBounds, len(members))
	}
	a := &Assignment{ids: make([]uint64, len(members)), weights: make([]uint64, len(members)), credentials: make([][32]byte, len(members))}
	rows := make(canonicalcbor.Array, len(members))
	keys := make(map[string]bool, 2*len(members))
	nodes := make(map[string]bool, 2*len(members))
	for i, m := range members {
		id := binary.BigEndian.Uint64(m.ID[24:])
		if [24]byte(m.ID[:24]) != [24]byte{} || id == 0 || (i > 0 && id <= a.ids[i-1]) {
			return nil, fmt.Errorf("%w: staking IDs must be increasing nonzero u64 values", ErrBounds)
		}
		if m.Weight == 0 || m.Weight > weightcap.B-a.total {
			return nil, fmt.Errorf("%w: assignment weight at member %d", ErrBounds, i)
		}
		for _, node := range []string{m.RootNodeID, m.EVMNodeID} {
			if len(node) == 0 || len(node) > 128 || !utf8.ValidString(node) || nodes[node] {
				return nil, fmt.Errorf("%w: node binding at member %d", ErrBounds, i)
			}
			nodes[node] = true
		}
		for _, key := range [][]byte{m.RootKey, m.EVMKey} {
			if len(key) != 33 || (key[0] != 2 && key[0] != 3) || keys[string(key)] {
				return nil, fmt.Errorf("%w: compressed key binding at member %d", ErrBounds, i)
			}
			if _, err := abcrypto.NewVerifierSecp256k1(key); err != nil {
				return nil, fmt.Errorf("%w: invalid compressed key at member %d: %v", ErrBounds, i, err)
			}
			keys[string(key)] = true
		}
		a.ids[i], a.weights[i] = id, m.Weight
		a.total += m.Weight
		row := canonicalcbor.Array{canonicalcbor.Bytes(m.ID[:]), canonicalcbor.Bytes(m.RootNodeID), canonicalcbor.Bytes(m.RootKey), canonicalcbor.Bytes(m.EVMNodeID), canonicalcbor.Bytes(m.EVMKey)}
		a.credentials[i] = sha256.Sum256(canonicalcbor.Marshal(row))
		rows[i] = append(row, canonicalcbor.Uint(m.Weight))
	}
	a.preimage = canonicalcbor.Marshal(rows)
	a.digest = sha256.Sum256(a.preimage)
	return a, nil
}

func (a *Assignment) Digest() [32]byte    { return a.digest }
func (a *Assignment) Preimage() []byte    { return bytes.Clone(a.preimage) }
func (a *Assignment) Size() int           { return len(a.ids) }
func (a *Assignment) TotalWeight() uint64 { return a.total }

func (a *Assignment) index(id uint64) (uint8, error) {
	for i, member := range a.ids {
		if id == member {
			return uint8(i), nil
		}
	}
	return 0, fmt.Errorf("%w: unknown staking ID %d", ErrBounds, id)
}

// DecodeAssignment checks the exact preimage encoding, independently of
// authentication of the registry's bindings.
func DecodeAssignment(raw []byte) (*Assignment, error) {
	if len(raw) > MaxAssignmentBytes {
		return nil, ErrLength
	}
	r := reader{data: raw}
	n := r.array(MaxMembers)
	if r.err != nil {
		return nil, r.err
	}
	if n < MinMembers {
		return nil, ErrBounds
	}
	members := make([]continuity.Member, n)
	for i := range members {
		r.exactArray(6)
		id := r.bstr(32)
		if len(id) != 32 {
			r.fail(ErrLength)
		}
		m := &members[i]
		copy(m.ID[:], id)
		m.RootNodeID = string(r.bstr(128))
		m.RootKey = r.bstr(33)
		m.EVMNodeID = string(r.bstr(128))
		m.EVMKey = r.bstr(33)
		m.Weight = r.uint()
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	a, err := NewAssignment(members)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(raw, a.preimage) {
		return nil, ErrCanonical
	}
	return a, nil
}
