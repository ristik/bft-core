package evmroot

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	canonicalcbor "github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
)

// The Freeze/Commit expiry fields (the rule's N fixed at Prepare, the first expiry round fixed at Freeze, the protected ordinary blocks
// after an opted-in endorsed Abort) decide which extensions are valid, so the control digest commits them. They are one versioned array
// after the six positional byte-string slots, which then all stay in place even when empty; a legacy state has no such array and keeps
// its digest. The expected bytes are written out by hand, independent of the encoder.
func TestControlDigestCommitsTheCommitExpiry(t *testing.T) {
	base := handoffstate.ControlState{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 12, PredecessorBodyID: bytes.Repeat([]byte{1}, 32), Phase: "endorsed",
		RecordBytes: []byte{9}, PreviousDigest: bytes.Repeat([]byte{2}, 32), FrozenParent: bytes.Repeat([]byte{3}, 32)}
	head := canonicalcbor.Array{canonicalcbor.Text("UNICITY_ROOT_HANDOFF_STATE"), canonicalcbor.Uint(1), canonicalcbor.Uint(5), canonicalcbor.Uint(1), canonicalcbor.Bytes(base.PredecessorBodyID), canonicalcbor.Uint(0), canonicalcbor.Text("endorsed"),
		canonicalcbor.Uint(12), canonicalcbor.Bytes(base.RecordBytes), canonicalcbor.Bytes(base.PreviousDigest)}
	legacy := base.Bytes()
	require.Equal(t, canonicalcbor.Marshal(append(head, canonicalcbor.Bytes(base.FrozenParent))), legacy, "a legacy attempt keeps its encoding")

	opted := base
	opted.CommitDeadlineRounds, opted.CommitExpiryRound = 24, 37
	tail := func(protected uint64) canonicalcbor.Array {
		return canonicalcbor.Array{canonicalcbor.Bytes(base.FrozenParent), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil),
			canonicalcbor.Array{canonicalcbor.Uint(1), canonicalcbor.Uint(24), canonicalcbor.Uint(37), canonicalcbor.Uint(protected)}}
	}
	require.Equal(t, canonicalcbor.Marshal(append(append(canonicalcbor.Array{}, head...), tail(0)...)), opted.Bytes())
	// ... and by hand: array(4) [1, 24, 37, 0] closes the encoding
	require.Equal(t, "8401181818250"+"0", hex.EncodeToString(opted.Bytes()[len(opted.Bytes())-7:]))

	protected := opted
	protected.Phase, protected.ProtectedBlocks = "aborted", 2
	head[6] = canonicalcbor.Text("aborted")
	require.Equal(t, canonicalcbor.Marshal(append(append(canonicalcbor.Array{}, head...), tail(2)...)), protected.Bytes())

	// every field changes the digest
	seen := map[string]bool{string(base.Digest()): true}
	for _, c := range []handoffstate.ControlState{opted, protected, func() handoffstate.ControlState { c := opted; c.CommitExpiryRound++; return c }(),
		func() handoffstate.ControlState { c := opted; c.CommitDeadlineRounds++; return c }(), func() handoffstate.ControlState { c := protected; c.ProtectedBlocks--; return c }()} {
		d := string(c.Digest())
		require.False(t, seen[d])
		seen[d] = true
	}
}

func TestControlDigestCommitsTheExactFreezeCompanion(t *testing.T) {
	s := handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "endorsed", OrderedRound: 12, FrozenParent: []byte{3}}
	head := canonicalcbor.Array{canonicalcbor.Text("UNICITY_ROOT_HANDOFF_STATE"), canonicalcbor.Uint(1),
		canonicalcbor.Uint(5), canonicalcbor.Uint(1), canonicalcbor.Bytes(nil), canonicalcbor.Uint(0),
		canonicalcbor.Text("endorsed"), canonicalcbor.Uint(12), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil)}
	legacy := canonicalcbor.Marshal(append(canonicalcbor.Array{}, append(head, canonicalcbor.Bytes([]byte{3}))...))
	require.Equal(t, legacy, s.Bytes())
	legacyDigest := s.Digest()
	s.FreezeCompanionHash = bytes.Repeat([]byte{0xb3}, 32)
	tail := canonicalcbor.Array{canonicalcbor.Bytes([]byte{3}), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil),
		canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil), canonicalcbor.Bytes(nil),
		canonicalcbor.Array{canonicalcbor.Uint(1), canonicalcbor.Uint(0), canonicalcbor.Uint(0), canonicalcbor.Uint(0)},
		canonicalcbor.Bytes(s.FreezeCompanionHash)}
	require.Equal(t, canonicalcbor.Marshal(append(head, tail...)), s.Bytes())
	require.NotEqual(t, legacyDigest, s.Digest())
	s.FreezeCompanionHash = nil
	require.Equal(t, legacy, s.Bytes())
}
