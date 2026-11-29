package evmroot

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// The Freeze/Commit expiry fields (the rule's N fixed at Prepare, the first expiry round fixed at Freeze, the protected ordinary blocks
// after an opted-in endorsed Abort) decide which extensions are valid, so the control digest commits them. They are one versioned array
// after the six positional byte-string slots, which then all stay in place even when empty; a legacy state has no such array and keeps
// its digest. The expected bytes are written out by hand, independent of the encoder.
func TestControlDigestCommitsTheCommitExpiry(t *testing.T) {
	base := ControlState{Network: 5, Epoch: 1, Attempt: 0, OrderedRound: 12, PredecessorBodyID: bytes.Repeat([]byte{1}, 32), Phase: "endorsed",
		RecordBytes: []byte{9}, PreviousDigest: bytes.Repeat([]byte{2}, 32), FrozenParent: bytes.Repeat([]byte{3}, 32)}
	head := cArray{cText("UNICITY_ROOT_HANDOFF_STATE"), cUint(1), cUint(5), cUint(1), cBytes(base.PredecessorBodyID), cUint(0), cText("endorsed"),
		cUint(12), cBytes(base.RecordBytes), cBytes(base.PreviousDigest)}
	legacy := base.Bytes()
	require.Equal(t, marshalCBOR(append(head, cBytes(base.FrozenParent))), legacy, "a legacy attempt keeps its encoding")

	opted := base
	opted.CommitDeadlineRounds, opted.CommitExpiryRound = 24, 37
	tail := func(protected uint64) cArray {
		return cArray{cBytes(base.FrozenParent), cBytes(nil), cBytes(nil), cBytes(nil), cBytes(nil), cBytes(nil),
			cArray{cUint(1), cUint(24), cUint(37), cUint(protected)}}
	}
	require.Equal(t, marshalCBOR(append(append(cArray{}, head...), tail(0)...)), opted.Bytes())
	// ... and by hand: array(4) [1, 24, 37, 0] closes the encoding
	require.Equal(t, "8401181818250"+"0", hex.EncodeToString(opted.Bytes()[len(opted.Bytes())-7:]))

	protected := opted
	protected.Phase, protected.ProtectedBlocks = "aborted", 2
	head[6] = cText("aborted")
	require.Equal(t, marshalCBOR(append(append(cArray{}, head...), tail(2)...)), protected.Bytes())

	// every field changes the digest
	seen := map[string]bool{string(base.Digest()): true}
	for _, c := range []ControlState{opted, protected, func() ControlState { c := opted; c.CommitExpiryRound++; return c }(),
		func() ControlState { c := opted; c.CommitDeadlineRounds++; return c }(), func() ControlState { c := protected; c.ProtectedBlocks--; return c }()} {
		d := string(c.Digest())
		require.False(t, seen[d])
		seen[d] = true
	}
}
