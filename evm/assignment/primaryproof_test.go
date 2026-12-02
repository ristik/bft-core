package evmassign

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
)

func TestPrimaryProofCodec(t *testing.T) {
	p := assignment.PrimaryProof{Witness: []byte("w"), PoPs: []assignment.EVMPoP{{ID: 1, EVMKey: bytes.Repeat([]byte{2}, 33), Signature: bytes.Repeat([]byte{3}, 65)}}}
	raw, err := p.Encode()
	require.NoError(t, err)
	got, err := assignment.DecodePrimaryProof(raw)
	require.NoError(t, err)
	require.Equal(t, p.Witness, got.Witness)
	require.Equal(t, p.PoPs, got.PoPs)

	for name, bad := range map[string][]byte{
		"empty":       nil,
		"trailing":    append(bytes.Clone(raw), 0),
		"truncated":   raw[:len(raw)-1],
		"oversized":   bytes.Repeat([]byte{0x80}, assignment.MaxPrimaryProofBytes+1),
		"not-a-proof": {0xf6},
	} {
		_, err := assignment.DecodePrimaryProof(bad)
		require.ErrorIs(t, err, assignment.ErrPrimaryProofEncoding, name)
	}
	for name, bad := range map[string]assignment.PrimaryProof{
		"no witness": {PoPs: p.PoPs},
		"no pops":    {Witness: p.Witness},
		"too many":   {Witness: p.Witness, PoPs: make([]assignment.EVMPoP, assignment.MaxPrimaryPoPs+1)},
		"huge":       {Witness: make([]byte, assignment.MaxPrimaryWitnessBytes+1), PoPs: p.PoPs},
	} {
		_, err := bad.Encode()
		require.ErrorIs(t, err, assignment.ErrPrimaryProofEncoding, name)
	}
}

func TestPoPListCodec(t *testing.T) {
	pops := []assignment.EVMPoP{{ID: 2, EVMKey: bytes.Repeat([]byte{2}, 33), Signature: bytes.Repeat([]byte{3}, 65)}}
	raw, err := assignment.EncodePoPs(pops)
	require.NoError(t, err)
	got, err := assignment.DecodePoPs(raw)
	require.NoError(t, err)
	require.Equal(t, pops, got)
	for name, bad := range map[string][]byte{"empty": nil, "trailing": append(bytes.Clone(raw), 0), "null": {0xf6}, "empty list": {0x80}} {
		_, err := assignment.DecodePoPs(bad)
		require.ErrorIs(t, err, assignment.ErrPrimaryProofEncoding, name)
	}
	_, err = assignment.EncodePoPs(make([]assignment.EVMPoP, assignment.MaxPrimaryPoPs+1))
	require.ErrorIs(t, err, assignment.ErrPrimaryProofEncoding)
}

// §49: the committee ceiling of a primary proof is 256 (a native resource bound); the whole-proof bound is recomputed from it.
func TestTheLargestPrimaryProofFitsItsBound(t *testing.T) {
	require.Equal(t, 256, assignment.MaxPrimaryPoPs)
	require.Equal(t, 556544, assignment.MaxPrimaryProofBytes, "512 KiB witness + 256*(8+33+65+16) + 1,024")
	pops := make([]assignment.EVMPoP, assignment.MaxPrimaryPoPs)
	for i := range pops {
		pops[i] = assignment.EVMPoP{ID: uint64(i+1) << 40, EVMKey: bytes.Repeat([]byte{2}, 33), Signature: bytes.Repeat([]byte{3}, 65)}
	}
	p := assignment.PrimaryProof{Witness: bytes.Repeat([]byte{7}, assignment.MaxPrimaryWitnessBytes), PoPs: pops}
	raw, err := p.Encode()
	require.NoError(t, err)
	require.LessOrEqual(t, len(raw), assignment.MaxPrimaryProofBytes)
	require.Greater(t, len(raw), assignment.MaxPrimaryWitnessBytes+assignment.MaxPrimaryPoPs*(33+65))
	got, err := assignment.DecodePrimaryProof(raw)
	require.NoError(t, err)
	require.Len(t, got.PoPs, assignment.MaxPrimaryPoPs)
	// 257 are refused, as are the PoPs alone
	p.PoPs = append(pops, pops[0])
	_, err = p.Encode()
	require.ErrorIs(t, err, assignment.ErrPrimaryProofEncoding)
	list, err := assignment.EncodePoPs(pops)
	require.NoError(t, err)
	got2, err := assignment.DecodePoPs(list)
	require.NoError(t, err)
	require.Len(t, got2, assignment.MaxPrimaryPoPs)
}
