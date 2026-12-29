package zkverifier

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier/rsmt"
)

func TestRSMTRequest(t *testing.T) {
	reg := NewRegistry()
	target := Target{Partition: 7, Params: map[string]string{ParamProofType: string(ProofTypeAggregatorRSMTv1)}}
	zero := make([]byte, 32)
	leaf := rsmt.Leaf{Key: [32]byte{0x80}, Value: []byte("transaction")}
	root := newLeafHash(leaf.Key, leaf.Value)
	proof, err := rsmt.EncodeEnvelope([]rsmt.Leaf{leaf}, []byte{1})
	require.NoError(t, err)
	empty := make([]byte, 4)
	for _, tc := range []struct {
		name              string
		prev, next, proof []byte
		count             uint64
		outcome           Outcome
		wantErr           error
	}{
		{"sync", nil, nil, nil, 0, SkippedSync, nil},
		{"first leaf", nil, root[:], proof, 1, Verified, nil},
		{"first leaf requires proof", nil, root[:], nil, 1, Refused, ErrInvalidProofFormat},
		{"first empty batch", nil, zero, empty, 0, Verified, nil},
		{"first empty batch requires proof", nil, zero, nil, 0, Refused, ErrInvalidProofFormat},
		{"empty tree unchanged", zero, zero, empty, 0, Verified, nil},
		{"first leaf after empty batch", zero, root[:], proof, 1, Verified, nil},
		{"empty batch on populated tree", root[:], root[:], empty, 0, Verified, nil},
		{"wrong previous root", root[:], zero, empty, 0, Refused, ErrProofVerificationFailed},
		{"wrong next root", nil, zero, proof, 1, Refused, ErrProofVerificationFailed},
		{"short root", nil, zero[:31], empty, 0, Refused, ErrInvalidProofFormat},
		{"empty batch count", zero, zero, empty, 1, Refused, ErrProofVerificationFailed},
		{"zero count", nil, root[:], proof, 0, Refused, ErrProofVerificationFailed},
		{"larger count", zero, root[:], proof, 1<<32 + 1, Refused, ErrProofVerificationFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := &certification.BlockCertificationRequest{
				InputRecord: &types.InputRecord{PreviousHash: tc.prev, Hash: tc.next, Timestamp: tau},
				ZkProof:     tc.proof, BlockSize: tc.count,
			}
			result, err := reg.VerifyRequest(req, target)
			require.ErrorIs(t, err, tc.wantErr)
			require.Equal(t, tc.outcome, result.Outcome)
			require.Equal(t, tc.prev, []byte(req.InputRecord.PreviousHash))
			require.Equal(t, tc.next, []byte(req.InputRecord.Hash))
		})
	}
}

// Use a stand-in for the FFI verifier to observe the request dispatch in a pure Go build.
type recordingVerifier struct {
	previous, next []byte
}

func (*recordingVerifier) ProofType() ProofType { return ProofTypeAggregatorZKv1 }
func (*recordingVerifier) IsEnabled() bool      { return true }
func (v *recordingVerifier) VerifyProof(_, previous, next, _ []byte) error {
	v.previous, v.next = previous, next
	return nil
}

func TestOtherRequestPolicies(t *testing.T) {
	reg := NewRegistry()
	zero := make([]byte, 32)
	req := &certification.BlockCertificationRequest{InputRecord: &types.InputRecord{Hash: zero}, BlockSize: 9}
	for _, params := range []map[string]string{nil, {ParamProofType: ""}, {ParamProofType: "none"}, {ParamProofType: "exec"}} {
		result, err := reg.VerifyRequest(req, Target{Partition: 7, Params: params})
		require.NoError(t, err)
		require.Equal(t, Disabled, result.Outcome)
	}
	target := Target{Partition: 7, Params: map[string]string{ParamProofType: string(ProofTypeAggregatorZKv1)}}
	v := &recordingVerifier{}
	reg.cache[registryCacheKey{PartitionID: 7, ShardID: target.Shard.Key(), Params: canonicalParams(target.Params)}] = v
	result, err := reg.VerifyRequest(req, target)
	require.NoError(t, err)
	require.Equal(t, SkippedGenesis, result.Outcome)
	require.Nil(t, v.next)
	req.InputRecord.PreviousHash = zero
	result, err = reg.VerifyRequest(req, target)
	require.NoError(t, err)
	require.Equal(t, Verified, result.Outcome)
	require.Equal(t, zero, v.previous)
	require.Equal(t, zero, v.next)
}
