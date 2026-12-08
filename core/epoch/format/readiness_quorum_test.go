package q3format

import (
	"math"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-go-base/types"
)

func readinessShard(t *testing.T, body BodyV3, policy quorumweight.RequestPolicy, weights ...uint64) ReadinessShard {
	t.Helper()
	shardBody, _ := signedBody(t, weights...)
	shard := ReadinessShard{ID: types.PartitionShardID{PartitionID: 1}, Policy: policy}
	for i, m := range shardBody.Members {
		shard.Bindings = append(shard.Bindings, ReadinessBinding{
			RootID:    body.Members[i].NodeID,
			Validator: &types.NodeInfo{NodeID: m.NodeID, SigKey: m.ConsensusKey, Stake: m.Weight},
		})
	}
	return shard
}

func TestReadinessQuorumCountsOnlyVerifiedSignersAgainstFullRosters(t *testing.T) {
	for _, tc := range []struct {
		name    string
		weights []uint64
		total   uint64
		quorum  uint64
	}{
		{"four equal seats", []uint64{1, 1, 1, 1}, 4, 3},
		{"four unequal seats", []uint64{3, 3, 2, 2}, 10, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body, signers := signedBody(t, tc.weights...)
			ctx := ContextFor(body, 3, arr32(0x44))
			shard := readinessShard(t, body, quorumweight.PolicyUnit, 1, 1, 1, 1)
			roster := ReadinessRoster{Shards: []ReadinessShard{shard}}
			rs := receiptsFor(t, ctx, signers, "n1", "n3", "n4")
			result, err := VerifyReadinessQuorum(body, ctx, rs, roster)
			require.NoError(t, err)
			require.Equal(t, []string{"n1", "n3", "n4"}, result.Signers)
			require.Equal(t, ReadinessWeight{Signed: tc.quorum, Total: tc.total, Threshold: tc.quorum}, result.Root)
			require.Equal(t, ReadinessWeight{Signed: 3, Total: 4, Threshold: 3}, result.Shards[shard.ID])
			require.ErrorIs(t, VerifyReceipts(body, ctx, rs), ErrReceiptMissing, "legacy still requires every seat")

			rs = receiptsFor(t, ctx, signers, "n1", "n2")
			result, err = VerifyReadinessQuorum(body, ctx, rs, roster)
			require.ErrorIs(t, err, ErrReadinessQuorum)
			require.Equal(t, ReadinessWeight{Signed: tc.quorum - 1, Total: tc.total, Threshold: tc.quorum}, result.Root)
			require.Equal(t, ReadinessWeight{Signed: 2, Total: 4, Threshold: 3}, result.Shards[shard.ID])
		})
	}
}

func TestReadinessRejectsUnitShardVetoAndAllowsRootOnly(t *testing.T) {
	for _, weights := range [][]uint64{{4, 4, 1, 1}, {3, 3, 1, 1}} {
		body, signers := signedBody(t, weights...)
		ctx := ContextFor(body, 3, arr32(0x44))
		rs := receiptsFor(t, ctx, signers, "n1", "n2")
		result, err := VerifyReadinessQuorum(body, ctx, rs, ReadinessRoster{RootOnly: true})
		require.NoError(t, err)
		require.Empty(t, result.Shards)
		_, err = VerifyReadinessQuorum(body, ctx, rs, ReadinessRoster{})
		require.ErrorIs(t, err, ErrReadinessRoster, "an omitted projection cannot become root-only")

		shard := readinessShard(t, body, quorumweight.PolicyUnit, 1, 1, 1, 1)
		all := receiptsFor(t, ctx, signers, "n1", "n2", "n3", "n4")
		_, err = VerifyReadinessQuorum(body, ctx, all, ReadinessRoster{Shards: []ReadinessShard{shard}})
		require.ErrorIs(t, err, ErrReadinessVeto, "even a full receipt set cannot admit an infeasible roster")
	}
}

func TestReadinessWeightedShardUsesExactRemovableWeight(t *testing.T) {
	body, signers := signedBody(t, 2, 3, 4, 15) // W=24, Q=17, F=7
	ctx := ContextFor(body, 3, arr32(0x44))
	rs := receiptsFor(t, ctx, signers, "n2", "n3", "n4")
	shard := readinessShard(t, body, quorumweight.PolicyEVMWeighted, 2, 5, 6, 10)
	roster := ReadinessRoster{Shards: []ReadinessShard{shard}}
	result, err := VerifyReadinessQuorum(body, ctx, rs, roster)
	require.NoError(t, err, "losing weight 11 leaves exactly a majority of 12")
	require.Equal(t, ReadinessWeight{Signed: 21, Total: 23, Threshold: 12}, result.Shards[shard.ID])

	shard.Bindings[3].Validator.Stake = 9
	_, err = VerifyReadinessQuorum(body, ctx, rs, roster)
	require.ErrorIs(t, err, ErrReadinessVeto, "root weights 3+4 cost exactly F and their shard weights 5+6 leave 11 of 22")
}

func TestReadinessVerifiesEveryReceiptAndBinding(t *testing.T) {
	body, signers := signedBody(t, 1, 1, 1, 1)
	ctx := ContextFor(body, 3, arr32(0x44))
	rs := receiptsFor(t, ctx, signers, "n1", "n2", "n3", "n4")
	roster := ReadinessRoster{RootOnly: true}

	bad := slices.Clone(rs)
	bad[3].Signature = bad[2].Signature
	_, err := VerifyReadinessQuorum(body, ctx, bad, roster)
	require.ErrorIs(t, err, ErrReceiptSignature, "an invalid extra receipt must fail")
	bad = slices.Clone(rs)
	bad[3].NodeID = "unknown"
	_, err = VerifyReadinessQuorum(body, ctx, bad, roster)
	require.ErrorIs(t, err, ErrReceiptUnknown)
	_, err = VerifyReadinessQuorum(body, ctx, append(slices.Clone(rs), rs[3]), roster)
	require.ErrorIs(t, err, ErrReceiptDuplicate)
	_, err = VerifyReadinessQuorum(body, ctx, []Receipt{rs[1], rs[0], rs[2]}, roster)
	require.ErrorIs(t, err, ErrFormat)
	other := ContextFor(body, ctx.Attempt+1, ctx.CandidateDigest)
	_, err = VerifyReadinessQuorum(body, other, rs, roster)
	require.ErrorIs(t, err, ErrReceiptSignature)

	for _, mutate := range []func(*ReadinessShard){
		func(s *ReadinessShard) { s.Bindings[3].RootID = "unknown" },
		func(s *ReadinessShard) { s.Bindings[3].RootID = s.Bindings[2].RootID },
		func(s *ReadinessShard) { s.Bindings[3].Validator = nil },
		func(s *ReadinessShard) { s.Bindings[3].Validator.NodeID = s.Bindings[2].Validator.NodeID },
		func(s *ReadinessShard) { s.Bindings[3].Validator.SigKey = s.Bindings[2].Validator.SigKey },
		func(s *ReadinessShard) { s.Bindings[3].Validator.Stake = 2 },
		func(s *ReadinessShard) { s.Bindings[3].Validator.Stake = math.MaxUint64 },
	} {
		shard := readinessShard(t, body, quorumweight.PolicyUnit, 1, 1, 1, 1)
		mutate(&shard)
		_, err := VerifyReadinessQuorum(body, ctx, rs, ReadinessRoster{Shards: []ReadinessShard{shard}})
		require.ErrorIs(t, err, ErrReadinessRoster)
	}
}

func TestRevision4RootOnlyReadinessUsesTheCertifiedControl(t *testing.T) {
	b, signers := signedBody(t, 1, 1, 1, 1)
	b.Config = Q3ConfigDerived(b.Network, b.Config.Genesis)
	operator, err := handoffstate.D4OperatorCandidateDigest(b.Members)
	require.NoError(t, err)
	h := &History{protocol: b.Config}
	r := handoffstate.OrderedHandoffRecord{Attempt: 1}
	ctx := ContextFor(b, r.Attempt, operator)
	rs := receiptsFor(t, ctx, signers, "n1", "n2", "n3")
	control := handoffstate.ControlState{FrozenParent: fill(8)}
	evidence := Evidence{CandidateDigest: operator[:], Summary: b.StateSummary, FrozenParent: control.FrozenParent}
	rootOnly, err := h.verifyLinkReadiness(b, r, control, evidence, nil, Entry{}, rs)
	require.NoError(t, err)
	require.True(t, rootOnly)

	// The committed control carries no candidate digest (ControlState.CandidateDigest is the endorsed state's alone, #1381), so it has no say in
	// the kind: the digest the committed FrozenID and the body's change-record hash bind (bindCandidate) decides it.
	other := control
	other.CandidateDigest = fill(9)
	rootOnly, err = h.verifyLinkReadiness(b, r, other, evidence, nil, Entry{}, rs)
	require.NoError(t, err)
	require.True(t, rootOnly)
	other = control
	other.FrozenParent = fill(9)
	_, err = h.verifyLinkReadiness(b, r, other, evidence, nil, Entry{}, rs)
	require.ErrorIs(t, err, ErrBinding, "the evidence parent must be the same as the certified control parent")
	evidence.CandidateDigest = fill(9)
	_, err = h.verifyLinkReadiness(b, r, control, evidence, nil, Entry{}, rs)
	require.ErrorIs(t, err, ErrCandidateMissing, "missing bytes do not imply a root-only change")
}
