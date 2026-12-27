package vrclient

import (
	"context"
	"fmt"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
)

type qualityStatusRPC map[string][]byte

func (r qualityStatusRPC) CallContext(_ context.Context, result any, method string, args ...any) error {
	if method != "eth_call" || args[1] != "0x17" {
		return fmt.Errorf("unexpected unpinned call")
	}
	data := args[0].(map[string]any)["data"].(hexutil.Bytes)
	raw, ok := r[data.String()]
	if !ok {
		return fmt.Errorf("unknown view: %s", data)
	}
	*result.(*hexutil.Bytes) = raw
	return nil
}

func TestReservedStakeBeforePublication(t *testing.T) {
	rpc := qualityStatusRPC{}
	client := &Client{RPC: rpc, Block: "0x17"}
	m := ModuleView{Meta: ModuleMeta{LiabilityHolder: common.Address{1}}}
	rid, assignment := vrword.U64(17), vrword.U64(21)
	call := func(sig string, args ...vrword.Word) string {
		h := vrword.Keccak([]byte(sig))
		return hexutil.Encode(append(h[:4:4], vrword.Encode(args...)...))
	}
	rpc[call("election()")] = vrword.Encode(vrword.U64(5))
	result, err := PosPublishABI.Methods["result"].Outputs.Pack(ResultRecord{State: 1, Attempt: 3, AssignmentID: assignment})
	require.NoError(t, err)
	rpc[call("result(bytes32)", rid)] = result
	seats, err := PosPublishABI.Methods["frozenMembers"].Outputs.Pack([]FrozenMember{{Id: 1, Generation: 4, Weight: 2, Raw: 2}})
	require.NoError(t, err)
	rpc[call("frozenMembers(bytes32)", rid)] = seats
	rpc[call("assignmentPrincipal(bytes32,uint64)", assignment, vrword.U64(1))] = vrword.Encode(vrword.U64(205))
	output := OutputView{Attempt: 3}
	got, err := client.ReservedStake(t.Context(), m, rid, output, 1)
	require.NoError(t, err)
	require.Equal(t, &QualityStatusSeat{ID: 1, Generation: 4, Weight: 2, RawWeight: 2, Principal: "205"}, got)
	got, err = client.ReservedStake(t.Context(), m, rid, output, 2)
	require.NoError(t, err)
	require.Nil(t, got)
	output.Attempt++
	_, err = client.ReservedStake(t.Context(), m, rid, output, 1)
	require.Error(t, err)
}

func TestGovernedQualityStatusReadsPinnedOverview(t *testing.T) {
	u := vrword.U64
	policy := make([]vrword.Word, 38)
	policy[0], policy[3] = u(7), u(1)
	policy[10], policy[11], policy[12], policy[13] = u(600), u(1200), u(600), u(1200)
	rawPolicy := vrword.Encode(policy...)
	domain := vrword.Keccak([]byte("unicity.vr.policy.v1"))
	digest := vrword.Keccak(domain[:], rawPolicy)
	assignment := u(91)
	status := []vrword.Word{u(0), u(1), u(1), u(1), assignment, u(0), u(0), u(800), u(1600), u(100), u(200), u(700), u(1400), u(1300), u(2600), u(600), u(1200), u(600), u(1200), u(7), digest}
	seats := []vrword.Word{u(1), u(2), u(1), assignment, u(160), u(5)}
	for i, weight := range []uint64{9999, 9999, 9999, 5000, 4999} {
		row := make([]vrword.Word, 11)
		row[0], row[1], row[2], row[3], row[10] = u(uint64(i+1)), u(1), u(weight), u(weight*2), u(weight*200)
		seats = append(seats, row...)
	}
	// A bounded, complete assessment/evidence tuple from the prior committee.
	// The retained historical rows still identify the evaluated assignment.
	assessment := func(rootEpoch, shardEpoch uint64, priorID, priorDigest vrword.Word) []byte {
		a := make([]vrword.Word, 26)
		a[0], a[1], a[2], a[3], a[4], a[9], a[10], a[11], a[19], a[20] = u(2), u(99), priorID, u(700), u(1400), u(1), u(3), u(0), u(20*32), u(5)
		e := make([]vrword.Word, 15+5*10)
		e[0], e[3], e[4], e[5], e[6], e[7], e[8], e[9], e[10], e[11], e[12], e[13], e[14] = u(42), u(12), u(1), u(rootEpoch), u(shardEpoch), u(90), priorDigest, u(5), u(32), u(39996), u(0b10110), u(14*32), u(5)
		rawEvidence := vrword.Encode(e...)
		domain, offset := vrword.Keccak([]byte("unicity.vr.evidence.v1")), u(64)
		a[7] = vrword.Keccak(domain[:], offset[:], rawEvidence)
		evaluated := make([]vrword.Word, 1+5*11)
		evaluated[0] = u(5)
		queue := vrword.Encode(u(128), u(160), u(0), u(0), u(0), u(0))
		raw := vrword.Encode(u(1), u(160), u(160+uint64(len(a))*32), u(160+uint64(len(a)+len(e))*32), u(160+uint64(len(a)+len(e)+len(evaluated))*32))
		raw = append(raw, vrword.Encode(a...)...)
		raw = append(raw, rawEvidence...)
		raw = append(raw, vrword.Encode(evaluated...)...)
		return append(raw, queue...)
	}
	rawAssessment := assessment(1, 0, u(2), u(90))
	call := func(s string) string { h := vrword.Keccak([]byte(s)); return hexutil.Encode(h[:4]) }
	rpc := qualityStatusRPC{call("qualityStatus()"): vrword.Encode(status...), call("qualityPolicy()"): rawPolicy, call("qualityAssignment()"): vrword.Encode(seats...), call("lastAssessment()"): rawAssessment}
	client := New(rpc, DefaultRegistry)
	client.Block = "0x17"
	got, err := client.QualityOverview(context.Background(), 1)
	require.NoError(t, err)
	require.EqualValues(t, 5, len(got.Seats))
	require.EqualValues(t, 4999, got.Seats[4].Weight)
	require.Equal(t, "1300", got.DueProgress)
	require.Equal(t, QualityClock{Progress: 700, UCTime: 1400}, got.LastAttempt)
	require.Equal(t, QualityInterval{Rounds: 600, UCSeconds: 1200}, got.EmergencyMinimum)
	require.Equal(t, "Routine", got.LastAssessment.Mode)
	require.EqualValues(t, 0b10110, got.LastAssessment.CountedMembers)
	require.True(t, got.LastAssessment.Historical)
	require.EqualValues(t, 1, got.LastAssessment.RootEpoch)
	require.Zero(t, got.LastAssessment.ShardEpoch)
	require.EqualValues(t, 90, got.LastAssessment.ObservationRound)
	require.EqualValues(t, 100, got.LastAssessment.AgeProgress)
	require.EqualValues(t, 200, got.LastAssessment.AgeUCSeconds)
	require.EqualValues(t, 32, got.LastAssessment.Samples)
	require.EqualValues(t, 39996, got.LastAssessment.CollectorWeight)
	require.EqualValues(t, 5, got.LastAssessment.EvaluatedSeats)
	rpc[call("lastAssessment()")] = assessment(2, 1, u(1), assignment)
	got, err = client.QualityOverview(context.Background(), 1)
	require.NoError(t, err)
	require.False(t, got.LastAssessment.Historical)
	// Same digest and seats, earlier root epoch: the old evaluation is still historical.
	rpc[call("lastAssessment()")] = assessment(1, 1, u(1), assignment)
	got, err = client.QualityOverview(context.Background(), 1)
	require.NoError(t, err)
	require.True(t, got.LastAssessment.Historical)
	rpc[call("lastAssessment()")] = vrword.Encode(u(0), u(160), u(160), u(160), u(160))
	got, err = client.QualityOverview(context.Background(), 1)
	require.NoError(t, err)
	require.Nil(t, got.LastAssessment)
	_, err = client.QualityOverview(context.Background(), 2)
	require.Error(t, err)
	rpc[call("lastAssessment()")] = rawAssessment[:5*32]
	_, err = client.QualityOverview(context.Background(), 1)
	require.Error(t, err)
}

func TestQualityOfferElectionMarks(t *testing.T) {
	sig := vrword.Keccak([]byte("qualityOffer(uint64)"))
	key := hexutil.Encode(append(sig[:4:4], vrword.Encode(vrword.U64(7))...))
	rpc := qualityStatusRPC{}
	client := &Client{RPC: rpc, Block: "0x17"}
	words := make([]vrword.Word, 18)
	words[0], words[1], words[2], words[10] = vrword.U64(1), vrword.U64(7), vrword.U64(2), vrword.U64(1)
	rpc[key] = vrword.Encode(words[:17]...)
	legacy, err := client.QualityOffer(t.Context(), 7)
	require.NoError(t, err)
	require.False(t, legacy.SilentMarked || legacy.ExitWaited)
	words[17] = vrword.U64(3)
	rpc[key] = vrword.Encode(words...)
	got, err := client.QualityOffer(t.Context(), 7)
	require.NoError(t, err)
	require.True(t, got.SilentMarked && got.ExitWaited)
	words[10] = vrword.U64(0)
	rpc[key] = vrword.Encode(words...)
	_, err = client.QualityOffer(t.Context(), 7)
	require.Error(t, err)
}
