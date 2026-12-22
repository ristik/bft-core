package vrclient

import (
	"context"
	"fmt"
	"testing"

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

func TestGovernedQualityStatusReadsPinnedOverview(t *testing.T) {
	u := vrword.U64
	policy := make([]vrword.Word, 37)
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
	// Static prefix of the ABI Assessment followed by a five-seat departures
	// array. Later dynamic evidence/queue fields are not consumed by status.
	assessment := make([]vrword.Word, 26)
	assessment[0], assessment[1], assessment[3], assessment[4], assessment[9], assessment[10], assessment[11], assessment[19], assessment[20] = u(2), u(99), u(700), u(1400), u(1), u(3), u(0), u(20*32), u(5)
	rawAssessment := vrword.Encode(u(1), u(160), u(160+26*32), u(160+27*32), u(160+28*32))
	rawAssessment = append(rawAssessment, vrword.Encode(assessment...)...)
	rawAssessment = append(rawAssessment, make([]byte, 96)...)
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
	_, err = client.QualityOverview(context.Background(), 2)
	require.Error(t, err)
	rpc[call("lastAssessment()")] = rawAssessment[:5*32]
	_, err = client.QualityOverview(context.Background(), 1)
	require.Error(t, err)
}
