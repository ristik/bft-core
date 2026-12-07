package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-go-base/types"
)

// Every "not yet" has its own reason, and only the complete evidence is safe (#1505).
func TestTheStopAnswerNamesWhatItWaitsFor(t *testing.T) {
	conf := &types.PartitionDescriptionRecord{Epoch: 4}
	hash := []byte{0x11, 0x22}
	successor := &signedUCView{RootEpoch: 5, RootRound: 7, ShardEpoch: 4, ShardRound: 9, ShardConfHash: hash}
	left := leaveResponse{NodeID: "root-me", Epoch: 5, Server: "successor"}
	member := &types.PartitionDescriptionRecord{Epoch: 4, Validators: []*types.NodeInfo{{NodeID: "shard-me"}}}
	me := stopParticipant{ShardNodeID: "shard-me"}
	complete := stopEvidence{Left: left, UC: successor, Conf: conf, ConfHash: hash}

	for name, tc := range map[string]struct {
		p    stopParticipant
		ev   stopEvidence
		code string
	}{
		"still a member of the installed root committee": {me, stopEvidence{LeftErr: fmt.Errorf("%w: it is a member of epoch 4, the last one it has installed", errNotLeft)},
			stopReasonRootCommittee},
		"the leave check failed":     {me, stopEvidence{LeftErr: errors.New("no answer")}, stopReasonRead},
		"no epoch without this root": {me, stopEvidence{Left: leaveResponse{NodeID: "root-me"}}, stopReasonRootCommittee},
		"no certified root round of the successor epoch": {me, stopEvidence{Left: left, UC: &signedUCView{RootEpoch: 4, RootRound: 7}},
			stopReasonSuccessorRootQC},
		"no certificate at all":                            {me, stopEvidence{Left: left}, stopReasonSuccessorRootQC},
		"the certificate could not be read":                {me, stopEvidence{Left: left, UCErr: errors.New("rpc failed")}, stopReasonRead},
		"the shard configuration could not be read":        {me, stopEvidence{Left: left, UC: successor, ConfErr: errors.New("not served")}, stopReasonRead},
		"the shard configuration is not the certified one": {me, stopEvidence{Left: left, UC: successor, Conf: conf, ConfHash: []byte{0xff}}, stopReasonRead},
		"the shard node is unknown":                        {stopParticipant{}, stopEvidence{Left: left, UC: successor, Conf: conf, ConfHash: hash}, stopReasonShardNode},
		"the shard node could not be read": {stopParticipant{ShardNodeErr: errors.New("identity 7: no RPC")},
			stopEvidence{Left: left, UC: successor, Conf: conf, ConfHash: hash}, stopReasonShardNode},
		"the certified shard configuration still lists the node": {me, stopEvidence{Left: left, UC: successor, Conf: member, ConfHash: hash},
			stopReasonShardCommittee},
	} {
		t.Run(name, func(t *testing.T) {
			v := evaluateStop(tc.p, tc.ev)
			require.False(t, v.Safe)
			require.NotEmpty(t, v.WaitingFor)
			require.Equal(t, tc.code, v.WaitingFor[0].Code)
			require.NotEmpty(t, v.WaitingFor[0].Reason)
			var out bytes.Buffer
			require.NoError(t, v.text(&out))
			require.Contains(t, out.String(), "not safe to stop yet: ")
		})
	}

	v := evaluateStop(me, complete)
	require.True(t, v.Safe)
	require.Empty(t, v.WaitingFor)
	require.Equal(t, uint64(5), v.LeftAfterEpoch)
	require.Equal(t, "root-me", v.RootNode)
	require.Equal(t, &stopRootQC{Epoch: 5, Round: 7}, v.RootQC)
	require.Equal(t, &stopShardAck{Epoch: 4, Round: 9, Conf: "1122"}, v.ShardAck)
	var out bytes.Buffer
	require.NoError(t, v.text(&out))
	require.Contains(t, out.String(), "the nodes of root root-me can be stopped")
	require.Contains(t, out.String(), "no duty of this validator is open")
}

// stopWorld is a check whose answers change on the nth read.
func stopWorld(left leaveResponse, safeAfter int) (stopSources, *atomic.Int32) {
	var reads atomic.Int32
	return stopSources{
		leave: func(context.Context) (leaveResponse, error) { return left, nil },
		successor: func(context.Context) (*signedUCView, error) {
			if int(reads.Add(1)) < safeAfter {
				return nil, nil
			}
			return &signedUCView{RootEpoch: left.Epoch, RootRound: 3, ShardEpoch: left.Epoch, ShardRound: 4, ShardConfHash: []byte{1}}, nil
		},
		shardConf: func(context.Context, uint64) (*types.PartitionDescriptionRecord, []byte, error) {
			return &types.PartitionDescriptionRecord{Epoch: left.Epoch}, []byte{1}, nil
		},
	}, &reads
}

// One check without a wait, and a wait that ends either safe or with the last reason, in bounded time.
func TestTheStopCheckWaitsBounded(t *testing.T) {
	left := leaveResponse{NodeID: "root-me", Epoch: 3, Server: "successor"}
	me := stopParticipant{ShardNodeID: "shard-me"}

	src, reads := stopWorld(left, 1)
	v, err := runStopCheck(t.Context(), src, me, 0, 0, nil)
	require.NoError(t, err)
	require.True(t, v.Safe)
	require.EqualValues(t, 1, reads.Load(), "without a wait it asks once")

	src, reads = stopWorld(left, 3)
	v, err = runStopCheck(t.Context(), src, me, time.Second, 5*time.Millisecond, nil)
	require.NoError(t, err)
	require.True(t, v.Safe)
	require.EqualValues(t, 3, reads.Load())

	src, reads = stopWorld(left, 1_000)
	var progress bytes.Buffer
	start := time.Now()
	v, err = runStopCheck(t.Context(), src, me, 30*time.Millisecond, 5*time.Millisecond, &progress)
	require.ErrorIs(t, err, errNotSafe)
	require.False(t, v.Safe)
	require.Contains(t, err.Error(), "a certified root round of root epoch 3 or later")
	require.Less(t, time.Since(start), 5*time.Second, "the wait is bounded")
	require.Greater(t, reads.Load(), int32(1))
	require.Contains(t, progress.String(), "not yet")

	// a cancelled command stops the wait at once
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err = runStopCheck(ctx, src, me, time.Hour, time.Millisecond, nil)
	require.ErrorIs(t, err, context.Canceled)
}

// `validator status --stop-check` shows the same answer as a line.
func TestStatusShowsTheStopAnswer(t *testing.T) {
	r := &validatorStatusReport{Stop: &stopVerdict{WaitingFor: []stopWaiting{{Code: stopReasonSuccessorRootQC,
		Reason: "a certified root round of root epoch 3 or later"}}}}
	var out bytes.Buffer
	r.text(&out)
	require.Contains(t, out.String(), "stop: not safe to stop yet: a certified root round of root epoch 3 or later")

	r.Stop = &stopVerdict{Safe: true, RootNode: "root-me", LeftAfterEpoch: 3, ShardNode: "shard-me",
		RootQC: &stopRootQC{Epoch: 3, Round: 4}, ShardAck: &stopShardAck{Epoch: 3, Round: 5, Conf: "ab"}}
	out.Reset()
	r.text(&out)
	require.Contains(t, out.String(), "stop: the nodes of root root-me can be stopped")
}
