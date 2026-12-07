package cmd

import (
	"bytes"
	"context"
	"crypto"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	testsig "github.com/unicitynetwork/bft-core/internal/testutils/sig"
	testtb "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// Every "not yet" has its own reason, and only the complete evidence is safe (#1505).
func TestTheStopAnswerNamesWhatItWaitsFor(t *testing.T) {
	conf := &types.PartitionDescriptionRecord{Epoch: 4}
	hash := []byte{0x11, 0x22}
	successor := &signedUCView{RootEpoch: 5, RootRound: 7, ShardEpoch: 4, ShardRound: 9, ShardConfHash: hash}
	left := leaveResponse{NodeID: "root-me", Epoch: 5, Server: "successor"}
	member := &types.PartitionDescriptionRecord{Epoch: 4, Validators: []*types.NodeInfo{{NodeID: "shard-me"}}}
	wasMember := &types.PartitionDescriptionRecord{Epoch: 3, Validators: []*types.NodeInfo{{NodeID: "shard-me"}, {NodeID: "other"}}}
	me := stopParticipant{RootNodeID: "root-me", ShardNodeID: "shard-me"}
	confirmed := func() stopEvidence {
		return stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash, Earlier: []*types.PartitionDescriptionRecord{wasMember}}
	}

	for name, tc := range map[string]struct {
		p    stopParticipant
		ev   stopEvidence
		code string
	}{
		"still a member of the installed root committee": {me, stopEvidence{LeftErr: fmt.Errorf("%w: it is a member of epoch 4, the last one it has installed", errNotLeft)},
			stopReasonRootCommittee},
		"the leave check failed":     {me, stopEvidence{LeftErr: errors.New("no answer")}, stopReasonRead},
		"no epoch without this root": {me, stopEvidence{Left: leaveResponse{NodeID: "root-me"}}, stopReasonRootCommittee},
		"the chain still lists this root": {me, stopEvidence{Left: left, LeftAfterErr: fmt.Errorf("%w: the installed chain still lists it", errNotLeft)},
			stopReasonRootCommittee},
		"the departure could not be confirmed": {me, stopEvidence{Left: left, LeftAfterErr: errors.New("the trust base chain of epochs 3-3: 503")},
			stopReasonRead},
		"no verified departure": {me, stopEvidence{Left: left}, stopReasonRootCommittee},
		"no certified root round of the successor epoch": {me, stopEvidence{Left: left, LeftAfter: 5, UC: &signedUCView{RootEpoch: 4, RootRound: 7}},
			stopReasonSuccessorRootQC},
		"no certificate at all":                            {me, stopEvidence{Left: left, LeftAfter: 5}, stopReasonSuccessorRootQC},
		"the certificate could not be read":                {me, stopEvidence{Left: left, LeftAfter: 5, UCErr: errors.New("rpc failed")}, stopReasonRead},
		"the shard configuration could not be read":        {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, ConfErr: errors.New("not served")}, stopReasonRead},
		"the shard configuration is not the certified one": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: []byte{0xff}}, stopReasonRead},
		"the shard node is unknown": {stopParticipant{RootNodeID: "root-me"}, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash},
			stopReasonShardNode},
		"the shard node could not be read": {stopParticipant{RootNodeID: "root-me", ShardErr: errors.New("EVM shard node keys: no such file")},
			stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash}, stopReasonShardNode},
		"the certified shard configuration still lists the node": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: member, ConfHash: hash},
			stopReasonShardCommittee},
		// the id is readable but in no configuration: a typo, another node's id, or an id form the configurations do not use. Never "safe".
		"the id is in no configuration at all": {stopParticipant{RootNodeID: "root-me", ShardNodeID: "not-me"},
			stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash, Earlier: []*types.PartitionDescriptionRecord{wasMember}},
			stopReasonShardNode},
		"the earlier configurations could not be read": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash,
			EarlierErr: errors.New("epoch 3: 404")}, stopReasonRead},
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

	v := evaluateStop(me, confirmed())
	require.True(t, v.Safe)
	require.Empty(t, v.WaitingFor)
	require.Equal(t, uint64(5), v.LeftAfterEpoch)
	require.Equal(t, "root-me", v.RootNode)
	require.Equal(t, &stopRootQC{Epoch: 5, Round: 7}, v.RootQC)
	require.Equal(t, &stopShardAck{Epoch: 4, Round: 9, Conf: "1122", ListedUntil: 3}, v.ShardAck)
	var out bytes.Buffer
	require.NoError(t, v.text(&out))
	require.Contains(t, out.String(), "the nodes of root root-me can be stopped")
	require.Contains(t, out.String(), "which the configuration of epoch 3 still did")
	require.Contains(t, out.String(), "no duty of this validator is open")
}

// stopWorld is a check whose answers change on the nth read.
func stopWorld(left leaveResponse, safeAfter int) (stopSources, *atomic.Int32) {
	var reads atomic.Int32
	src := stopSources{
		leave:     func(context.Context) (leaveResponse, error) { return left, nil },
		departure: func(context.Context, uint64) (uint64, error) { return left.Epoch, nil },
		successor: func(context.Context) (*signedUCView, error) {
			if int(reads.Add(1)) < safeAfter {
				return nil, nil
			}
			return &signedUCView{RootEpoch: left.Epoch, RootRound: 3, ShardEpoch: left.Epoch, ShardRound: 4, ShardConfHash: []byte{1}}, nil
		},
		shardConf: func(_ context.Context, epoch uint64) (*types.PartitionDescriptionRecord, []byte, error) {
			if epoch == left.Epoch {
				return &types.PartitionDescriptionRecord{Epoch: epoch}, []byte{1}, nil
			}
			return &types.PartitionDescriptionRecord{Epoch: epoch, Validators: []*types.NodeInfo{{NodeID: "shard-me"}}}, []byte{byte(epoch)}, nil
		},
	}
	return src, &reads
}

// One check without a wait, and a wait that ends either safe or with the last reason, in bounded time.
func TestTheStopCheckWaitsBounded(t *testing.T) {
	left := leaveResponse{NodeID: "root-me", Epoch: 3, Server: "successor"}
	me := stopParticipant{RootNodeID: "root-me", ShardNodeID: "shard-me"}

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

// A check that hangs ends at the wait's deadline, not one whole attempt later: the attempt inherits the remaining wait.
func TestTheWaitBoundsOneHangingCheck(t *testing.T) {
	src := stopSources{
		leave: func(ctx context.Context) (leaveResponse, error) {
			<-ctx.Done()
			return leaveResponse{}, ctx.Err()
		},
	}
	start := time.Now()
	_, err := runStopCheck(t.Context(), src, stopParticipant{RootNodeID: "root-me"}, 100*time.Millisecond, time.Millisecond, nil)
	require.ErrorIs(t, err, errNotSafe)
	require.Less(t, time.Since(start), 3*time.Second, "the attempt inherits the wait's deadline instead of adding stopAttemptTimeout")
}

// signedChain is three epochs of real trust bases: epochs 1 and 2 list a and b, epoch 3 lists a and c. Every rung is signed by a quorum of the
// committee before it, so the chain verifies from any of them.
func signedChain(t *testing.T) []*types.RootTrustBaseV1 {
	t.Helper()
	sa, va := testsig.CreateSignerAndVerifier(t)
	sb, vb := testsig.CreateSignerAndVerifier(t)
	_, vc := testsig.CreateSignerAndVerifier(t)
	ab := []*types.NodeInfo{testtb.NewNodeInfoFromVerifier(t, "a", va), testtb.NewNodeInfoFromVerifier(t, "b", vb)}
	ac := []*types.NodeInfo{testtb.NewNodeInfoFromVerifier(t, "a", va), testtb.NewNodeInfoFromVerifier(t, "c", vc)}

	tb1, err := types.NewTrustBase(types.NetworkLocal, ab, types.WithEpoch(1), types.WithEpochStart(1), types.WithQuorumThreshold(2))
	require.NoError(t, err)
	require.NoError(t, tb1.Sign("a", sa))
	require.NoError(t, tb1.Sign("b", sb))
	prev, err := tb1.Hash(crypto.SHA256)
	require.NoError(t, err)
	tb2, err := types.NewTrustBase(types.NetworkLocal, ab, types.WithEpoch(2), types.WithEpochStart(2), types.WithQuorumThreshold(2),
		types.WithPreviousTrustBaseHash(prev))
	require.NoError(t, err)
	require.NoError(t, tb2.Sign("a", sa))
	require.NoError(t, tb2.Sign("b", sb))
	prev, err = tb2.Hash(crypto.SHA256)
	require.NoError(t, err)
	tb3, err := types.NewTrustBase(types.NetworkLocal, ac, types.WithEpoch(3), types.WithEpochStart(3), types.WithQuorumThreshold(2),
		types.WithPreviousTrustBaseHash(prev))
	require.NoError(t, err)
	require.NoError(t, tb3.Sign("a", sa))
	require.NoError(t, tb3.Sign("b", sb))
	return []*types.RootTrustBaseV1{tb1, tb2, tb3}
}

// The departure is confirmed from the chain the operator installed, from both sides; a forged rung or an unconfirmed hint never says "safe".
func TestTheDepartureIsConfirmedByTheInstalledChain(t *testing.T) {
	chain := signedChain(t)
	var asked atomic.Int32
	fetch := func(_ context.Context, from, to uint64) ([]*types.RootTrustBaseV1, error) {
		asked.Add(1)
		var out []*types.RootTrustBaseV1
		for _, tb := range chain {
			if tb.Epoch >= from && tb.Epoch <= to {
				out = append(out, tb)
			}
		}
		return out, nil
	}

	// the operator installed epoch 1 and "b" left after epoch 2
	trust := newStopTrust(chain[0], fetch)
	got, err := stopDeparture(t.Context(), trust, "b", 3)
	require.NoError(t, err)
	require.Equal(t, uint64(3), got)

	// the same chain, asked again: the rungs are kept, so no second request
	before := asked.Load()
	_, err = stopDeparture(t.Context(), trust, "b", 3)
	require.NoError(t, err)
	require.Equal(t, before, asked.Load())

	// a hint that names an epoch the chain still lists "b" in is a member, not a departure
	_, err = stopDeparture(t.Context(), trust, "b", 2)
	require.ErrorIs(t, err, errNotLeft)

	// a hint from an epoch where "b" is already gone is not a confirmed departure either
	_, err = stopDeparture(t.Context(), trust, "b", 3)
	require.NoError(t, err)
	_, err = stopDeparture(t.Context(), newStopTrust(chain[0], fetch), "z", 3)
	require.ErrorContains(t, err, "does not list this root z in epoch 2 either")

	// an installed file from a later epoch cannot answer for an older one
	_, err = stopDeparture(t.Context(), newStopTrust(chain[2], fetch), "b", 2)
	require.ErrorContains(t, err, "older than the installed trust base file")

	// a served rung that is not the successor of the one before it is refused, so a substituted endpoint cannot move the chain
	forged := *chain[2]
	forged.Signatures = map[string]hex.Bytes{"a": {0xff}}
	bad := newStopTrust(chain[0], func(_ context.Context, from, to uint64) ([]*types.RootTrustBaseV1, error) {
		if from <= 2 && to >= 2 {
			return []*types.RootTrustBaseV1{chain[1]}, nil
		}
		return []*types.RootTrustBaseV1{&forged}, nil
	})
	_, err = stopDeparture(t.Context(), bad, "b", 3)
	require.ErrorContains(t, err, "is not the successor of epoch 2")

	// a chain that is not consecutive, and one whose page has the wrong length, are refused as well
	short := newStopTrust(chain[0], func(context.Context, uint64, uint64) ([]*types.RootTrustBaseV1, error) { return nil, nil })
	_, err = short.Get(t.Context(), 2)
	require.ErrorContains(t, err, "has 0 trust bases for epochs 2-2")
	_, err = newStopTrust(chain[0], func(context.Context, uint64, uint64) ([]*types.RootTrustBaseV1, error) {
		return []*types.RootTrustBaseV1{chain[2], chain[2]}, nil
	}).Get(t.Context(), 3)
	require.ErrorContains(t, err, "is not consecutive at epoch 2")

	// an empty root node id is a refusal, not a member verdict
	_, err = stopDeparture(t.Context(), trust, "", 3)
	require.ErrorContains(t, err, "root node id could not be read")
}

// `validator status --stop-check` shows the same answer as a line.
func TestStatusShowsTheStopAnswer(t *testing.T) {
	r := &validatorStatusReport{Stop: &stopVerdict{WaitingFor: []stopWaiting{{Code: stopReasonSuccessorRootQC,
		Reason: "a certified root round of root epoch 3 or later"}}}}
	var out bytes.Buffer
	r.text(&out)
	require.Contains(t, out.String(), "stop: not safe to stop yet: a certified root round of root epoch 3 or later")

	r.Stop = &stopVerdict{Safe: true, RootNode: "root-me", LeftAfterEpoch: 3, ShardNode: "shard-me",
		RootQC: &stopRootQC{Epoch: 3, Round: 4}, ShardAck: &stopShardAck{Epoch: 3, Round: 5, Conf: "ab", ListedUntil: 2}}
	out.Reset()
	r.text(&out)
	require.Contains(t, out.String(), "stop: the nodes of root root-me can be stopped")
}
