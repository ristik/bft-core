package cmd

import (
	"bytes"
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	ethcommon "github.com/ethereum/go-ethereum/common"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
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
	registered := &stopJoin{ID: 7, Generation: 2, RootNodeID: "root-me", EVMNodeID: "shard-me"}
	me := stopParticipant{RootNodeID: "root-me", ShardNodeID: "shard-me"}
	confirmed := func() stopEvidence {
		return stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash, Join: registered}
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
		// the id is readable but not this validator's: a typo, another node's, or a key file it never joined with. Never "safe".
		"the id is in no configuration at all": {stopParticipant{RootNodeID: "root-me", ShardNodeID: "not-me"},
			stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash, Join: registered},
			stopReasonShardNode},
		"the join record does not read": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash,
			JoinErr: errors.New("rpc failed")}, stopReasonRead},
		"no join record was read": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash}, stopReasonShardNode},
		"the join record names another EVM node": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash,
			Join: &stopJoin{ID: 7, Generation: 2, RootNodeID: "root-me", EVMNodeID: "not-me"}}, stopReasonShardNode},
		"the join record names another root": {me, stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash,
			Join: &stopJoin{ID: 7, Generation: 2, RootNodeID: "not-me", EVMNodeID: "shard-me"}}, stopReasonShardNode},
		"the leave check answered for another root": {me, stopEvidence{Left: leaveResponse{NodeID: "not-me", Epoch: 5}, LeftAfter: 5, UC: successor,
			Conf: conf, ConfHash: hash, Join: registered}, stopReasonRead},
		// an unreadable root key is reported as itself, not as a leave check about another node
		"the root node id could not be read": {stopParticipant{ShardNodeID: "shard-me", RootErr: errors.New("the root node keys: no such file")},
			stopEvidence{Left: left, LeftAfter: 5, UC: successor, Conf: conf, ConfHash: hash, Join: registered}, stopReasonRead},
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
	require.Equal(t, &stopShardAck{Epoch: 4, Round: 9, Conf: "1122", Join: 7, Binding: stopBindingInstalled}, v.ShardAck)
	var out bytes.Buffer
	require.NoError(t, v.text(&out))
	require.Contains(t, out.String(), "the nodes of root root-me can be stopped")
	require.Contains(t, out.String(), "which this validator's own join record (VR identity 7) names as its EVM node")
	require.Contains(t, out.String(), "no duty of this validator is open")

	// the unreadable root key keeps its own reason
	unread := evaluateStop(stopParticipant{RootErr: errors.New("the root node keys: no such file")}, stopEvidence{Left: left})
	require.Equal(t, stopReasonRead, unread.WaitingFor[0].Code)
	require.Contains(t, unread.WaitingFor[0].Reason, "no such file")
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
		join: func(context.Context) (stopJoin, error) {
			return stopJoin{ID: 1, Generation: 1, RootNodeID: left.NodeID, EVMNodeID: "shard-me"}, nil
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
		RootQC: &stopRootQC{Epoch: 3, Round: 4}, ShardAck: &stopShardAck{Epoch: 3, Round: 5, Conf: "ab", Join: 7, Binding: stopBindingInstalled}}
	out.Reset()
	r.text(&out)
	require.Contains(t, out.String(), "stop: the nodes of root root-me can be stopped")
}

// The "not listed now" half is certified by the validator's own join record, not by earlier configurations an endpoint serves (#1550).
func TestTheEarlierListingIsTheValidatorsOwnJoinRecord(t *testing.T) {
	left := leaveResponse{NodeID: "root-me", Epoch: 3}
	p := stopParticipant{RootNodeID: "root-me", ShardNodeID: "shard-me"}
	joined := stopJoin{ID: 7, Generation: 2, RootNodeID: "root-me", EVMNodeID: "shard-me"}
	src := func(conf *types.PartitionDescriptionRecord, join func(context.Context) (stopJoin, error)) stopSources {
		return stopSources{
			leave:     func(context.Context) (leaveResponse, error) { return left, nil },
			departure: func(context.Context, uint64) (uint64, error) { return 3, nil },
			successor: func(context.Context) (*signedUCView, error) {
				return &signedUCView{RootEpoch: 3, RootRound: 2, ShardEpoch: 3, ShardRound: 4, ShardConfHash: []byte{1}}, nil
			},
			shardConf: func(context.Context, uint64) (*types.PartitionDescriptionRecord, []byte, error) {
				return conf, []byte{1}, nil
			},
			join: join,
		}
	}
	absent := &types.PartitionDescriptionRecord{Epoch: 3}

	// the certified configuration does not list the id, and the join record binds exactly that id: it left
	v := checkStopOnce(t.Context(), src(absent, func(context.Context) (stopJoin, error) { return joined, nil }), p)
	require.True(t, v.Safe)

	// a staged binding names the id the shard node runs with after the boundary: still this validator's own
	staged := joined
	staged.EVMNodeID, staged.Staged = "other", "shard-me"
	v = checkStopOnce(t.Context(), src(absent, func(context.Context) (stopJoin, error) { return staged, nil }), p)
	require.True(t, v.Safe)
	require.Equal(t, "shard-me", v.ShardNode)
	require.Equal(t, stopBindingStaged, v.ShardAck.Binding, "the answer says which binding it used")
	require.Equal(t, uint64(7), v.ShardAck.Join)

	// the local key is the staged one, but the certified configuration still lists the installed id: the committee still expects this validator, so the
	// staged key has not taken over yet and the answer is not safe (#1550 review)
	v = checkStopOnce(t.Context(), src(&types.PartitionDescriptionRecord{Epoch: 3, Validators: []*types.NodeInfo{{NodeID: "other"}}},
		func(context.Context) (stopJoin, error) { return staged, nil }), p)
	require.False(t, v.Safe)
	require.Equal(t, stopReasonShardCommittee, v.WaitingFor[0].Code)
	require.Contains(t, v.WaitingFor[0].Reason, "still lists this validator's installed EVM node other")

	// and the mirror image: the local key is the installed id while the configuration lists the staged one, which this validator already holds
	v = checkStopOnce(t.Context(), src(&types.PartitionDescriptionRecord{Epoch: 3, Validators: []*types.NodeInfo{{NodeID: "shard-me"}}},
		func(context.Context) (stopJoin, error) { return staged, nil }), stopParticipant{RootNodeID: "root-me", ShardNodeID: "other"})
	require.False(t, v.Safe)
	require.Equal(t, stopReasonShardCommittee, v.WaitingFor[0].Code)
	require.Contains(t, v.WaitingFor[0].Reason, "still lists this validator's staged EVM node shard-me (the binding installed at the next boundary)")

	// an id the join record does not name is not this validator's, whatever configurations an endpoint claims it served
	v = checkStopOnce(t.Context(), src(absent, func(context.Context) (stopJoin, error) {
		return stopJoin{ID: 7, Generation: 2, RootNodeID: "root-me", EVMNodeID: "not-me"}, nil
	}), p)
	require.False(t, v.Safe)
	require.Equal(t, stopReasonShardNode, v.WaitingFor[0].Code)
	require.Contains(t, v.WaitingFor[0].Reason, "names the EVM node not-me, not shard-me")

	// a key file the validator did not join with is refused on the root side too
	v = checkStopOnce(t.Context(), src(absent, func(context.Context) (stopJoin, error) {
		return stopJoin{ID: 7, Generation: 2, RootNodeID: "not-me", EVMNodeID: "shard-me"}, nil
	}), p)
	require.False(t, v.Safe)
	require.Equal(t, stopReasonShardNode, v.WaitingFor[0].Code)
	require.Contains(t, v.WaitingFor[0].Reason, "the keys are not the ones it joined with")

	// a join record that cannot be read is a read failure, never "safe"
	v = checkStopOnce(t.Context(), src(absent, func(context.Context) (stopJoin, error) { return stopJoin{}, errors.New("vr unreachable") }), p)
	require.False(t, v.Safe)
	require.Equal(t, stopReasonRead, v.WaitingFor[0].Code)

	// and a configuration that still lists the id needs no join record at all: a member owes its votes, whatever the registration says
	var reads atomic.Int32
	v = checkStopOnce(t.Context(), src(&types.PartitionDescriptionRecord{Epoch: 3, Validators: []*types.NodeInfo{{NodeID: "shard-me"}}},
		func(context.Context) (stopJoin, error) { reads.Add(1); return stopJoin{}, nil }), p)
	require.False(t, v.Safe)
	require.Equal(t, stopReasonShardCommittee, v.WaitingFor[0].Code)
	require.Zero(t, reads.Load(), "the join record is read only when the certified configuration does not list the id")
}

// The answer names the node the decision used, and a leave check about another node is a refusal (#1550).
func TestTheAnswerNamesTheNodeItDecidedAbout(t *testing.T) {
	me := stopParticipant{RootNodeID: "root-me", ShardNodeID: "shard-me"}
	ev := func(nodeID string) stopEvidence {
		return stopEvidence{Left: leaveResponse{NodeID: nodeID, Epoch: 5}, LeftAfter: 5,
			UC:   &signedUCView{RootEpoch: 5, RootRound: 2, ShardEpoch: 4, ShardRound: 3, ShardConfHash: []byte{1}},
			Conf: &types.PartitionDescriptionRecord{Epoch: 4}, ConfHash: []byte{1},
			Join: &stopJoin{ID: 7, Generation: 1, RootNodeID: "root-me", EVMNodeID: "shard-me"}}
	}

	// an endpoint answering for another root cannot make its id this validator's answer
	v := evaluateStop(me, ev("stranger"))
	require.False(t, v.Safe)
	require.Equal(t, stopReasonRead, v.WaitingFor[0].Code)
	require.Equal(t, "root-me", v.RootNode, "the id the decision used, not the endpoint's")
	var out bytes.Buffer
	require.NoError(t, v.text(&out))
	require.Contains(t, out.String(), "not safe to stop yet: ")

	// and "safe" prints the root the decision used, read from this validator's own key
	v = evaluateStop(me, ev("root-me"))
	require.True(t, v.Safe)
	require.Equal(t, "root-me", v.RootNode)
	require.Equal(t, stopBindingInstalled, v.ShardAck.Binding)
	out.Reset()
	require.NoError(t, v.text(&out))
	require.Contains(t, out.String(), "the nodes of root root-me can be stopped")
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"shardNode":"shard-me"`)
	require.Contains(t, string(raw), `"joinIdentity":7`)
	require.Contains(t, string(raw), `"joinBinding":"installed"`)

	// a staged binding is this validator's own too, and the answer says which one it used: the id it decided about matches the staged key, not the
	// installed one, so "safe" must not read as the installed id having left
	j := *ev("root-me").Join
	j.EVMNodeID, j.Staged = "other", "shard-me"
	staged := ev("root-me")
	staged.Join = &j
	v = evaluateStop(me, staged)
	require.True(t, v.Safe)
	require.Equal(t, stopBindingStaged, v.ShardAck.Binding)
	require.Equal(t, uint64(7), v.ShardAck.Join)
	out.Reset()
	require.NoError(t, v.text(&out))
	require.Contains(t, out.String(), "names as its staged EVM node, the binding installed at the next boundary")
	raw, err = json.Marshal(v)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"joinBinding":"staged"`)

	// the join record's staged binding is this validator's own too, and the reason names the ids the record holds
	rec := stopJoinOf(9, vrclient.IdentityView{Generation: 3, Current: vrclient.Binding{RootNodeID: "root-me", EvmNodeID: "a"},
		StagedRef: [32]byte{1}, Staged: vrclient.Binding{EvmNodeID: "b"}})
	require.Equal(t, stopJoin{ID: 9, Generation: 3, RootNodeID: "root-me", EVMNodeID: "a", Staged: "b"}, rec)
	require.True(t, rec.namesShardNode("a"))
	require.True(t, rec.namesShardNode("b"))
	require.False(t, j.namesShardNode(""))
	require.False(t, stopJoinOf(9, vrclient.IdentityView{Generation: 3, Current: vrclient.Binding{EvmNodeID: "a"}}).namesShardNode("b"))
}

// The assessment line names the origin and says that its age is the assessment's.
func TestStatusShowsAssessmentOriginAndAge(t *testing.T) {
	r := &validatorStatusReport{Quality: &vrclient.QualityOverview{LastAssessment: &vrclient.QualityAssessmentStatus{
		Origin: ethcommon.Hash{0xab}, ObservationRound: 90, AgeProgress: 100, AgeUCSeconds: 200}}}
	var out bytes.Buffer
	r.text(&out)
	require.Contains(t, out.String(), "origin "+ethcommon.Hash{0xab}.String()+", observation round 90, assessment age 100 progress / 200 s")
}
