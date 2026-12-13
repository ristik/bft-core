package storage_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// snapshotIntents reads what the executor passes to the intent rule at the moment it is consulted: the query's control is the block's
// working copy, which the executor writes the block's root state into after the controls.
type snapshotIntents struct {
	inner *vxIntents
	seen  []snapshot
}

type snapshot struct {
	state rootregistry.RootState
	facts storage.VRRootFacts
}

func (s *snapshotIntents) Intent(q storage.VRIntentQuery) (storage.VRIntent, bool, error) {
	state, err := rootregistry.DecodeRootState(q.Control.VR)
	if err != nil {
		return storage.VRIntent{}, false, err
	}
	facts, err := q.Root()
	if err != nil {
		return storage.VRIntent{}, false, err
	}
	s.seen = append(s.seen, snapshot{state: state, facts: facts})
	return s.inner.Intent(q)
}

// #1659: the parent state the intent rule of a HandoffView (control op 5) reads in the block that acknowledges a result. The executor
// applies the block's certifications before its controls, so the EVM shard's lifecycle is the updated one: its input record has caught up
// with the installed epoch and no assignment is pending. The acknowledgement itself is applied to the block's in-memory root state and is
// encoded into the control only after the controls, so the query's encoded root state is still the parent's and does not yet name the
// result. From the child on, the query names it, and an intent over that result is no longer derivable there.
func TestVRAcknowledgementBlockQueriesTheParentsAcknowledgement(t *testing.T) {
	f := newVXPartitions(t, nil, false)
	checkpoint, commit, retained := f.committed(t)
	require.NoError(t, storage.InstallCommittedForTest(retained, f.orch, checkpoint, commit))
	first, err := f.activate(t, checkpoint, commit, retained)
	require.NoError(t, err)
	parentAck := rootState(t, first).Acknowledged
	require.NotEqual(t, f.r, parentAck)
	require.NotEmpty(t, posState(t, first).Pending, "the committed handoff waits for the EVM acknowledgement")
	shard := first.ShardState.States[vxShard]
	require.NotEqual(t, shard.IR.Epoch, shard.TR.Epoch)

	authority := *f.auth
	authority.Pred = commit.NextBodyID
	view := f.intentView(first.GetRound()+1, 1)
	view.OrderingEpoch = 2
	child := func(parent *storage.ExecutedBlock, controls ...rctypes.PosControl) *rctypes.BlockData {
		round := parent.GetRound() + 1
		b := f.block(parent, round, 3_000+round, nil, controls...)
		b.Epoch, b.Qc.VoteInfo.Epoch, b.Qc.VoteInfo.RoundNumber = 2, 2, parent.GetRound()
		return b
	}

	// the EVM shard certifies its first block of the new configuration, and the same block carries a due HandoffView
	input := *shard.IR
	input.Epoch, input.RoundNumber = shard.TR.Epoch, shard.TR.Round
	input.PreviousHash, input.Hash, input.BlockHash = shard.IR.Hash, bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	request := &certification.BlockCertificationRequest{PartitionID: vxShard.PartitionID, NodeID: f.members[1].evm, InputRecord: &input}
	require.NoError(t, request.Sign(f.members[1].ek.signer))
	block := child(first, view)
	block.Payload.Requests = []*rctypes.IRChangeReq{{Partition: vxShard.PartitionID, CertReason: rctypes.Quorum,
		Requests: []*certification.BlockCertificationRequest{request}}}
	probe := &snapshotIntents{inner: f.intents}
	f.svc.Registry.Intents = probe
	acked, err := storage.ExtendVerifiedForTest(first, block, f.orch, &authority, f.candidates, f.svc, &expiryAckVerifier{input: &input})
	require.NoError(t, err)
	require.Len(t, acked.ShardState.Records, 2)
	require.Equal(t, rootrecords.KindAck, acked.ShardState.Records[0].Kind)
	require.Equal(t, rootrecords.KindBoundary, acked.ShardState.Records[1].Kind)
	require.Equal(t, f.r, rootState(t, acked).Acknowledged, "the block acknowledges the result")

	require.Len(t, probe.seen, 1, "the HandoffView consulted the intent rule once")
	require.Equal(t, parentAck, probe.seen[0].state.Acknowledged, "the encoded acknowledgement is still the parent's")
	require.Zero(t, probe.seen[0].facts.Lifecycle.Pending, "the lifecycle reads the shard's updated epoch: nothing is pending")
	require.Nil(t, probe.seen[0].facts.Lifecycle.Head)
	require.EqualValues(t, 1, rootState(t, acked).Backoff.LastView, "this fixture's rule derives the intent, so the view is judged in this block")

	// the child's query names the acknowledged result
	probe.seen = nil
	next := child(acked, f.intentView(acked.GetRound()+1, 2))
	next.Payload.PosControls[0].OrderingEpoch = 2
	_, _ = storage.ExtendVerifiedForTest(acked, next, f.orch, &authority, f.candidates, f.svc, nil)
	require.Len(t, probe.seen, 1)
	require.Equal(t, f.r, probe.seen[0].state.Acknowledged, "from the child on the rule reads the new acknowledgement")
}
