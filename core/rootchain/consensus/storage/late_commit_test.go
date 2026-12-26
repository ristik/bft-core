package storage

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The block with the final handoff record (round o) is first committed by a pair of
// consecutive rounds at or after the round the next epoch starts at (A* >= o+8). The commit then issues certificates for the shards that were
// pending in that block's state, with the seal of the late round, in the old epoch.
//
// The fixture orders no handoff records, so the control state of the block that stands for the one with the record is set by hand before any
// child is executed, as TestCommittedControlSuppressesTheResponseAndKeepsThePair does. Everything after it is the executor and the tree.
func TestLateCommitOfTheClosingBlockCertifiesWithALateSeal(t *testing.T) {
	p := newLastCRPipeline(t)
	s := p.s
	p.commit(s, p.tip-1)
	start := p.tip + t2Rounds - 1

	// round o-1 changes the shard; round o is the block with the final handoff record, which changes no shard
	before, err := p.add(s, start+1, p.tip, p.timeout())
	require.NoError(t, err)
	require.Contains(t, before.ShardState.Changed, p.f.shard)
	h, err := p.add(s, start+2, start+1)
	require.NoError(t, err)
	o := h.GetRound()
	require.True(t, h.ShardState.States[p.f.shard].Reference.Inherited, "the change of round o-1 is pending in the state of round o")

	activation := o + handoffstate.PipelineDepth
	control := *h.ShardState.Control
	record := handoffstate.OrderedHandoffRecord{Network: control.Network, Epoch: control.Epoch, Attempt: control.Attempt, OrderedRound: o,
		PredecessorBodyID: control.PredecessorBodyID, FrozenID: bytes.Repeat([]byte{2}, 32), NextBodyID: bytes.Repeat([]byte{3}, 32),
		ActivationRound: activation, SuccessorTRHash: bytes.Repeat([]byte{4}, 32), Kind: "commit"}
	require.True(t, record.Valid())
	control.Phase, control.OrderedRound, control.RecordBytes = "committed", o, record.Bytes()
	control.PreviousDigest, control.FrozenParent = bytes.Repeat([]byte{5}, 32), bytes.Repeat([]byte{6}, 32)
	require.NoError(t, validateControl(&control))
	h.ShardState.Control = &control
	tree, _, err := h.ShardState.UnicityTree(crypto.SHA256) // the control leaf is part of the block's state root
	require.NoError(t, err)
	h.RootHash = tree.RootHash()

	// on time: the certificate for round o commits round o-1 and certifies the shard's change with the seal of o-1
	early, err := s.tree().Commit(pipelineCert(t, s, o))
	require.NoError(t, err)
	require.Len(t, early, 1)
	require.Equal(t, o-1, early[0].UC.UnicitySeal.RootChainRoundNumber)

	// the closing blocks of the epoch: empty, same root, and no two of them in consecutive rounds until after the activation round
	suffix := func(round, parent uint64) *ExecutedBlock {
		_, err := s.Add(&rctypes.BlockData{Version: 3, Round: round, Epoch: h.BlockData.Epoch, Timestamp: h.BlockData.Timestamp,
			Payload: &rctypes.Payload{Version: 3}, Qc: pipelineCert(t, s, parent)}, p.verifier)
		require.NoError(t, err)
		b := mustBlock(t, s, round)
		require.True(t, bytes.Equal(h.RootHash, b.RootHash), "round %d keeps the state of the final record", round)
		return b
	}
	last := o
	for round := o + 2; round <= activation+2; round += 2 {
		suffix(round, last)
		last = round
	}
	require.GreaterOrEqual(t, last, activation)
	child := suffix(last+1, last)

	// the first pair of consecutive rounds commits the closing state
	pending, err := s.tree().prepareCommit(pipelineCert(t, s, child.GetRound()), false, logger.New(t))
	require.NoError(t, err)
	require.Len(t, pending.certs, 1, "the shard that was pending in the final record's state is certified again")
	late := pending.certs[0]
	seal := late.UC.UnicitySeal
	t.Logf("final record ordered in round %d, next epoch starts at round %d; on-time certificate: seal round %d; late certificate: seal epoch %d round %d",
		o, activation, early[0].UC.UnicitySeal.RootChainRoundNumber, seal.Epoch, seal.RootChainRoundNumber)
	require.Equal(t, last, seal.RootChainRoundNumber)
	require.GreaterOrEqual(t, seal.RootChainRoundNumber, activation, "the seal is of a round at or after the start of the next epoch")
	require.Equal(t, h.BlockData.Epoch, seal.Epoch, "and of the old epoch")
	require.True(t, bytes.Equal(h.RootHash, seal.Hash), "it certifies the state of the final record, nothing else")
	same, err := types.EqualIR(early[0].UC.InputRecord, late.UC.InputRecord)
	require.NoError(t, err)
	require.True(t, same, "the same input record as the on-time certificate")
	require.True(t, bytes.Equal(early[0].UC.TRHash, late.UC.TRHash), "and the same technical record")
	require.Same(t, late, pending.block.ShardState.States[p.f.shard].LastCR, "the late certificate becomes the last response of the committed head")
}

// What a shard gets instead of the late certificate, which the root does not send, and why the two cannot differ in content: the first block of
// an epoch takes no request and no timeout for an imported shard, and its commit certifies the shard's input record as the closing state of
// the old epoch holds it. Only the seal is the new committee's, and the technical record and configuration where the assignment switches.
func TestFirstBlockOfAnEpochCertifiesTheInputRecordOfTheClosingState(t *testing.T) {
	p := newLastCRPipeline(t)
	s := p.s
	anchor := s.tree().Root()
	require.True(t, isEpochAnchorRoot(anchor), "the fixture stands at the start of an epoch")
	closing := anchor.ShardState.States[p.f.shard]
	require.NotNil(t, closing.LastCR)
	first := mustBlock(t, s, anchor.GetRound()+1)
	require.Contains(t, first.ShardState.Changed, p.f.shard, "the first block certifies the imported shard again")
	same, err := types.EqualIR(closing.IR, first.ShardState.States[p.f.shard].IR)
	require.NoError(t, err)
	require.True(t, same, "with the input record of the closing state")

	ucs, err := s.tree().Commit(pipelineCert(t, s, first.GetRound()+1))
	require.NoError(t, err)
	require.Len(t, ucs, 1)
	renewed := ucs[0].UC
	// the fixture's last certificate of the old epoch is a stand-in that certifies another record, so the comparison is with the closing state itself
	same, err = types.EqualIR(closing.IR, renewed.InputRecord)
	require.NoError(t, err)
	require.True(t, same, "the new committee's first certificate certifies the input record of the closing state")
	require.Equal(t, anchor.BlockData.Epoch, renewed.UnicitySeal.Epoch, "under the seal of the new epoch")
	closingTR, err := closing.TR.Hash()
	require.NoError(t, err)
	t.Logf("closing state: input record round %d; new committee's first certificate: seal epoch %d round %d, the same input record; technical record the same: %t; configuration the same: %t",
		closing.IR.RoundNumber, renewed.UnicitySeal.Epoch, renewed.UnicitySeal.RootChainRoundNumber, bytes.Equal(closingTR, renewed.TRHash), bytes.Equal(closing.ShardConfHash, renewed.ShardConfHash))
}
