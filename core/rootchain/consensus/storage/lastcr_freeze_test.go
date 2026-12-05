package storage

import (
	"bytes"
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// commitUCs is lastCRPipeline.commit that returns the responses the commit generated.
func (p *lastCRPipeline) commitUCs(s *BlockStore, round uint64) ([]*certification.CertificationResponse, error) {
	b := mustBlock(p.t, s, round)
	return s.tree().Commit(&rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{RoundNumber: round + 1, ParentRoundNumber: round, Epoch: 2},
		LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: round, Epoch: 2, Timestamp: 1_000 + round, Hash: b.RootHash}})
}

// Freeze/suppression (#475): a commit whose block and previous root both hold the committed handoff control record of the same epoch
// clears the block's changes, so no certification response is generated: the committed block and every descendant keep the root's
// pair, seal time and identity. A certification after the suppression propagates normally.
func TestCommittedControlSuppressesTheResponseAndKeepsThePair(t *testing.T) {
	p := newLastCRPipeline(t)
	s := p.s
	start := p.f.activation()
	// the suppression below is imposed on epoch 2 blocks and so suppresses the epoch's recertification too; the pair it keeps is taken to be
	// a certificate of epoch 2, as a request is certified in epoch 2 only on one (#1036)
	s.tree().root.data.ShardState.States[p.f.shard].LastCR.UC.UnicitySeal.Epoch = 2
	committed := func() *handoffstate.ControlState {
		return &handoffstate.ControlState{Network: 5, Epoch: 1, Phase: "committed", OrderedRound: start, PredecessorBodyID: bytes.Repeat([]byte{1}, 32)}
	}
	_, err := p.add(s, start+1, start, p.timeout())
	require.NoError(t, err)
	child, err := p.add(s, start+2, start+1)
	require.NoError(t, err)
	tip, err := p.add(s, start+3, start+2)
	require.NoError(t, err)
	repeat := mustBlock(t, s, start+1)
	require.Contains(t, repeat.ShardState.Changed, p.f.shard, "premise: without the control record the timeout would certify")

	s.tree().root.data.ShardState.Control = committed()
	repeat.ShardState.Control = committed()
	tree, _, err := repeat.ShardState.UnicityTree(crypto.SHA256) // the control leaf is part of the block's state root
	require.NoError(t, err)
	repeat.RootHash = tree.RootHash()
	before := s.tree().root.data.ShardState.States[p.f.shard].LastCR
	ucs, err := p.commitUCs(s, repeat.GetRound())
	require.NoError(t, err)

	require.Empty(t, ucs, "no response is generated under a committed control record of the same epoch")
	require.Empty(t, repeat.ShardState.Changed)
	for _, b := range []*ExecutedBlock{repeat, child, tip} {
		require.Same(t, before, b.ShardState.States[p.f.shard].LastCR, "round %d keeps the root's pair", b.GetRound())
	}
	require.EqualValues(t, 1, before.UC.UnicitySeal.RootChainRoundNumber, "the seal time and identity of the pair are unchanged")

	// a certification after the suppression (a block that no longer carries the same-epoch committed record) propagates normally
	tr := tip.ShardState.States[p.f.shard].TR // the executed repeat moved the technical record; the pair itself did not
	certifying, err := p.add(s, tip.GetRound()+1, tip.GetRound(), p.proof(tip, reqOpts{round: tr.Round, epoch: tr.Epoch}, p.members()...))
	require.NoError(t, err)
	require.Contains(t, certifying.ShardState.Changed, p.f.shard)
	ucs, err = p.commitUCs(s, certifying.GetRound())
	require.NoError(t, err)
	require.NotEmpty(t, ucs)
	fresh := certifying.ShardState.States[p.f.shard].LastCR
	require.NotSame(t, before, fresh)
	require.Equal(t, certifying.GetRound(), fresh.UC.UnicitySeal.RootChainRoundNumber)
}
