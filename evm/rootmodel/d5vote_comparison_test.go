package evmroot

import (
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

func votesigConfig() votesig.Config {
	return votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 5, Genesis: sha256.Sum256([]byte("votesig-test-genesis"))}
}

func voteSequence(base byte) []byte {
	b := make([]byte, 32)
	for i := range b {
		b[i] = base + byte(i%16)
	}
	return b
}

func votesigVote() (votesig.VoteInfo, votesig.Commit) {
	vi := votesig.VoteInfo{Epoch: 300, Round: 70000, Parent: 69999}
	copy(vi.Exec[:], voteSequence(0xe0))
	return vi, votesig.Commit{Hash: voteSequence(0xc0), Round: 69998}
}

// The D5 model in evmroot is the specification's executable form: for the same inputs the production encoder and the model
// produce the same bytes, with the message domain being Dv.
func TestMatchesTheD5Model(t *testing.T) {
	cfg := votesigConfig()
	vi, commit := votesigVote()
	model := VoteInfo{Network: cfg.Network, MessageDomain: cfg.VoteDomain(), VotingEpoch: vi.Epoch, VotingRound: vi.Round, ParentRound: vi.Parent, ExecStateHash: vi.Exec[:]}
	want := model.Hash()
	got, err := cfg.VoteInfoHash(vi)
	require.NoError(t, err)
	require.Equal(t, [32]byte(want), got)

	for name, c := range map[string]votesig.Commit{"committing": commit, "non-committing": {}} {
		lci := LedgerCommitInfo{VoteInfoHash: want[:], CommitStateHash: c.Hash, CommitRound: c.Round}
		require.True(t, lci.BindsVoteInfo(model))
		pv, err := cfg.VotePreimage(vi, c)
		require.NoError(t, err)
		require.Equal(t, SigningPreimage(model, lci), pv, name)
	}
}
