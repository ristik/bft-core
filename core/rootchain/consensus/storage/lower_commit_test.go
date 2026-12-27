package storage

import (
	"bytes"
	"crypto"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

// timedCertOf is certOf for a block with a time.
func timedCertOf(t *testing.T, s *BlockStore, round uint64) *rctypes.QuorumCert {
	qc := certOf(t, s, round)
	qc.VoteInfo.Timestamp = mustBlock(t, s, round).BlockData.Timestamp
	return qc
}

func addOn(t *testing.T, s *BlockStore, round, parent uint64) {
	t.Helper()
	_, err := s.Add(&rctypes.BlockData{Version: 3, Epoch: 1, Round: round, Timestamp: 1_000 + round, Payload: &rctypes.Payload{Version: 3}, Qc: timedCertOf(t, s, parent)}, nil)
	require.NoError(t, err)
}

// A root that starts from a checkpoint knows the certificate that commits it, but not the block of that certificate. Certificates of later
// rounds commit as before: what is missing contradicts nothing.
func TestCommitAfterACheckpointStartWithoutTheCertifiedBlock(t *testing.T) {
	s := profileStore(t)
	for round := uint64(2); round <= 4; round++ {
		addOn(t, s, round, round-1)
		_, err := s.ProcessQc(timedCertOf(t, s, round))
		require.NoError(t, err)
	}
	state, err := s.GetState()
	require.NoError(t, err)
	require.EqualValues(t, 3, state.CommittedHead.GetRound())
	db := newMemoryStore()
	r, err := NewFromState(crypto.SHA256, state.CommittedHead, db, s.orchestration, logger.New(t), GenesisPins{}, ProfileHandoff)
	require.NoError(t, err)
	r.SetLockRound(func() (uint64, error) { return 4, nil })
	require.EqualValues(t, 4, r.GetHighQc().GetRound())
	_, err = r.Block(4)
	require.Error(t, err)

	addOn(t, r, 5, 3) // round 4 timed out for the others
	_, err = r.ProcessQc(timedCertOf(t, r, 5))
	require.NoError(t, err)
	_, err = r.ProcessQc(state.CommittedHead.CommitQc)
	require.NoError(t, err, "nothing new")
	addOn(t, r, 6, 5)
	_, err = r.ProcessQc(timedCertOf(t, r, 6))
	require.NoError(t, err)
	require.EqualValues(t, 5, r.CommittedRound())
}

func TestLowerCertificateReturnsDueShardCertificate(t *testing.T) {
	p := newLastCRPipeline(t)
	s, round := p.s, p.tip+10
	_, err := p.add(s, round, p.tip, p.timeout())
	require.NoError(t, err)
	_, err = p.add(s, round+1, round)
	require.NoError(t, err)
	_, err = p.add(s, round+2, round)
	require.NoError(t, err)
	high := pipelineCert(t, s, round+2)
	_, err = s.ProcessQc(high)
	require.NoError(t, err)
	commit := pipelineCert(t, s, round+1)
	certs, err := s.ProcessQc(commit)
	require.NoError(t, err)
	require.Equal(t, round, s.CommittedRound())
	require.Same(t, high, s.GetHighQc())
	require.Len(t, certs, 1)
	require.Equal(t, p.f.shard.PartitionID, certs[0].Partition)
	require.Equal(t, p.f.shard.ShardID, certs[0].Shard.Key())
	require.Equal(t, round, certs[0].UC.GetRootRoundNumber())
	require.Equal(t, mustBlock(t, s, round).ShardState.States[p.f.shard].LastCR, certs[0])
	certs, err = s.ProcessQc(commit)
	require.NoError(t, err)
	require.Empty(t, certs)
}

// A lower certificate commits only the very parent of its block, and only what removes no higher certificate's block. Otherwise nothing
// changes and nothing is asked for; the log has it once.
func TestLowerCertificateThatDoesNotCommit(t *testing.T) {
	for name, change := range map[string]func(*rctypes.QuorumCert){
		"another state": func(qc *rctypes.QuorumCert) { qc.LedgerCommitInfo.Hash = []byte{1} },
		"another epoch": func(qc *rctypes.QuorumCert) { qc.LedgerCommitInfo.Epoch++ },
		"another round": func(qc *rctypes.QuorumCert) { qc.LedgerCommitInfo.RootChainRoundNumber++ },
		"another time":  func(qc *rctypes.QuorumCert) { qc.LedgerCommitInfo.Timestamp++ },
		"no other":      nil, // the block of the highest certificate is beside the parent
	} {
		t.Run(name, func(t *testing.T) {
			s := profileStore(t)
			var out bytes.Buffer
			s.log = slog.New(slog.NewTextHandler(&out, nil))
			addOn(t, s, 2, 1)
			addOn(t, s, 3, 2)
			parent := uint64(2)
			if change == nil {
				parent = 1
			}
			addOn(t, s, 5, parent)
			_, err := s.ProcessQc(timedCertOf(t, s, 5))
			require.NoError(t, err)
			qc, high := timedCertOf(t, s, 3), s.GetHighQc()
			if change != nil {
				change(qc)
			}
			for range 3 {
				_, err = s.ProcessQc(qc)
				require.NoError(t, err)
			}
			require.EqualValues(t, 1, s.CommittedRound())
			require.Same(t, high, s.GetHighQc())
			b, err := s.Block(3)
			require.NoError(t, err)
			require.Nil(t, b.Qc)
			require.Equal(t, 1, strings.Count(out.String(), "does not commit it"))
		})
	}
}

// Rounds in between: the certificate of round 5, on round 3, commits nothing whatever its seal says.
func TestLowerCertificateOfAGapDoesNotCommit(t *testing.T) {
	s := profileStore(t)
	addOn(t, s, 2, 1)
	addOn(t, s, 3, 2)
	addOn(t, s, 5, 3)
	addOn(t, s, 7, 3)
	_, err := s.ProcessQc(timedCertOf(t, s, 7))
	require.NoError(t, err)
	qc := timedCertOf(t, s, 5)
	qc.LedgerCommitInfo = &types.UnicitySeal{Version: 1, NetworkID: 5, RootChainRoundNumber: 3, Epoch: 1, Timestamp: 1_003, Hash: mustBlock(t, s, 3).RootHash}
	_, err = s.ProcessQc(qc)
	require.NoError(t, err)
	require.EqualValues(t, 1, s.CommittedRound())
}
