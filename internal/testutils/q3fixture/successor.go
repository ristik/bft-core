package q3fixture

import (
	"crypto"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/internal/testutils/identityfix"
	"github.com/unicitynetwork/bft-go-base/types"
)

// SuccessorCertificate is what the activated root committee (every member signing) certifies for the EVM shard in its activated configuration: the
// record ir, sealed in the given root round, with the authorization of the shard round after ir's. The leader is the one of the assignment's
// order, which starts with the round after the last one the retired assignment was authorized for.
func (f *Fixture) SuccessorCertificate(t *testing.T, sealRound uint64, ir types.InputRecord) *certification.CertificationResponse {
	t.Helper()
	entry := f.History.Tip()
	require.GreaterOrEqual(t, sealRound, entry.Start())
	conf, err := epochtrust.Activate(f.Successor, entry.Start())
	require.NoError(t, err)
	shard, err := storage.NewShardInfo(conf, crypto.SHA256, f.Identities)
	require.NoError(t, err)
	shard.AssignmentStart = f.Snapshot.ShardInfo[0].IRTR.Round + 1
	require.GreaterOrEqual(t, ir.RoundNumber, shard.AssignmentStart, "a record of the successor assignment")
	shard.IR, shard.RootHash, shard.TR.Round = &ir, ir.Hash, ir.RoundNumber+1
	shard.TR.Leader = identityfix.OrderLeader(conf, f.Identities, shard.AssignmentStart, shard.TR.Round)
	key := types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}
	states := storage.ShardStates{States: map[types.PartitionShardID]*storage.ShardInfo{key: shard}, Changed: storage.ShardSet{key: {}}}
	tree, _, err := states.UnicityTree(crypto.SHA256)
	require.NoError(t, err)
	cfg, err := f.History.Signing(entry.Epoch())
	require.NoError(t, err)
	committee := *f
	committee.OldNodes = f.NewNodes
	qc := committee.certify(t, cfg, entry.Epoch(), sealRound+1, len(f.NewNodes), f.Snapshot.Block.Timestamp+sealRound-f.CommitSealRound, tree.RootHash())
	block := &storage.ExecutedBlock{HashAlgo: crypto.SHA256, RootHash: tree.RootHash(), ShardState: states}
	crs, err := block.GenerateCertificates(qc, states.Changed, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.Len(t, crs, 1)
	require.NoError(t, crs[0].UC.Verify(entry.Projection(), crypto.SHA256, conf.PartitionID, conf.ShardID, shard.ShardConfHash))
	return crs[0]
}
