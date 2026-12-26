package abdrc_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/messagecases"
)

// A message with every part passes; the same message with one part missing or one identifier oversized is refused, built in memory and
// as a receiver decodes it.
func TestCheckStructure(t *testing.T) {
	for _, c := range slices.Concat(messagecases.RootConsensus(), messagecases.RootPartition(), messagecases.Shard()) {
		t.Run(c.Name, func(t *testing.T) {
			require.NoError(t, network.CheckStructure(c.Complete))
			received, err := messagecases.OverTheWire(c.Complete)
			require.NoError(t, err)
			require.NoError(t, network.CheckStructure(received))
			require.NotEmpty(t, c.Malformed)
			for _, m := range c.Malformed {
				require.ErrorIs(t, network.CheckStructure(m.Msg), rctypes.ErrStructure, m.Why)
				received, err := messagecases.OverTheWire(m.Msg)
				require.NoError(t, err, m.Why)
				require.ErrorIs(t, network.CheckStructure(received), rctypes.ErrStructure, "received %s", m.Why)
			}
		})
	}
}

// The parts that some valid messages do not have are not required: a vote and a timeout on an epoch anchor carry no high QC, a round
// entered by a QC carries no timeout certificate, the genesis block and a block on an anchor carry no QC.
func TestCheckStructureLeavesOptionalPartsAlone(t *testing.T) {
	for _, c := range messagecases.RootConsensus() {
		switch m := c.Complete.(type) {
		case *abdrc.ProposalMsg:
			m.Block.Qc, m.LastRoundTc = nil, nil
			m.Block.Payload.Requests = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.VoteMsg:
			m.HighQc = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.TimeoutMsg:
			m.Timeout.HighQc, m.LastTC = nil, nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.IrChangeReqMsg:
			m.IrChangeReq.Requests = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.StateMsg:
			m.Pending, m.CommittedHead.Qc, m.CommittedHead.CommitQc, m.CommittedHead.ShardInfo = nil, nil, nil, nil
			m.CommittedHead.Block.Payload = nil
			require.NoError(t, m.CheckStructure())
		case *abdrc.CommitCertMsg:
			m.CommitQc = nil
			require.NoError(t, m.CheckStructure())
		}
	}
}

// A nil message of every type is refused, and a value that has no structure check passes.
func TestCheckStructureOfNilMessages(t *testing.T) {
	for _, m := range []any{(*abdrc.ProposalMsg)(nil), (*abdrc.VoteMsg)(nil), (*abdrc.TimeoutMsg)(nil), (*abdrc.IrChangeReqMsg)(nil), (*abdrc.StateRequestMsg)(nil),
		(*abdrc.CommitCertRequestMsg)(nil), (*abdrc.CommitCertMsg)(nil), (*abdrc.LinkReportMsg)(nil), (*abdrc.PassOnVoteMsg)(nil),
		(*abdrc.StateMsg)(nil), (*abdrc.HandoffApprovalMsg)(nil), (*abdrc.HandoffAbortApprovalMsg)(nil), (*abdrc.PosControlSubmissionMsg)(nil)} {
		require.ErrorIs(t, network.CheckStructure(m), rctypes.ErrStructure, "%T", m)
	}
	for _, m := range []any{&abdrc.StateRequestMsg{}, &abdrc.CommitCertRequestMsg{}, &abdrc.LinkReportMsg{}, &abdrc.HandoffApprovalMsg{}, &abdrc.HandoffAbortApprovalMsg{}, &abdrc.PosControlSubmissionMsg{}} {
		require.NoError(t, network.CheckStructure(m), "%T", m)
	}
	require.NoError(t, network.CheckStructure("not a message"))
	require.NoError(t, network.CheckStructure(nil))
}

// The last response of a shard in a recovered state is judged for its size before its certificate is compared with the shard it is filed under.
func TestLastResponseWithAnOversizedShard(t *testing.T) {
	long := messagecases.ShardOfBits(certification.MaxShardIDBits + 1)
	si := &abdrc.ShardInfo{Partition: 1, UC: &types.UnicityCertificate{Version: 1, ShardTreeCertificate: types.ShardTreeCertificate{Version: 1, Shard: long}}}
	require.ErrorIs(t, si.LastResponseIsValid(), rctypes.ErrStructure)
	si = &abdrc.ShardInfo{Partition: 1, Shard: long, UC: &types.UnicityCertificate{Version: 1}}
	require.ErrorIs(t, si.LastResponseIsValid(), rctypes.ErrStructure)
}
