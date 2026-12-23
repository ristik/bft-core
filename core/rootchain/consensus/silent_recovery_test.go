package consensus

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
	"github.com/unicitynetwork/bft-core/internal/testutils/observability"
)

type offlineTimeoutNet struct{ RootNet }

func (offlineTimeoutNet) Send(context.Context, any, ...peer.ID) error {
	return context.DeadlineExceeded
}

func TestSilentRecoveryTimeoutAmplification(t *testing.T) {
	ctx := t.Context()
	net := testnetwork.NewRootMockNetwork()
	cm, _, _ := initConsensusManager(t, net)
	pm := cm.pacemaker
	pm.minRoundLen, pm.maxRoundLen = 5*time.Second, 10*time.Second
	defer pm.Stop()
	high := cm.blockStore().GetHighQc()
	pm.Reset(ctx, high.GetRound(), nil, nil)
	amplify := func() {
		t.Helper()
		tc, err := pm.RegisterTimeoutVote(ctx, NewDummyTimeoutVote(high, pm.GetCurrentRound(), "heavy"), skewed())
		require.NoError(t, err)
		require.Nil(t, tc)
		require.EqualValues(t, pmsRoundTimeout, pm.status.Load())
	}
	cm.sendTimeoutVote(ctx, "silent_recovery_owner")
	sent := net.SentMessages(network.ProtocolRootTimeout)
	require.Len(t, sent, 1)
	first := sent[0].Message.(*abdrc.TimeoutMsg)
	amplify()
	require.Empty(t, pm.StatusEvents(), "no echo after the early broadcast")

	// A clock tick must still resend a lost message, with the same signature.
	pm.setState(ctx, pmsRoundTimeout)
	require.Len(t, pm.StatusEvents(), 1)
	cm.handlePacemakerEvent(ctx, <-pm.StatusEvents())
	sent = net.SentMessages(network.ProtocolRootTimeout)
	require.Len(t, sent, 2)
	require.Equal(t, first.Signature, sent[1].Message.(*abdrc.TimeoutMsg).Signature)

	// A recorded timeout may never have left the node before restart.
	pm.Reset(ctx, high.GetRound(), nil, first)
	cm.net = offlineTimeoutNet{net}
	cm.sendTimeoutVote(ctx, "silent_recovery_owner")
	cm.net = net
	amplify()
	require.Len(t, pm.StatusEvents(), 1)
	cm.handlePacemakerEvent(ctx, <-pm.StatusEvents())
	require.Len(t, net.SentMessages(network.ProtocolRootTimeout), 3)
}

func TestSilentRecoveryTiming(t *testing.T) {
	ctx := t.Context()
	pm, err := NewPacemaker(450*time.Millisecond, 10*time.Second, observability.Default(t))
	require.NoError(t, err)
	defer pm.Stop()
	pm.Reset(ctx, 5, nil, nil)
	q := NewDummyQuorum(11, 5)
	// A minority cannot cause a jump. Normal votes still reach quorum.
	high, err := newQuorumCertificate(t, NewDummyVoteInfo(5, []byte{0, 1, 2, 3}), nil)
	require.NoError(t, err)
	for i := range 5 {
		tc, err := pm.RegisterTimeoutVote(ctx, NewDummyTimeoutVote(high, 6, fmt.Sprintf("early%d", i)), q)
		require.NoError(t, err)
		require.Nil(t, tc)
	}
	require.NotEqual(t, uint32(pmsRoundTimeout), pm.status.Load())
	for i := range 11 {
		_, _, err := pm.RegisterVote(NewDummyVote(t, fmt.Sprintf("root%d", i), 6, []byte{2, 2, 2, 2}), q)
		require.NoError(t, err)
	}
	first := pm.RoundQC()
	require.NotNil(t, first)
	require.Len(t, first.Signatures, 11)
	// The collector includes a matching vote received after quorum but before
	// maturity, without mutating the snapshot already returned.
	qc, mature, err := pm.RegisterVote(NewDummyVote(t, "distant", 6, []byte{2, 2, 2, 2}), q)
	require.NoError(t, err)
	require.False(t, mature)
	require.Len(t, first.Signatures, 11)
	require.Contains(t, qc.Signatures, "distant")
	require.Contains(t, pm.RoundQC().Signatures, "distant")
}
