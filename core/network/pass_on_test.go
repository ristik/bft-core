package network

import (
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// Link reports and votes to pass on arrive whole, with their sender, from known roots only.
func TestPassOnMessages(t *testing.T) {
	f := newProposalIngressFixture(t)
	f.in.SetRootConsensusGate(f.gate)
	f.in.TrackOrigins()
	p, out := f.sender(t, true, false)
	require.False(t, out.ConnectedTo(f.recv.ID()))
	vote := &abdrc.VoteMsg{VoteInfo: &drctypes.RoundInfo{Version: 1, RoundNumber: 7, Epoch: 2}, LedgerCommitInfo: &types.UnicitySeal{Version: 1}, Author: p.ID().String(), Signature: []byte{1, 2}}
	for _, msg := range []any{&abdrc.LinkReportMsg{Epoch: 2, Missing: []byte{5}}, &abdrc.PassOnVoteMsg{To: p.ID(), Vote: vote}} {
		require.NoError(t, out.Send(t.Context(), msg, f.recv.ID()))
		select {
		case got := <-f.in.ReceivedChannel():
			require.Equal(t, msg, got)
			from, _, ok := f.in.TakeOrigin(got)
			require.True(t, ok)
			require.Equal(t, p.ID(), from)
		case <-time.After(30 * time.Second):
			t.Fatalf("%T was not delivered", msg)
		}
	}
	require.True(t, out.ConnectedTo(f.recv.ID()))
	require.False(t, out.ConnectedTo(peer.ID("nobody")))

	_, stranger := f.sender(t, false, false)
	require.NoError(t, stranger.Send(t.Context(), &abdrc.LinkReportMsg{Epoch: 2}, f.recv.ID()))
	expectNone(t, f.in.ReceivedChannel(), time.Second, "a report of an unknown root")
}
