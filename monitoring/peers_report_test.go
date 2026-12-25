package monitoring

import (
	"context"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	mocknet "github.com/libp2p/go-libp2p/p2p/net/mock"
	"github.com/stretchr/testify/require"
)

// Report names the expected peers without a connection, keeps since when, tries to connect them when asked, and forgets a peer that is
// connected or no longer expected (#1828).
func TestPeersReportNamesMissingPeersAndSinceWhen(t *testing.T) {
	mn, err := mocknet.FullMeshLinked(3)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, mn.Close()) })
	hosts := mn.Hosts()
	self, up, down := hosts[0], hosts[1], hosts[2]
	require.NoError(t, mn.UnlinkPeers(self.ID(), down.ID()))
	expected := []peer.ID{self.ID(), up.ID(), down.ID()}
	p := RegisterPeers(New(nil), nil, self.Network(), self.ID(), PeerSet{Network: "root", Expected: func() []peer.ID { return expected }})

	first := p.Report(context.Background(), nil)
	require.Len(t, first, 1)
	require.Equal(t, 2, first[0].Expected)
	require.Zero(t, first[0].Connected)
	require.Len(t, first[0].Missing, 2)

	dial := func(ctx context.Context, id peer.ID) error {
		_, err := self.Network().DialPeer(ctx, id)
		return err
	}
	second := p.Report(context.Background(), dial)[0]
	require.Equal(t, 1, second.Connected)
	require.Len(t, second.Missing, 1)
	require.Equal(t, down.ID().String(), second.Missing[0].PeerID)
	for _, m := range first[0].Missing {
		if m.PeerID == down.ID().String() {
			require.Equal(t, m.Since, second.Missing[0].Since, "since the first time it was seen missing")
		}
	}

	expected = []peer.ID{self.ID(), up.ID()} // the member left the committee
	require.Empty(t, p.Report(context.Background(), dial)[0].Missing)
}
