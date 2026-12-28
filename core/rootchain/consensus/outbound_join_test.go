package consensus

import (
	"context"
	"testing"
	"time"

	libnet "github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/delivery"
	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/network"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

type outboundBundleSource struct{ *q3Replica }

func (s outboundBundleSource) Q3Bundle(ctx context.Context, epoch uint64) (q3active.Bundle, error) {
	b, ok, err := s.rt.StagedBundleAt(ctx, epoch)
	if !ok && err == nil {
		return b, q3delivery.ErrNotYetCommitted
	}
	return b, err
}

// The joiner has no dialable advertised endpoint. Use real TCP streams in both
// directions, including the activation download, without a router or a relay.
func TestOutboundOnlyRootJoinsLeadsAndRestarts(t *testing.T) {
	ctx := t.Context()
	obs := testobservability.Default(t)
	var public []*network.Peer
	var joiner *network.Peer
	open := func(r *q3Replica, outbound bool) *network.Peer {
		var announce []string
		if outbound {
			announce = []string{"/ip4/127.0.0.1/tcp/0"}
		}
		conf, err := network.NewPeerConfiguration("/ip4/127.0.0.1/tcp/0", announce, r.node.PeerConf.KeyPair, nil, nil)
		require.NoError(t, err)
		p, err := network.NewPeer(ctx, conf, obs.Logger(), nil)
		require.NoError(t, err)
		t.Cleanup(func() { _ = p.Close() })
		r.link, err = network.NewLibP2RootConsensusNetwork(p, transportCapacity, transportTimeout, obs)
		require.NoError(t, err)
		if outbound {
			r.switchFor = func(r *q3Replica) EpochSwitch {
				return &Q3EpochSwitch{
					Runtime: r.rt,
					Bundle: func(context.Context, uint64) (q3active.Bundle, error) {
						return q3active.Bundle{}, ErrNoQ3Evidence
					},
					Fetch: q3delivery.NewFetcher(p, obs.Logger()),
				}
			}
		} else {
			r.switchFor = ownSwitch
			server, err := q3delivery.NewServer(outboundBundleSource{r})
			require.NoError(t, err)
			server.Register(p)
		}
		return p
	}
	c := newQ3LiveWith(t, q3fixture.Options{Weights: []uint64{1, 1, 1, 1}}, func(i int, r *q3Replica) {
		r.noCheckpoint = i == joinerIndex
		p := open(r, r.noCheckpoint)
		if r.noCheckpoint {
			joiner = p
		} else {
			public = append(public, p)
		}
	})
	for _, r := range c.replicas {
		require.NoError(t, r.rt.Recover(ctx))
	}
	for _, p := range public {
		for _, other := range public {
			if other != p {
				p.Network().Peerstore().AddAddrs(other.ID(), other.MultiAddresses(), time.Hour)
			}
		}
	}
	connect := func() context.CancelFunc {
		var ids []peer.ID
		for _, p := range public {
			p.Network().Peerstore().AddAddrs(joiner.ID(), joiner.MultiAddresses(), time.Hour)
			dial, stop := context.WithTimeout(ctx, time.Second)
			err := p.DialDirect(dial, joiner.ID())
			stop()
			require.Error(t, err)
			joiner.Network().Peerstore().AddAddrs(p.ID(), p.MultiAddresses(), time.Hour)
			ids = append(ids, p.ID())
		}
		keepCtx, stop := context.WithCancel(ctx)
		t.Cleanup(stop)
		keeper := joiner.NewMemberProtector("root-committee")
		keeper.Set(keepCtx, ids)
		go keeper.Maintain(keepCtx, network.MaintainConfig{DialTimeout: time.Second})
		require.Eventually(t, func() bool { return len(keeper.Disconnected()) == 0 }, 5*time.Second, 10*time.Millisecond)
		for _, p := range public {
			for _, conn := range p.Network().ConnsToPeer(joiner.ID()) {
				require.Equal(t, libnet.DirInbound, conn.Stat().Direction)
			}
		}
		return stop
	}
	stopKeeper := connect()
	for i := range c.replicas {
		c.start(i)
	}
	awaitSuccessorCommit(t, c, time.Now(), 20*time.Second)
	check := func() {
		store := c.replicas[0].manager.blockStore()
		after := store.CommittedRound()
		led, voted := false, false
		require.Eventually(t, func() bool {
			state, err := store.GetState()
			if err != nil {
				return false
			}
			head := state.CommittedHead
			if head.Block.Round > after && head.Block.Author == joiner.ID().String() {
				led = true
			}
			qc := head.CommitQc
			if qc != nil && qc.GetRound() > after && qc.Signatures[joiner.ID().String()] != nil {
				voted = true
			}
			return led && voted && c.committedRound(joinerIndex) > after
		}, 25*time.Second, 30*time.Millisecond, "joiner voted in a commit QC, led a committed block and advanced its own head")
	}
	check()
	r := c.replicas[joinerIndex]
	stopKeeper()
	c.stop(joinerIndex)
	r.close()
	require.NoError(t, joiner.Close())
	joiner = open(r, true)
	connect()
	r.mustOpen(true)
	require.NoError(t, r.rt.Recover(ctx))
	c.start(joinerIndex)
	check()
}
