package consensus

import (
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
)

// linkedConn is a root network that knows its connections, as the libp2p one does.
type linkedConn struct {
	*skewedConn
	up func(peer.ID) bool
}

func (c *linkedConn) ConnectedTo(id peer.ID) bool { return c.up(id) }

// linkCase is a cluster of real managers with 80 ms between them. From the cut on, the messages of the named pairs are lost.
type linkCase struct {
	name     string
	members  int
	cut      []string // "m1-m2"
	down     string   // stopped at the cut
	halfDead bool     // the network goes on calling the pairs connected
	keeps    string   // passes nothing on
	claims   string   // says that it hears nobody
}

type linkRun struct {
	mu      sync.Mutex
	copies  map[string]int // "round from the author's name to the receiver" -> proposals passed on
	longest time.Duration  // without a commit, after the cut
	recent  int            // commits in the last minute
	last    map[string]uint64
}

func runLinkCase(t *testing.T, k linkCase) *linkRun {
	const delay = 80 * time.Millisecond
	time.Sleep(time.Unix(int64(types.GenesisTime)+60, 0).Sub(time.Now())) // the test clock starts before the protocol's genesis
	names := make([]string, k.members)
	for i := range names {
		names[i] = fmt.Sprintf("m%d", i)
	}
	var c *q4bLive
	var cut bool // set between two sleeps of the bubble, under run.mu
	run := &linkRun{copies: map[string]int{}, last: map[string]uint64{}}
	nameOf := map[peer.ID]string{}
	dead := func(from, to peer.ID) bool {
		run.mu.Lock()
		defer run.mu.Unlock()
		a, b := nameOf[from], nameOf[to]
		return cut && (slices.Contains(k.cut, a+"-"+b) || slices.Contains(k.cut, b+"-"+a))
	}
	c = newEqualLiveRate(t, NewConsensusParams().LocalTimeout, 900*time.Millisecond, q3fixture.Options{}, func(c *q4bLive) {
		c.link = func(_ int, r *q3Replica) RootNet {
			return &linkedConn{skewedConn: c.net.connect(r.id()), up: func(to peer.ID) bool {
				_, off := c.offline.Load(to)
				return !off && (k.halfDead || !dead(r.id(), to))
			}}
		}
	}, names...)
	for _, n := range c.nodes {
		nameOf[n.r.id()] = n.name
	}
	offline := c.net.getFilter()
	delivery := &skewedNet{boxes: maps.Clone(c.net.boxes)}
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == to || offline(from, to, msg) {
			return from != to
		}
		if dead(from, to) {
			return true
		}
		out := reflect.New(reflect.TypeOf(msg).Elem()).Interface() // over the wire: every receiver has its own object
		raw, err := types.Cbor.Marshal(msg)
		require.NoError(t, err)
		require.NoError(t, types.Cbor.Unmarshal(raw, out))
		author := from.String()
		switch m := out.(type) {
		case *abdrc.ProposalMsg:
			author = m.Block.Author
			if author != from.String() {
				run.mu.Lock()
				run.copies[fmt.Sprintf("round %d to %s", m.Block.Round, nameOf[to])]++
				run.mu.Unlock()
			}
		case *abdrc.VoteMsg:
			author = m.Author
		case *abdrc.TimeoutMsg:
			author = m.Author
		case *abdrc.PassOnVoteMsg:
			author = ""
		case *abdrc.LinkReportMsg:
			if nameOf[from] == k.claims {
				for i := range m.Missing {
					m.Missing[i] = 0xff
				}
			}
		}
		if nameOf[from] == k.keeps && author != from.String() {
			return true
		}
		time.AfterFunc(delay, func() {
			if !offline(from, to, out) {
				_, _ = delivery.deliver(from, to, out)
			}
		})
		return true
	})
	c.start(names...)
	defer c.stopAll()
	time.Sleep(30 * time.Second)
	run.mu.Lock()
	cut = true
	run.mu.Unlock()
	if k.down != "" {
		c.stop(k.down)
	}
	mark := c.mark()
	time.Sleep(3 * time.Minute)
	end, prev := time.Now(), mark.At
	for _, at := range append(c.commitsSince(0, mark), q4Commit{At: end}) {
		run.longest = max(run.longest, at.At.Sub(prev))
		prev = at.At
		if at.Round != 0 && end.Sub(at.At) <= time.Minute {
			run.recent++
		}
	}
	live := c.except(k.down)
	for _, n := range live {
		run.last[n] = c.committedRound(n)
	}
	c.requireChainsAgree(live...)
	return run
}

// Without passing messages on, the first case commits nothing for hours: all three live members must vote, and two of them do not hear each
// other (#1828).
func TestMissingLinks(t *testing.T) {
	only := []string{"m1-m2", "m1-m3", "m1-m4"} // m1 is left with its connection to m0
	for _, k := range []linkCase{
		{name: "one of four down", members: 4, cut: []string{"m1-m2"}, down: "m3"},
		{name: "one of five down", members: 5, cut: []string{"m1-m2"}, down: "m4"},
		{name: "connected but silent", members: 4, cut: []string{"m1-m2"}, down: "m3", halfDead: true},
		{name: "one connection left, one down", members: 5, cut: only[:2], down: "m4"},
		{name: "one connection left", members: 5, cut: only},
		{name: "a member keeps messages to itself", members: 5, cut: []string{"m1-m2"}, keeps: "m0"},
	} {
		t.Run(k.name, func(t *testing.T) {
			t.Parallel()
			q4Slot(t)
			synctest.Test(t, func(t *testing.T) {
				run := runLinkCase(t, k)
				t.Logf("longest time without a commit %s, %d commits in the last minute, %v", run.longest, run.recent, run.last)
				require.Less(t, run.longest, time.Minute)
				require.Greater(t, run.recent, 80, "a round takes about half a second")
				require.LessOrEqual(t, slices.Max(slices.Collect(maps.Values(run.last)))-slices.Min(slices.Collect(maps.Values(run.last))), uint64(5))
			})
		})
	}
}

// A member that claims to hear nobody gets a few more copies itself. Nobody else does, and the others go on undisturbed.
func TestFalseLinkReport(t *testing.T) {
	q4Slot(t)
	synctest.Test(t, func(t *testing.T) {
		run := runLinkCase(t, linkCase{members: 5, claims: "m1"})
		require.Less(t, run.longest, 2*time.Second)
		require.NotEmpty(t, run.copies)
		for to, n := range run.copies {
			require.True(t, strings.HasSuffix(to, " m1"), to)
			require.LessOrEqual(t, n, passOnCopies, to)
		}
	})
}

type allConnected struct{}

func (allConnected) ConnectedTo(peer.ID) bool { return true }

// What a member may have passed on: its own proposal as the leader, once a round, and its own vote, once a round.
func TestPassOnLimits(t *testing.T) {
	ctx := t.Context()
	c := newQ3Cluster(t, q3fixture.Options{Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	a := c.activateAll()
	c.firstProposal(a.Slot)
	leader := mustPeer(t, c.proposal.Block.Author)
	var others []*q3Replica
	for _, r := range c.replicas {
		if r.id() != leader {
			others = append(others, r)
		}
	}
	between, deaf, third := others[0], others[1], others[2]
	cm, now := between.manager, time.Now()
	from := func(id peer.ID) messageOrigin { return messageOrigin{from: id, known: true} }
	sent := func(protocol string) int { return len(between.net.SentMessages(protocol)) }
	reset := func() {
		cm.links = &links{net: allConnected{}}
		require.True(t, cm.links.refresh(cm.trustBase.Load(), cm.id, now))
		bit := slices.Index(cm.links.members, leader)
		cm.refreshProposers()
		between.net.ResetSentMessages(network.ProtocolRootProposal)
		between.net.ResetSentMessages(network.ProtocolRootVote)
		require.True(t, cm.passOn(ctx, &abdrc.LinkReportMsg{Epoch: a.Epoch, Missing: []byte{1 << bit}}, from(deaf.id()), now))
		require.True(t, cm.passOn(ctx, &abdrc.LinkReportMsg{Epoch: a.Epoch, Missing: []byte{0}}, from(third.id()), now))
	}

	reset()
	require.False(t, cm.passOn(ctx, c.proposal, from(leader), now), "and handled here as before")
	require.False(t, cm.passOn(ctx, c.proposal, from(leader), now))
	require.Equal(t, 1, sent(network.ProtocolRootProposal), "once a round")
	require.Equal(t, deaf.id(), between.net.SentMessages(network.ProtocolRootProposal)[0].ID)

	reset()
	require.False(t, cm.passOn(ctx, c.proposal, from(third.id()), now), "the first copy over another member is handled")
	require.True(t, cm.passOn(ctx, c.proposal, from(deaf.id()), now), "a further one is not")
	changed := *c.proposal
	block := *c.proposal.Block
	block.Round++
	changed.Block = &block
	require.False(t, cm.passOn(ctx, &changed, from(third.id()), now))
	require.False(t, cm.passOn(ctx, c.proposal, from(deaf.id()), now), "a changed copy does not keep the true one out")
	require.Zero(t, sent(network.ProtocolRootProposal), "one hop only")

	reset()
	cm.proposers.Store(&proposerSet{round: 1, ids: [2]peer.ID{third.id(), third.id()}})
	cm.passOn(ctx, c.proposal, from(leader), now)
	require.Zero(t, sent(network.ProtocolRootProposal), "not the leader")

	reset()
	cm.passOn(ctx, c.proposal, from(leader), now.Add(linkSilence+time.Second))
	require.Zero(t, sent(network.ProtocolRootProposal), "an old report does not count")
	cm.passOn(ctx, c.proposal, messageOrigin{}, now)
	require.Zero(t, sent(network.ProtocolRootProposal), "nor does an unknown sender")

	vote := c.voteOf(third)
	reset()
	require.True(t, cm.passOn(ctx, &abdrc.PassOnVoteMsg{To: deaf.id(), Vote: vote}, from(leader), now))
	require.True(t, cm.passOn(ctx, &abdrc.PassOnVoteMsg{To: cm.id, Vote: vote}, from(third.id()), now))
	require.True(t, cm.passOn(ctx, &abdrc.PassOnVoteMsg{To: "nobody", Vote: vote}, from(third.id()), now))
	require.True(t, cm.passOn(ctx, &abdrc.PassOnVoteMsg{To: deaf.id()}, from(third.id()), now))
	require.Zero(t, sent(network.ProtocolRootVote), "only a member's own vote, to another member")
	require.True(t, cm.passOn(ctx, &abdrc.PassOnVoteMsg{To: deaf.id(), Vote: vote}, from(third.id()), now))
	require.True(t, cm.passOn(ctx, &abdrc.PassOnVoteMsg{To: leader, Vote: vote}, from(third.id()), now))
	require.Equal(t, 1, sent(network.ProtocolRootVote), "once a round")

	// malformed reports are ignored
	reset()
	cm.passOn(ctx, &abdrc.LinkReportMsg{Epoch: a.Epoch, Missing: nil}, from(deaf.id()), now)
	cm.passOn(ctx, &abdrc.LinkReportMsg{Epoch: a.Epoch + 1, Missing: []byte{0}}, from(deaf.id()), now)
	require.NotZero(t, cm.links.reports[deaf.id()].missing[0])
}
