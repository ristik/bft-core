package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"log/slog"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
)

// Two members without a working connection still get each other's proposals, votes and timeout votes, one hop over a member that hears both
// (#1828). Only delivery changes. The receiver checks a message that was passed on exactly like a direct one, by its author's signature.
//
// Every member tells the others whose messages do not reach it: there is no connection, or nothing came over it for linkSilence. That is a
// claim about itself only. A false one brings its author more copies and nobody else. Proposals and timeout votes reach the members in
// between anyway, and they pass them on. A vote goes to one receiver only, so its author asks them to. Of the members that hear both sides
// passOnCopies do it for a message, others every round: one that keeps the message to itself does not decide alone.
const (
	passOnCopies       = 3
	linkCheckInterval  = time.Second
	linkReportInterval = 5 * time.Second
	linkSilence        = 12 * time.Second // two reports lost; also how long a report counts
	timeoutPassOnEvery = time.Second      // a repeated timeout vote of one member
)

// connections is implemented by a root network that knows its connections (network.LibP2PNetwork).
type connections interface {
	ConnectedTo(id peer.ID) bool
}

type linkReport struct {
	missing []byte
	at      time.Time
}

// passedOn is what this root last passed on for one author: at most one proposal and one vote a round, and a timeout vote a second.
type passedOn struct {
	proposal, vote, timeout uint64
	timeoutAt               time.Time
}

// copyOf names the proposal or the vote of a member.
type copyOf struct {
	author int
	vote   bool
}

// links is owned by the manager loop.
type links struct {
	net     connections
	epoch   uint64
	members []peer.ID // the installed committee in the order of the node IDs
	self    int       // this root's place in it, -1 when it is no member
	since   time.Time
	heard   map[peer.ID]time.Time // the last message straight from a member
	reports map[peer.ID]linkReport
	passed  map[peer.ID]*passedOn
	index   map[string]int      // the members' places by node ID
	copies  map[copyOf][32]byte // the last proposal and vote of a member that came over another one
	sent    []byte
	sentAt  time.Time
}

func (x *ConsensusManager) linkTicker() (<-chan time.Time, func()) {
	net, ok := x.net.(connections)
	if !ok || x.origins == nil { // without authenticated senders nothing is passed on
		return nil, func() {}
	}
	x.links = &links{net: net}
	t := time.NewTicker(linkCheckInterval)
	return t.C, t.Stop
}

// refresh follows the installed committee. It reports whether this root is a member of it.
func (l *links) refresh(tb *types.RootTrustBaseV1, self peer.ID, now time.Time) bool {
	if l == nil || tb == nil {
		return false
	}
	if l.members != nil && l.epoch == tb.Epoch {
		return l.self >= 0
	}
	nodes := make([]string, 0, len(tb.RootNodes))
	for _, n := range tb.RootNodes {
		if n != nil {
			nodes = append(nodes, n.NodeID)
		}
	}
	slices.Sort(nodes)
	members, index := make([]peer.ID, len(nodes)), make(map[string]int, len(nodes))
	for i, n := range nodes {
		id, err := peer.Decode(n)
		if err != nil {
			return false
		}
		members[i], index[n] = id, i
	}
	*l = links{net: l.net, epoch: tb.Epoch, members: members, self: slices.Index(members, self), since: now, heard: map[peer.ID]time.Time{},
		reports: map[peer.ID]linkReport{}, passed: map[peer.ID]*passedOn{}, index: index, copies: map[copyOf][32]byte{}}
	return l.self >= 0
}

// hears reports whether messages of the member arrive here: connected, and not silent. A new committee has its first linkSilence to speak.
func (l *links) hears(id peer.ID, now time.Time) bool {
	last := l.heard[id]
	if last.Before(l.since) {
		last = l.since
	}
	return l.net.ConnectedTo(id) && now.Sub(last) <= linkSilence
}

// claims is what member a's fresh report says about hearing member b; known is false without one.
func (l *links) claims(a, b int, now time.Time) (hears, known bool) {
	r, ok := l.reports[l.members[a]]
	if !ok || now.Sub(r.at) > linkSilence {
		return false, false
	}
	return r.missing[b/8]&(1<<(b%8)) == 0, true
}

// between names the members that pass a message of this round on from one member to another: the first ones that hear both and that the receiver
// hears, by its own report if there is one.
func (l *links) between(from, to int, round uint64, now time.Time) (out []int) {
	hears := func(m, other int) bool {
		if m == l.self {
			return l.hears(l.members[other], now)
		}
		h, _ := l.claims(m, other, now)
		return h
	}
	n := len(l.members)
	first := int((round + uint64(to)) % uint64(n)) // #nosec G115 below the committee's size
	for i := range n {
		m := (first + i) % n
		if back, known := l.claims(to, m, now); m == from || m == to || !hears(m, from) || !hears(m, to) || known && !back {
			continue
		}
		if out = append(out, m); len(out) == passOnCopies {
			break
		}
	}
	return out
}

// checkLinks sends this root's report when what it hears changes, and regularly. The reports are also what a member with nothing else to say
// is heard by.
func (x *ConsensusManager) checkLinks(ctx context.Context, now time.Time) {
	l := x.links
	if !l.refresh(x.trustBase.Load(), x.id, now) {
		x.unheard.Set(0)
		return
	}
	missing := make([]byte, (len(l.members)+7)/8)
	var connected []peer.ID
	for i, id := range l.members {
		if i == l.self {
			continue
		}
		if l.net.ConnectedTo(id) {
			connected = append(connected, id)
		}
		if !l.hears(id, now) {
			missing[i/8] |= 1 << (i % 8)
		}
	}
	if changed := !bytes.Equal(missing, l.sent); changed {
		var names []string
		for i, id := range l.members {
			if missing[i/8]&(1<<(i%8)) != 0 {
				names = append(names, id.String())
			}
		}
		x.unheard.Set(float64(len(names)))
		level := slog.LevelInfo
		if len(names) > 0 {
			level = slog.LevelWarn
		}
		x.log.LogAttrs(ctx, level, "root members whose messages do not arrive here directly", slog.Int("count", len(names)), slog.Any("members", names))
	} else if now.Sub(l.sentAt) < linkReportInterval {
		return
	}
	l.sent, l.sentAt = missing, now
	x.sendOn(ctx, &abdrc.LinkReportMsg{Epoch: l.epoch, Missing: missing}, connected...)
}

// passOn sees every received message before it is handled and passes on what other members lack. It reports whether the message is done
// with: a report, a vote to pass on, or a further copy of a proposal or vote that already came over another member.
func (x *ConsensusManager) passOn(ctx context.Context, msg any, origin messageOrigin, now time.Time) (done bool) {
	switch msg.(type) {
	case *abdrc.LinkReportMsg, *abdrc.PassOnVoteMsg:
		done = true
	}
	l := x.links
	if !origin.known || !l.refresh(x.trustBase.Load(), x.id, now) {
		return done
	}
	from := slices.Index(l.members, origin.from)
	if from < 0 || from == l.self {
		return done
	}
	l.heard[origin.from] = now
	sender := origin.from.String()
	switch m := msg.(type) {
	case *abdrc.LinkReportMsg:
		if m.Epoch == l.epoch && len(m.Missing) == (len(l.members)+7)/8 {
			l.reports[origin.from] = linkReport{missing: m.Missing, at: now}
		}
	case *abdrc.PassOnVoteMsg:
		v, to := m.Vote, slices.Index(l.members, m.To)
		if v == nil || v.VoteInfo == nil || v.Author != sender || to < 0 || to == from || to == l.self {
			return done
		}
		round, p := v.VoteInfo.RoundNumber, l.passedFor(origin.from)
		hears, known := l.claims(to, from, now)
		if known && !hears && round > p.vote && x.passable(v.VoteInfo.Epoch, round) && slices.Contains(l.between(from, to, round, now), l.self) {
			p.vote = round
			x.sendOn(ctx, v, m.To)
		}
	case *abdrc.ProposalMsg:
		if m.Block == nil {
			return false
		}
		if m.Block.Author != sender {
			return l.repeated(m.Block.Author, false, m)
		}
		// only the leader's: nobody else can have a proposal passed on
		if p := l.passedFor(origin.from); m.Block.Round > p.proposal && x.passable(m.Block.Epoch, m.Block.Round) && x.EligibleProposer(origin.from) {
			p.proposal = m.Block.Round
			x.passToDeaf(ctx, m, from, m.Block.Round, now)
		}
	case *abdrc.VoteMsg:
		if m.Author != sender {
			return l.repeated(m.Author, true, m)
		}
	case *abdrc.TimeoutMsg:
		if m.Timeout == nil || m.Author != sender || !x.passable(m.Timeout.Epoch, m.Timeout.Round) {
			return false
		}
		if p := l.passedFor(origin.from); m.Timeout.Round > p.timeout || m.Timeout.Round == p.timeout && now.Sub(p.timeoutAt) >= timeoutPassOnEvery {
			p.timeout, p.timeoutAt = m.Timeout.Round, now
			x.passToDeaf(ctx, m, from, m.Timeout.Round, now)
		}
	}
	return done
}

// passable bounds what is passed on to the rounds next to this root's own.
func (x *ConsensusManager) passable(epoch, round uint64) bool {
	current := x.pacemaker.GetCurrentRound()
	return epoch == x.links.epoch && round <= current+1 && round+1 >= current
}

func (l *links) passedFor(id peer.ID) *passedOn {
	p := l.passed[id]
	if p == nil {
		p = &passedOn{}
		l.passed[id] = p
	}
	return p
}

// repeated drops a further copy of a message that already came over another member. The copies are compared whole: the one that passes a
// message on is not trusted, and a true signature under changed content must not keep the true message out. Nothing is kept for an author that
// is no member.
func (l *links) repeated(author string, vote bool, msg any) bool {
	i, member := l.index[author]
	if !member {
		return false
	}
	key := copyOf{author: i, vote: vote}
	raw, err := types.Cbor.Marshal(msg)
	if err != nil {
		return false
	}
	digest := sha256.Sum256(raw)
	if l.copies[key] == digest {
		return true
	}
	l.copies[key] = digest
	return false
}

// passToDeaf passes the message of a member on to those that say they do not hear it.
func (x *ConsensusManager) passToDeaf(ctx context.Context, msg any, from int, round uint64, now time.Time) {
	l := x.links
	var to []peer.ID
	for i, id := range l.members {
		if i == from || i == l.self {
			continue
		}
		if hears, known := l.claims(i, from, now); known && !hears && slices.Contains(l.between(from, i, round, now), l.self) {
			to = append(to, id)
		}
	}
	x.sendOn(ctx, msg, to...)
}

func (x *ConsensusManager) sendOn(ctx context.Context, msg any, to ...peer.ID) {
	if len(to) == 0 {
		return
	}
	if err := x.net.Send(ctx, msg, to...); err != nil {
		x.log.DebugContext(ctx, "passing a message on", logger.Error(err))
	}
}

// sendVote sends the vote to its collector, and to members that pass it on when the collector is not heard or says it does not hear this root.
func (x *ConsensusManager) sendVote(ctx context.Context, vote *abdrc.VoteMsg, collector peer.ID) error {
	now := time.Now()
	if l := x.links; collector != x.id && l.refresh(x.trustBase.Load(), x.id, now) {
		if to := slices.Index(l.members, collector); to >= 0 {
			hears, known := l.claims(to, l.self, now)
			if !l.hears(collector, now) || known && !hears {
				for _, m := range l.between(l.self, to, vote.VoteInfo.RoundNumber, now) {
					x.sendOn(ctx, &abdrc.PassOnVoteMsg{To: collector, Vote: vote}, l.members[m])
				}
			}
		}
	}
	return x.net.Send(ctx, vote, collector)
}
