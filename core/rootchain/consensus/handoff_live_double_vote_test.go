package consensus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// liveDoubleVote is one round in which the byzantine root sent two conflicting signed votes.
type liveDoubleVote struct {
	round    uint64
	leader   peer.ID
	a, b     *abdrc.VoteMsg
	toA, toB []peer.ID
	bFirst   bool // the next leader received B before A
}

// byzantineVoteNet is the root network of a byzantine root, a test-only wrapper around the root's own link (and through it the cluster's
// transport). While armed it answers each own vote of the epoch once per round with two conflicting statements: A, the vote the root's
// safety module signed, and B, the same round with another executed state hash, signed with the root's key outside its safety module. A
// goes to the next leader and one other honest root, B to the next leader and the remaining honest root. The next leader alternately
// receives A or B first. Every other message, and every vote while disarmed or with this root as the next leader, is sent unchanged.
type byzantineVoteNet struct {
	*leaderNet // keeps the link's origin tracking, which the manager asserts at run time
	self       peer.ID
	signer     abcrypto.Signer
	tbs        *trustbase.TrustBaseStore
	honest     []peer.ID
	epoch      uint64
	armed      atomic.Bool

	mu   sync.Mutex
	sent []liveDoubleVote
	err  error
}

func (n *byzantineVoteNet) Send(ctx context.Context, msg any, to ...peer.ID) error {
	v, ok := msg.(*abdrc.VoteMsg)
	if !ok || !n.armed.Load() || v.Author != n.self.String() || v.VoteInfo == nil || v.VoteInfo.Epoch != n.epoch || len(to) != 1 || to[0] == n.self {
		return n.leaderNet.Send(ctx, msg, to...)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if slices.ContainsFunc(n.sent, func(d liveDoubleVote) bool { return d.round == v.VoteInfo.RoundNumber }) {
		return n.leaderNet.Send(ctx, msg, to...) // a repeated send of the round's vote
	}
	b, err := n.conflicting(v)
	if err != nil {
		n.err = fmt.Errorf("signing the conflicting vote of round %d: %w", v.VoteInfo.RoundNumber, err)
		return n.leaderNet.Send(ctx, msg, to...)
	}
	leader := to[0]
	var others []peer.ID
	for _, id := range n.honest {
		if id != leader {
			others = append(others, id)
		}
	}
	if len(others) != 2 {
		n.err = fmt.Errorf("round %d: next leader %s leaves %d other honest roots", v.VoteInfo.RoundNumber, leader, len(others))
		return n.leaderNet.Send(ctx, msg, to...)
	}
	d := liveDoubleVote{round: v.VoteInfo.RoundNumber, leader: leader, a: v, b: b,
		toA: []peer.ID{leader, others[0]}, toB: []peer.ID{leader, others[1]}, bFirst: len(n.sent)%2 == 1}
	n.sent = append(n.sent, d)
	first, second := v, b
	if d.bFirst {
		first, second = b, v
	}
	for _, s := range []struct {
		msg *abdrc.VoteMsg
		to  peer.ID
	}{{first, leader}, {second, leader}, {v, others[0]}, {b, others[1]}} {
		if err := n.leaderNet.Send(ctx, s.msg, s.to); err != nil {
			return err
		}
	}
	return nil
}

// conflicting is the vote for the same epoch, round, parent and timestamp with another executed state hash, signed with the root's key.
func (n *byzantineVoteNet) conflicting(v *abdrc.VoteMsg) (*abdrc.VoteMsg, error) {
	raw, err := types.Cbor.Marshal(v)
	if err != nil {
		return nil, err
	}
	var b abdrc.VoteMsg
	if err := types.Cbor.Unmarshal(raw, &b); err != nil {
		return nil, err
	}
	cfg, err := n.tbs.SigningConfig(b.VoteInfo.Epoch)
	if err != nil {
		return nil, err
	}
	if cfg.Scheme != votesig.SchemeDomainBound {
		return nil, fmt.Errorf("epoch %d signs with scheme %d", b.VoteInfo.Epoch, cfg.Scheme)
	}
	b.VoteInfo.CurrentRootHash = bytes.Repeat([]byte{0xbb}, 32)
	vi := votesig.VoteInfo{Epoch: b.VoteInfo.Epoch, Round: b.VoteInfo.RoundNumber, Parent: b.VoteInfo.ParentRoundNumber, Timestamp: b.VoteInfo.Timestamp}
	copy(vi.Exec[:], b.VoteInfo.CurrentRootHash)
	h, err := cfg.VoteInfoHash(vi)
	if err != nil {
		return nil, err
	}
	b.LedgerCommitInfo.PreviousHash = h[:]
	if err := b.SignDomainBound(n.signer, cfg); err != nil {
		return nil, err
	}
	return &b, nil
}

func (n *byzantineVoteNet) doubleVotes() ([]liveDoubleVote, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.sent), n.err
}

// One root equivocates during a running handoff: in every round of epoch 2 from the committed Prepare to the switch to epoch 3 it sends two conflicting signed
// votes over the cluster's transport, one to each of two subsets of the honest roots that share the next leader. The honest roots must
// finalize one handoff and install one successor entry, certify nothing that counts the conflicting statement, keep the pair as evidence,
// and keep committing in the successor epoch.
func TestHandoffSurvivesLiveDoubleVoteOverTransport(t *testing.T) {
	c := newRulesClusterOf(t, q3format.Q3ConfigCheckpointConsent)
	byz := c.roots[3]
	honestRoots := c.roots[:3]
	var honest []peer.ID
	for _, r := range honestRoots {
		honest = append(honest, r.node.PeerConf.ID)
	}
	link, ok := byz.cm.net.(*leaderNet)
	require.True(t, ok)
	bnet := &byzantineVoteNet{leaderNet: link, self: byz.node.PeerConf.ID, signer: byz.node.Signer, tbs: byz.cm.trustBaseStore, honest: honest}
	byz.cm.net = bnet

	// every honest root runs the evidence tap, as the root node wires it
	journals := make([]*rootevidence.Journal, len(honestRoots))
	observers := make([]*rootevidence.Observer, len(honestRoots))
	for i, r := range honestRoots {
		j, err := rootevidence.NewJournal(memorydb.New(), 0)
		require.NoError(t, err)
		obs := rootevidence.NewObserver(j, r.cm.trustBaseStore, nil, 0)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { defer close(done); obs.Run(ctx) }()
		t.Cleanup(func() { cancel(); <-done })
		r.cm.evidence = obs
		journals[i], observers[i] = j, obs
	}

	// every certificate any root sends, as the transport carries it
	var qcMu sync.Mutex
	seenQC := map[[32]byte][]byte{}
	keep := func(qc *rctypes.QuorumCert) {
		if qc == nil || qc.VoteInfo == nil {
			return
		}
		raw, err := types.Cbor.Marshal(qc)
		if err != nil {
			return
		}
		qcMu.Lock()
		seenQC[sha256.Sum256(raw)] = raw
		qcMu.Unlock()
	}
	c.net.setFilter(func(_, _ peer.ID, msg any) bool {
		switch m := msg.(type) {
		case *abdrc.ProposalMsg:
			if m.Block != nil {
				keep(m.Block.Qc)
			}
			if m.LastRoundTc != nil && m.LastRoundTc.Timeout != nil {
				keep(m.LastRoundTc.Timeout.HighQc)
			}
		case *abdrc.VoteMsg:
			keep(m.HighQc)
		case *abdrc.TimeoutMsg:
			if m.Timeout != nil {
				keep(m.Timeout.HighQc)
			}
		}
		return false
	})

	// the genesis epoch of this cluster signs legacy votes, which the evidence service does not keep: the first, honest handoff installs epoch 2,
	// whose votes are scheme 2, and the root equivocates in the handoff from epoch 2 to epoch 3
	c.run()
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg { return c.plan(nil) }))
	c.all(30*time.Second, "each root installs epoch 2", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 2 })
	require.True(t, c.commits(2, 3, 30*time.Second))
	cfg, err := byz.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	require.EqualValues(t, votesig.SchemeDomainBound, cfg.Scheme)

	signers := map[string]abcrypto.Signer{}
	for _, r := range c.roots {
		signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	bnet.epoch = 2 // not armed yet: the root's sends read it only while armed
	c.beforeEndorse = func(plan abdrc.HandoffApprovalMsg) {
		c.all(30*time.Second, "each root commits Prepare", func(r *rulesRoot) bool {
			e, _, control := r.head()
			return e == 2 && control.Phase == "prepared" && control.Attempt == plan.Attempt
		})
		bnet.armed.Store(true)
	}
	// the previous handoff was root-only: the EVM shard certifies a block after its frozen parent before the next Prepare may bind one
	c.certifyShard()
	var plan abdrc.HandoffApprovalMsg
	require.NoError(t, c.handoff(func() abdrc.HandoffApprovalMsg {
		plan = c.planNext(signers)
		return plan
	}))
	c.all(60*time.Second, "each root installs epoch 3", func(r *rulesRoot) bool { return r.cm.InstalledRootEpoch() == 3 })
	require.True(t, c.commits(3, 3, 30*time.Second), "the cluster keeps committing in the successor epoch")
	bnet.armed.Store(false)

	doubles, err := bnet.doubleVotes()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(doubles), 2, "the byzantine root equivocated in the handoff, with each statement first at a leader")
	sigs := map[uint64][][]byte{}
	for _, d := range doubles {
		require.Equal(t, d.a.VoteInfo.RoundNumber, d.b.VoteInfo.RoundNumber)
		require.NotEqual(t, d.a.VoteInfo.CurrentRootHash, d.b.VoteInfo.CurrentRootHash)
		require.NotEqual(t, d.a.Signature, d.b.Signature)
		require.NotContains(t, d.toA, bnet.self)
		require.NotContains(t, d.toB, bnet.self)
		require.NotEqual(t, d.toA[1], d.toB[1])
		sigs[d.round] = [][]byte{d.a.Signature, d.b.Signature}
	}

	// one finalized handoff and one common successor entry at every honest root
	bodyID := c.bodyID(plan)
	var entryID [32]byte
	for i, r := range honestRoots {
		require.EqualValues(t, 3, r.cm.InstalledRootEpoch())
		entry, ok := r.rt.Activated(3)
		require.True(t, ok)
		verified, _, ok := entry.Handoff()
		require.True(t, ok)
		require.Equal(t, bodyID, []byte(verified.Record.NextBodyID))
		_, ok = r.rt.Activated(4)
		require.False(t, ok, "exactly one handoff from epoch 2")
		utb, err := r.cm.utbStore.Entry(3)
		require.NoError(t, err)
		id, err := utb.EntryID()
		require.NoError(t, err)
		if i == 0 {
			entryID = id
		}
		require.Equal(t, entryID, id, "one successor entry for every honest root")
	}
	utb, err := byz.cm.utbStore.Entry(3)
	require.NoError(t, err)
	id, err := utb.EntryID()
	require.NoError(t, err)
	require.Equal(t, entryID, id, "the byzantine root's own manager installed the same entry")

	// no certificate counts the conflicting statement: each verifies, and the byzantine signature it holds is the one of A
	qcMu.Lock()
	raws := slices.Collect(func(yield func([]byte) bool) {
		for _, raw := range seenQC {
			if !yield(raw) {
				return
			}
		}
	})
	qcMu.Unlock()
	store := honestRoots[0].cm.trustBaseStore
	var checked, withByz int
	for _, raw := range raws {
		var qc rctypes.QuorumCert
		require.NoError(t, types.Cbor.Unmarshal(raw, &qc))
		require.NoError(t, qc.VerifyWith(store), "certificate of epoch %d round %d", qc.VoteInfo.Epoch, qc.VoteInfo.RoundNumber)
		require.LessOrEqual(t, len(qc.Signatures), len(c.roots))
		if qc.VoteInfo.Epoch != 2 {
			continue
		}
		pair, ok := sigs[qc.VoteInfo.RoundNumber]
		if !ok {
			continue
		}
		checked++
		require.NotEqual(t, bytes.Repeat([]byte{0xbb}, 32), []byte(qc.VoteInfo.CurrentRootHash))
		if sig, ok := qc.Signatures[bnet.self.String()]; ok {
			withByz++
			require.Equal(t, pair[0], []byte(sig), "round %d counts the byzantine root's statement A only", qc.VoteInfo.RoundNumber)
		}
	}
	require.Positive(t, checked, "an equivocated round was certified")

	// the honest roots keep the equivocation as evidence: the leader that received both holds the pair, and the merged journals hold
	// every pair, each of the byzantine root with the two signatures it sent
	slot := func(round uint64) rootevidence.Slot {
		return rootevidence.Slot{Author: bnet.self.String(), Epoch: 2, Round: round}
	}
	require.Eventually(t, func() bool {
		for _, d := range doubles {
			rec, err := journals[slices.Index(honest, d.leader)].Get(slot(d.round))
			if err != nil || rec == nil || !rec.Paired() {
				return false
			}
		}
		return true
	}, 10*time.Second, 20*time.Millisecond, "each next leader records the pair it received")
	for _, d := range doubles {
		rec, err := journals[slices.Index(honest, d.leader)].Get(slot(d.round))
		require.NoError(t, err)
		require.ElementsMatch(t, sigs[d.round], [][]byte{rec.First.Signature, rec.Second.Signature})
	}
	for _, obs := range observers {
		require.Zero(t, obs.Gaps())
	}
	collected, err := rootevidence.Collect(journals...)
	require.NoError(t, err)
	require.Zero(t, collected.Gaps)
	pairs := collected.Pairs()
	require.Len(t, pairs, len(doubles))
	for _, p := range pairs {
		require.Equal(t, bnet.self.String(), p.Author, "only the byzantine root equivocated")
		require.EqualValues(t, 2, p.Epoch)
		require.ElementsMatch(t, sigs[p.Round], [][]byte{p.First.Signature, p.Second.Signature})
	}
	t.Logf("%d double votes in epoch 2, %d certificates of those rounds checked, %d with the byzantine statement A", len(doubles), checked, withByz)
}
