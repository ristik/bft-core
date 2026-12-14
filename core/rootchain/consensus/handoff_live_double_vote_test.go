package consensus

import (
	"bytes"
	"context"
	gocrypto "crypto"
	"crypto/sha256"
	"errors"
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
	"github.com/unicitynetwork/bft-core/core/quorumweight"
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

// wireCertificates keeps every certificate the cluster's transport carries, as its encoding at send time, and the epoch anchors the messages
// name. A certificate it cannot capture is an error, never skipped.
type wireCertificates struct {
	mu      sync.Mutex
	qcs     map[[32]byte][]byte
	tcs     map[[32]byte][]byte
	anchors map[uint64]map[uint64]bool // epoch -> slots
	last    map[uint64]uint64          // epoch -> the highest round of a proposed block
	errs    []error
}

func newWireCertificates() *wireCertificates {
	return &wireCertificates{qcs: map[[32]byte][]byte{}, tcs: map[[32]byte][]byte{}, anchors: map[uint64]map[uint64]bool{}, last: map[uint64]uint64{}}
}

func (w *wireCertificates) fail(err error) {
	w.mu.Lock()
	w.errs = append(w.errs, err)
	w.mu.Unlock()
}

func (w *wireCertificates) qc(carrier string, qc *rctypes.QuorumCert) {
	if qc == nil {
		return
	}
	if qc.VoteInfo == nil {
		w.fail(fmt.Errorf("%s: certificate without vote info", carrier))
		return
	}
	raw, err := types.Cbor.Marshal(qc)
	if err != nil {
		w.fail(fmt.Errorf("%s: encoding the certificate of round %d: %w", carrier, qc.VoteInfo.RoundNumber, err))
		return
	}
	w.mu.Lock()
	w.qcs[sha256.Sum256(raw)] = raw
	w.mu.Unlock()
}

func (w *wireCertificates) tc(carrier string, tc *rctypes.TimeoutCert) {
	if tc == nil {
		return
	}
	if tc.Timeout == nil {
		w.fail(fmt.Errorf("%s: timeout certificate without timeout", carrier))
		return
	}
	raw, err := types.Cbor.Marshal(tc)
	if err != nil {
		w.fail(fmt.Errorf("%s: encoding the timeout certificate of round %d: %w", carrier, tc.Timeout.Round, err))
		return
	}
	w.mu.Lock()
	w.tcs[sha256.Sum256(raw)] = raw
	w.mu.Unlock()
	w.qc(carrier+" timeout certificate high QC", tc.Timeout.HighQc)
	w.anchor(tc.Timeout.Anchor)
}

func (w *wireCertificates) anchor(a *rctypes.EpochAnchor) {
	if a == nil {
		return
	}
	w.mu.Lock()
	if w.anchors[a.Epoch] == nil {
		w.anchors[a.Epoch] = map[uint64]bool{}
	}
	w.anchors[a.Epoch][a.Slot] = true
	w.mu.Unlock()
}

func (w *wireCertificates) block(carrier string, b *rctypes.BlockData) {
	if b != nil {
		w.qc(carrier+" block", b.Qc)
		w.anchor(b.Anchor)
	}
}

// observe is a send-time filter that drops nothing.
func (w *wireCertificates) observe(_, _ peer.ID, msg any) bool {
	switch m := msg.(type) {
	case *abdrc.ProposalMsg:
		w.block("proposal", m.Block)
		if m.Block != nil {
			w.mu.Lock()
			w.last[m.Block.Epoch] = max(w.last[m.Block.Epoch], m.Block.Round)
			w.mu.Unlock()
		}
		w.tc("proposal last round", m.LastRoundTc)
	case *abdrc.VoteMsg:
		w.qc("vote high QC", m.HighQc)
		w.anchor(m.Anchor)
	case *abdrc.TimeoutMsg:
		if m.Timeout == nil {
			w.fail(errors.New("timeout message without timeout"))
			break
		}
		w.qc("timeout high QC", m.Timeout.HighQc)
		w.anchor(m.Timeout.Anchor)
		w.tc("timeout last TC", m.LastTC)
	case *abdrc.StateMsg:
		if h := m.CommittedHead; h != nil {
			w.block("recovery committed head", h.Block)
			w.qc("recovery committed head QC", h.Qc)
			w.qc("recovery committed head commit QC", h.CommitQc)
			w.anchor(h.Anchor)
		}
		for _, b := range m.Pending {
			w.block("recovery pending", b)
		}
	}
	return false
}

func (w *wireCertificates) lastProposed(epoch uint64) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.last[epoch]
}

func (w *wireCertificates) snapshot() (qcs, tcs [][]byte, anchors map[uint64][]uint64, errs []error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, raw := range w.qcs {
		qcs = append(qcs, raw)
	}
	for _, raw := range w.tcs {
		tcs = append(tcs, raw)
	}
	anchors = map[uint64][]uint64{}
	for e, slots := range w.anchors {
		for s := range slots {
			anchors[e] = append(anchors[e], s)
		}
		slices.Sort(anchors[e])
	}
	return qcs, tcs, anchors, slices.Clone(w.errs)
}

func cborEqual(t *testing.T, want, got any, msg string, args ...any) {
	t.Helper()
	a, err := types.Cbor.Marshal(want)
	require.NoError(t, err)
	b, err := types.Cbor.Marshal(got)
	require.NoError(t, err)
	require.Equal(t, a, b, append([]any{msg}, args...)...)
}

// One root equivocates during a running handoff: in every round of epoch 2 from the committed Prepare to the switch to epoch 3 it sends two
// conflicting signed votes over the cluster's transport, one to each of two subsets of the honest roots that share the next leader. The honest
// roots must finalize one handoff and install one successor entry, certify nothing that counts the conflicting statement, keep each statement
// where it was delivered and the pair at the leader, and keep certifying root and shard work in the successor epoch.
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
	wire := newWireCertificates()
	c.net.setFilter(wire.observe)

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

	// the successor certifies new shard work: a fresh EVM block gets an epoch 3 certificate at every root
	before, err := honestRoots[0].cm.ShardInfo(8, types.ShardID{})
	require.NoError(t, err)
	previous := bytes.Clone(before.LastCR.UC.InputRecord.BlockHash)
	c.certifyShard()
	for _, r := range honestRoots {
		si, err := r.cm.ShardInfo(8, types.ShardID{})
		require.NoError(t, err)
		uc := si.LastCR.UC
		require.NotEqual(t, previous, []byte(uc.InputRecord.BlockHash))
		require.EqualValues(t, 3, uc.GetRootEpoch())
		tb3, err := r.cm.trustBaseStore.GetByEpoch(3)
		require.NoError(t, err)
		require.NoError(t, uc.Verify(quorumweight.Checked(tb3), gocrypto.SHA256, 8, types.ShardID{}, uc.ShardConfHash))
	}

	doubles, err := bnet.doubleVotes()
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(doubles), 2, "the byzantine root equivocated in the handoff, with each statement first at a leader")
	byRound := map[uint64]liveDoubleVote{}
	for _, d := range doubles {
		require.Equal(t, d.a.VoteInfo.RoundNumber, d.b.VoteInfo.RoundNumber)
		require.NotEqual(t, d.a.VoteInfo.CurrentRootHash, d.b.VoteInfo.CurrentRootHash)
		require.NotEqual(t, d.a.Signature, d.b.Signature)
		require.NotContains(t, d.toA, bnet.self)
		require.NotContains(t, d.toB, bnet.self)
		require.NotEqual(t, d.toA[1], d.toB[1])
		byRound[d.round] = d
	}
	require.True(t, slices.ContainsFunc(doubles, func(d liveDoubleVote) bool { return d.bFirst }))

	// one finalized handoff and one common successor entry at every honest root
	bodyID := c.bodyID(plan)
	var entryID [32]byte
	var activation uint64
	for i, r := range honestRoots {
		require.EqualValues(t, 3, r.cm.InstalledRootEpoch())
		entry, ok := r.rt.Activated(3)
		require.True(t, ok)
		verified, _, ok := entry.Handoff()
		require.True(t, ok)
		require.Equal(t, bodyID, []byte(verified.Record.NextBodyID))
		activation = verified.Record.ActivationRound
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

	// every certificate the transport carried verifies, and one of an equivocated round certifies the byzantine root's statement A only
	qcs, tcs, anchors, captureErrs := wire.snapshot()
	require.Empty(t, captureErrs, "every certificate on the transport was captured")
	store := honestRoots[0].cm.trustBaseStore
	certified, timedOut := map[uint64]int{}, map[uint64]int{}
	for _, raw := range qcs {
		var qc rctypes.QuorumCert
		require.NoError(t, types.Cbor.Unmarshal(raw, &qc))
		require.NoError(t, qc.VerifyWith(store), "certificate of epoch %d round %d", qc.VoteInfo.Epoch, qc.VoteInfo.RoundNumber)
		require.LessOrEqual(t, len(qc.Signatures), len(c.roots))
		d, ok := byRound[qc.VoteInfo.RoundNumber]
		if qc.VoteInfo.Epoch != 2 || !ok {
			continue
		}
		certified[d.round]++
		cborEqual(t, d.a.VoteInfo, qc.VoteInfo, "round %d certifies the statement A votes for", d.round)
		cborEqual(t, d.a.LedgerCommitInfo, qc.LedgerCommitInfo, "round %d certifies the commit info A signs", d.round)
		if sig, ok := qc.Signatures[bnet.self.String()]; ok {
			require.Equal(t, []byte(d.a.Signature), []byte(sig), "round %d counts the byzantine root's statement A only", d.round)
		}
		if sig, ok := qc.SealSignatures[bnet.self.String()]; ok {
			require.Equal(t, []byte(d.a.SealSignature), []byte(sig), "round %d counts the byzantine root's seal signature of A only", d.round)
		}
	}
	for _, raw := range tcs {
		var tc rctypes.TimeoutCert
		require.NoError(t, types.Cbor.Unmarshal(raw, &tc))
		require.NoError(t, tc.Verify(store), "timeout certificate of epoch %d round %d", tc.Timeout.Epoch, tc.Timeout.Round)
		if tc.Timeout.Epoch == 2 {
			timedOut[tc.Timeout.Round]++
		}
	}
	// each equivocated round ends in a verified certificate of A's statement, a verified timeout certificate, or the switch: its block is the
	// last one proposed in epoch 2, and the successor's anchor follows it
	require.Len(t, anchors[3], 1, "one anchor of epoch 3")
	lastOld := wire.lastProposed(2)
	for _, d := range doubles {
		var outcome string
		switch {
		case certified[d.round] > 0:
			outcome = "certified"
		case timedOut[d.round] > 0:
			outcome = "timed out"
		case d.round == lastOld && anchors[3][0] > d.round:
			outcome = "switched"
		default:
			require.Failf(t, "unaccounted round", "round %d: no certificate, no timeout certificate, and not the last epoch 2 block (%d)", d.round, lastOld)
		}
		t.Logf("round %d (B first %t): %s; %d certificates, %d timeout certificates", d.round, d.bFirst, outcome, certified[d.round], timedOut[d.round])
	}
	t.Logf("%d double votes; last epoch 2 block %d, epoch 3 anchor %d, activation round %d", len(doubles), lastOld, anchors[3][0], activation)

	// the honest roots keep the equivocation as evidence: each non-leader recipient holds the one statement sent to it and no pair, the leader
	// holds both in the order they were sent, and the merged journals hold every pair
	slot := func(round uint64) rootevidence.Slot {
		return rootevidence.Slot{Author: bnet.self.String(), Epoch: 2, Round: round}
	}
	journalOf := func(id peer.ID) *rootevidence.Journal { return journals[slices.Index(honest, id)] }
	require.Eventually(t, func() bool {
		for _, d := range doubles {
			for _, id := range []peer.ID{d.leader, d.toA[1], d.toB[1]} {
				if rec, err := journalOf(id).Get(slot(d.round)); err != nil || rec == nil {
					return false
				}
			}
			if rec, _ := journalOf(d.leader).Get(slot(d.round)); !rec.Paired() {
				return false
			}
		}
		return true
	}, 10*time.Second, 20*time.Millisecond, "each recipient records the statements it received")
	for _, d := range doubles {
		first, second := d.a, d.b
		if d.bFirst {
			first, second = d.b, d.a
		}
		rec, err := journalOf(d.leader).Get(slot(d.round))
		require.NoError(t, err)
		require.True(t, rec.Paired())
		require.Equal(t, []byte(first.Signature), rec.First.Signature, "round %d: the leader's first statement", d.round)
		require.Equal(t, []byte(second.Signature), rec.Second.Signature, "round %d: the leader's second statement", d.round)
		for _, own := range []struct {
			to   peer.ID
			vote *abdrc.VoteMsg
		}{{d.toA[1], d.a}, {d.toB[1], d.b}} {
			rec, err := journalOf(own.to).Get(slot(d.round))
			require.NoError(t, err)
			require.False(t, rec.Paired(), "round %d: %s received one statement", d.round, own.to)
			require.Equal(t, []byte(own.vote.Signature), rec.First.Signature, "round %d: %s holds the statement sent to it", d.round, own.to)
		}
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
		d, ok := byRound[p.Round]
		require.True(t, ok)
		require.ElementsMatch(t, [][]byte{d.a.Signature, d.b.Signature}, [][]byte{p.First.Signature, p.Second.Signature})
	}
}
