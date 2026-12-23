package consensus

import (
	gocrypto "crypto"
	"crypto/sha256"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	testobservability "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	basehex "github.com/unicitynetwork/bft-go-base/types/hex"
)

// custodyKey is a custody root in a committee of four whose epochs 1 to 3 sign with the first scheme and endorse trust-base entries (UTB): the
// certificates the tests build are real ones, signed with the members' keys, so this key's statement in them is what its own signatures
// authenticate.
type custodyKey struct {
	x       *ConsensusManager
	j       *signerjournal.Journal
	id      string
	keyFrom uint64          // the first epoch whose roster names the journal's key; the earlier ones name the id's previous key
	old     abcrypto.Signer // the id's previous key
	signer  abcrypto.Signer // the journal's key; nil for a first-use journal, whose key signs only through the journal
	others  map[string]abcrypto.Signer
	dir     string
	binding signerjournal.Binding
}

func custodyTestSigner(t *testing.T, name string) abcrypto.Signer {
	t.Helper()
	k := sha256.Sum256([]byte("custody-key-test/" + name))
	s, err := abcrypto.NewInMemorySecp256K1SignerFromKey(k[:])
	require.NoError(t, err)
	return s
}

func publicKeyOf(t *testing.T, s abcrypto.Signer) []byte {
	t.Helper()
	v, err := s.Verifier()
	require.NoError(t, err)
	pub, err := v.MarshalPublicKey()
	require.NoError(t, err)
	return pub
}

// newCustodyKey is a first-use journal (st nil) admitted at epoch 1 whose key epoch 3 names (epochs 1 and 2 name the id's previous key: the
// recovery of a lost store through a fresh binding), or a returning journal imported from st whose key every epoch names.
func newCustodyKey(t *testing.T, st *signerjournal.SigningState) *custodyKey {
	t.Helper()
	id := peer.ID("a custody root")
	k := &custodyKey{id: id.String(), old: custodyTestSigner(t, "old"), others: map[string]abcrypto.Signer{}}
	for _, o := range []string{"o1", "o2", "o3"} {
		k.others[o] = custodyTestSigner(t, o)
	}
	generation := [32]byte{7}
	dir := t.TempDir()
	_, err := signerjournal.InitHome(dir)
	require.NoError(t, err)
	b := signerjournal.Binding{Network: 5, Generation: generation, NodeID: k.id}
	if st == nil {
		k.j, err = signerjournal.CreateFirstUse(dir, b, signerjournal.FirstUse{Statement: []byte("fresh binding"), Epoch: 1})
		require.NoError(t, err)
		require.NoError(t, k.j.SetGate(true, generation))
		k.keyFrom = 3
	} else {
		k.signer = custodyTestSigner(t, "returning")
		b.Key = publicKeyOf(t, k.signer)
		home, err := signerjournal.PrepareImport(dir)
		require.NoError(t, err)
		pkg, err := signerjournal.BuildTransfer(b, k.signer, *st, home)
		require.NoError(t, err)
		k.j, err = signerjournal.Import(dir, pkg, b)
		require.NoError(t, err)
		k.keyFrom = 1
	}
	k.dir, k.binding = dir, b
	if st == nil {
		k.binding.Key = k.j.PublicKey()
	}
	t.Cleanup(func() { _ = k.j.Close() })

	store, err := trustbase.NewTrustBaseStore(memorydb.New(), testobservability.Default(t).Logger())
	require.NoError(t, err)
	store.EnableUTBProfile()
	var prev []byte
	for epoch := uint64(1); epoch <= 3; epoch++ {
		nodes := []*types.NodeInfo{{NodeID: k.id, SigKey: k.keyAt(t, epoch), Stake: 1}}
		for _, o := range []string{"o1", "o2", "o3"} {
			nodes = append(nodes, &types.NodeInfo{NodeID: o, SigKey: publicKeyOf(t, k.others[o]), Stake: 1})
		}
		opts := []types.Option{types.WithEpoch(epoch), types.WithEpochStart(epoch * 100)}
		if prev != nil {
			opts = append(opts, types.WithPreviousTrustBaseHash(prev))
		}
		tb, err := types.NewTrustBase(5, nodes, opts...)
		require.NoError(t, err)
		for _, o := range []string{"o1", "o2", "o3"} { // the previous roster certifies every epoch: its three other members are a quorum
			require.NoError(t, tb.Sign(o, k.others[o]))
		}
		require.NoError(t, store.Store(tb))
		prev, err = tb.Hash(gocrypto.SHA256)
		require.NoError(t, err)
	}
	k.x = &ConsensusManager{id: id, trustBaseStore: store, voting: &votingGate{journal: k.j}, log: testobservability.Default(t).Logger()}
	return k
}

// keyAt is the id's public key in the epoch's roster.
func (k *custodyKey) keyAt(t *testing.T, epoch uint64) []byte {
	if epoch < k.keyFrom {
		return publicKeyOf(t, k.old)
	}
	if k.signer == nil {
		return k.j.PublicKey()
	}
	return publicKeyOf(t, k.signer)
}

// sign is who's signature over data in the epoch, under the key the epoch's roster names.
func (k *custodyKey) sign(t *testing.T, who string, epoch uint64, data []byte) []byte {
	t.Helper()
	var s abcrypto.Signer
	switch {
	case who != k.id:
		s = k.others[who]
	case epoch < k.keyFrom:
		s = k.old
	case k.signer != nil:
		s = k.signer
	default:
		// the first-use key signs through its journal only: this records a raw signature, never a vote decision, so for the judgment it is a
		// vote of this key that the journal never released
		sig, err := k.j.SignConsensus(func() (uint64, error) { return epoch, nil }, data, false)
		require.NoError(t, err)
		return sig
	}
	sig, err := s.SignBytes(data)
	require.NoError(t, err)
	return sig
}

func carriedSeal(round uint64, hash byte) *types.UnicitySeal {
	return &types.UnicitySeal{Version: 1, RootChainRoundNumber: round, Hash: []byte{hash}}
}

// carriedStatement is the decision statement a journal records for a vote of a UTB epoch of the first scheme: [seal bytes, endorsed entry].
func carriedStatement(t *testing.T, round uint64, hash byte, entry []byte) []byte {
	seal, err := carriedSeal(round, hash).SigBytes()
	require.NoError(t, err)
	return mustCbor(t, [][]byte{seal, entry})
}

func (k *custodyKey) record(t *testing.T, epoch, round uint64, hash byte, entry []byte) {
	t.Helper()
	require.NoError(t, errOf(k.j.RecordSignedDecision(signerjournal.DecisionVote, epoch, round, carriedStatement(t, round, hash, entry), []byte("message"))))
}

// qc is the certificate of the slot signed by signers (this id and two others when none are named); with entry, an aggregate of the signers'
// endorsements of it.
func (k *custodyKey) qc(t *testing.T, epoch, round uint64, hash byte, entry []byte, signers ...string) *drctypes.QuorumCert {
	t.Helper()
	if len(signers) == 0 {
		signers = []string{k.id, "o1", "o2"}
	}
	seal := carriedSeal(round, hash)
	sealBytes, err := seal.SigBytes()
	require.NoError(t, err)
	cfg, err := k.x.trustBaseStore.SigningConfig(epoch)
	require.NoError(t, err)
	qc := &drctypes.QuorumCert{VoteInfo: &drctypes.RoundInfo{RoundNumber: round, Epoch: epoch}, LedgerCommitInfo: seal,
		Signatures: map[string]basehex.Bytes{}, Envelope: cfg.Envelope()}
	if entry != nil {
		qc.UTB = &drctypes.UTBCertificate{Unsigned: entry, Signatures: map[string]basehex.Bytes{}}
	}
	for _, s := range signers {
		qc.Signatures[s] = k.sign(t, s, epoch, sealBytes)
		if entry != nil {
			qc.UTB.Signatures[s] = k.sign(t, s, epoch, entry)
		}
	}
	return qc
}

func requireFaulted(t *testing.T, j *signerjournal.Journal, contains string) {
	t.Helper()
	require.ErrorIs(t, j.Usable(), signerjournal.ErrFaulted)
	h, err := j.Header()
	require.NoError(t, err)
	require.Equal(t, signerjournal.StateFaulted, h.State, "the fault is recorded")
	require.Contains(t, h.Fault, contains)
}

// Review round 2, P2-A: statements of the same node id made by its previous key are not this key's, and never fault a fresh binding.
func TestCheckpointCustodyWitnessJudgesOnlyThisKey(t *testing.T) {
	k := newCustodyKey(t, nil)
	x, j := k.x, k.j
	require.NoError(t, x.noteOwnQC(k.qc(t, 2, 250, 1, nil)))
	require.NoError(t, x.noteOwnVote(&abdrc.VoteMsg{VoteInfo: &drctypes.RoundInfo{RoundNumber: 251, Epoch: 2}, Author: k.id, LedgerCommitInfo: carriedSeal(251, 1)}))
	require.NoError(t, x.noteOwnTimeout(&abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: 252}, Author: k.id}))
	require.NoError(t, x.noteOwnProposal(&abdrc.ProposalMsg{Block: &drctypes.BlockData{Epoch: 2, Round: 253, Author: k.id}}))
	require.NoError(t, j.Usable(), "the old key's statements under this node id are not this key's")
	for epoch, want := range map[uint64]bool{3: true, 2: false, 9: false} {
		own, err := x.ownKeyAt(epoch)
		require.NoError(t, err)
		require.Equal(t, want, own, "epoch %d (an epoch without a verified roster is not judged)", epoch)
	}

	// the fresh key's own statement in its epoch above the mark, never released here, is a twin
	require.NoError(t, x.noteOwnQC(k.qc(t, 3, 310, 1, nil)))
	requireFaulted(t, j, "above its mark")
}

// Review round 2, P2-C: a certificate carrying this key's vote for another statement than the journal released faults it.
func TestCheckpointCustodyWitnessComparesCertificates(t *testing.T) {
	k := newCustodyKey(t, nil)
	k.record(t, 3, 310, 1, nil)
	require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 310, 1, nil)))
	require.NoError(t, k.j.Usable(), "the certificate of the released vote")
	require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 309, 2, nil)))
	require.NoError(t, k.j.Usable(), "below the mark, no record: not judged")
	require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 310, 2, nil)))
	requireFaulted(t, k.j, "differs")
}

// #1664 review, P2: the statement judged is the one this key's own signatures in the certificate authenticate. A legacy certificate reaches its
// quorum while skipping an invalid signature of a known member: an entry under this node id that does not verify is no statement of this key
// and never faults a legitimate home.
func TestCheckpointCustodyIgnoresAnEntryOfThisIdThatDoesNotVerify(t *testing.T) {
	k := newCustodyKey(t, nil)
	qc := k.qc(t, 3, 320, 1, nil, "o1", "o2", "o3")
	qc.Signatures[k.id] = basehex.Bytes(make([]byte, 65)) // above the mark, never released: it would fault if it were this key's
	require.NoError(t, k.x.noteOwnQC(qc))
	require.NoError(t, k.j.Usable())

	// without the others' quorum the certificate proves nothing either way: the judgment is incomplete, never agreement
	short := k.qc(t, 3, 321, 1, nil, "o1", "o2")
	short.Signatures[k.id] = basehex.Bytes(make([]byte, 65))
	require.ErrorIs(t, k.x.noteOwnQC(short), errCustodyIncomplete)
	require.NoError(t, k.j.Usable())
}

// #1664 review, P2: in a UTB epoch the endorsed entry is part of the statement. This key's verified endorsement of another entry than the
// journal released is a conflict; a certificate that carries no endorsement of this key attests nothing about it and is not compared.
func TestCheckpointCustodyComparesThisKeysEndorsement(t *testing.T) {
	released, other := []byte("the released entry"), []byte("another entry")
	k := newCustodyKey(t, nil)
	k.record(t, 3, 330, 1, released)
	require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 330, 1, released)), "the released vote and endorsement")
	require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 330, 1, nil)), "no aggregate: the endorsement is not attested")
	absent := k.qc(t, 3, 330, 1, other)
	delete(absent.UTB.Signatures, k.id)
	require.NoError(t, k.x.noteOwnQC(absent), "an aggregate without this key's endorsement attests nothing about it")
	require.NoError(t, k.j.Usable())
	require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 330, 1, other)))
	requireFaulted(t, k.j, "endorsed trust-base entry")
}

// #1664 review, P2: a returning key's transfer carries every retained decision, earlier epochs' included, and derives their marks from them.
// Before the journal's admission a retained decision is compared under the matching historical roster; an absent one is no evidence (the
// key signed there in its previous home, whose marks the transfer did not carry), even above the derived mark.
func TestCheckpointCustodyJudgesHistoricalDecisionsAcrossATransfer(t *testing.T) {
	newKey := func(t *testing.T) *custodyKey {
		t.Helper()
		return newCustodyKey(t, &signerjournal.SigningState{Epoch: 3, Marks: signerjournal.Marks{Voted: 300}})
	}
	// the transfer of a home that retained a vote of epoch 2
	transferred := func(t *testing.T) *custodyKey {
		t.Helper()
		st := &signerjournal.SigningState{Epoch: 3, Marks: signerjournal.Marks{Voted: 300},
			Decisions: []signerjournal.Decision{{Kind: signerjournal.DecisionVote, Epoch: 2, Round: 20, Statement: carriedStatement(t, 20, 1, nil), Message: []byte("m")}}}
		return newCustodyKey(t, st)
	}
	t.Run("matching", func(t *testing.T) {
		k := transferred(t)
		h, err := k.j.Header()
		require.NoError(t, err)
		require.EqualValues(t, 3, h.AdmittedEpoch)
		require.NoError(t, k.x.noteOwnQC(k.qc(t, 2, 20, 1, nil)))
		require.NoError(t, k.j.Usable())
	})
	t.Run("absent", func(t *testing.T) {
		k := transferred(t)
		m, err := k.j.Marks(2)
		require.NoError(t, err)
		require.EqualValues(t, 20, m.Voted, "the transfer derived the earlier epoch's mark from its retained decision")
		require.NoError(t, k.x.noteOwnQC(k.qc(t, 2, 25, 1, nil)))
		require.NoError(t, k.j.Usable(), "above the derived mark, but before the admission: no inference from missing history")
	})
	t.Run("differing", func(t *testing.T) {
		k := transferred(t)
		require.NoError(t, k.x.noteOwnQC(k.qc(t, 2, 20, 2, nil)))
		requireFaulted(t, k.j, "differs")
	})
	t.Run("admission epoch", func(t *testing.T) {
		k := newKey(t)
		require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 299, 1, nil)))
		require.NoError(t, k.j.Usable())
		require.NoError(t, k.x.noteOwnQC(k.qc(t, 3, 301, 1, nil)))
		requireFaulted(t, k.j, "above its mark 300")
	})
}

// carriedState is a recovery state whose certificates are of epoch 3; the one in slot carries this key's vote, the others only other members'.
func (k *custodyKey) carriedState(t *testing.T, slot string, round uint64) *abdrc.StateMsg {
	qc := func(name string, r uint64) *drctypes.QuorumCert {
		if name == slot {
			return k.qc(t, 3, r, 1, nil)
		}
		return k.qc(t, 3, r, 1, nil, "o1", "o2", "o3")
	}
	return &abdrc.StateMsg{
		CommittedHead: &abdrc.CommittedBlock{Block: &drctypes.BlockData{Epoch: 3, Round: round, Qc: qc("block", round-1)}, Qc: qc("head", round),
			CommitQc: qc("commit", round+1)},
		Pending: []*drctypes.BlockData{{Epoch: 3, Round: round + 1, Qc: qc("pending", round)}, {Epoch: 3, Round: round + 2, Qc: qc("pending", round+1)}},
	}
}

// cp-twin (12-14): every certificate of a verified recovery state is judged, wherever in the state it is. A jump installs them without
// processing them as live certificates; a copy of a custody home sees its original's votes of the passed-over rounds only there.
func TestCheckpointCustodyJudgesTheCertificatesOfARecoveryState(t *testing.T) {
	for _, slot := range []string{"block", "head", "commit", "pending"} {
		t.Run(slot, func(t *testing.T) {
			k := newCustodyKey(t, nil)
			require.NoError(t, k.x.noteOwnState(k.carriedState(t, "none", 320)))
			require.NoError(t, k.j.Usable(), "certificates without this key's vote are no evidence")
			require.NoError(t, k.x.noteOwnState(k.carriedState(t, slot, 320)))
			requireFaulted(t, k.j, "was not released from this journal")
		})
	}
	t.Run("released", func(t *testing.T) {
		k := newCustodyKey(t, nil)
		k.record(t, 3, 320, 1, nil)
		require.NoError(t, k.x.noteOwnState(k.carriedState(t, "head", 320)), "the certificate of a vote this journal released")
		require.NoError(t, k.x.noteOwnState(k.carriedState(t, "block", 320)), "below the mark, no record: not judged")
		require.NoError(t, k.j.Usable())
	})
}

// failCustodyReads fails the journal reads of the judgments of one path (custodyRead) until the returned function is called.
func failCustodyReads(g *votingGate, site string) (restore func()) {
	f := func(s string) error {
		if s == site {
			return errors.New("the journal cannot be read")
		}
		return nil
	}
	if g.readFault == nil {
		g.readFault = &atomic.Pointer[func(string) error]{} // a gate built by a test, before anything reads it
	}
	g.readFault.Store(&f)
	return func() { g.readFault.Store(nil) }
}

// #1664 review, P1: a judgment that did not complete is never a completed check. A journal read that fails, or a confirmed conflict whose fault
// could not be recorded (signerjournal's TestAFaultThatCannotBeRecordedStillClosesThisInstance covers the journal's own latch), is returned,
// so that the caller holds the work that carried the evidence.
func TestAnIncompleteCustodyJudgmentIsReturned(t *testing.T) {
	t.Run("read", func(t *testing.T) {
		k := newCustodyKey(t, nil)
		restore := failCustodyReads(k.x.voting, "recovery")
		require.ErrorIs(t, k.x.noteOwnState(k.carriedState(t, "head", 320)), errCustodyIncomplete)
		require.NoError(t, k.j.Usable(), "nothing was judged")
		restore()
		require.NoError(t, k.x.noteOwnState(k.carriedState(t, "head", 320)))
		requireFaulted(t, k.j, "above its mark")
	})
	t.Run("fault", func(t *testing.T) {
		k := newCustodyKey(t, nil)
		restore := failCustodyReads(k.x.voting, "fault")
		require.ErrorIs(t, k.x.noteOwnState(k.carriedState(t, "pending", 320)), errCustodyIncomplete)
		restore()
		require.NoError(t, k.x.noteOwnState(k.carriedState(t, "pending", 320)), "judged again, the fault is recorded")
		requireFaulted(t, k.j, "above its mark")
	})
}

// #1664 review, P1: a recovery state whose judgment did not complete is not installed: the root stays in recovery with the store it had and
// asks again, and the same state installs once the journal can be read.
func TestARecoveryStateIsHeldWhileItsCustodyJudgmentIsIncomplete(t *testing.T) {
	f := newFollowup(t, 3, nil)
	j, err := signerjournal.CreateFirstUse(func() string {
		dir := t.TempDir()
		_, err := signerjournal.InitHome(dir)
		require.NoError(t, err)
		return dir
	}(), signerjournal.Binding{Network: 5, Generation: [32]byte{7}, NodeID: f.cm.id.String()}, signerjournal.FirstUse{Statement: []byte("fresh"), Epoch: 1})
	require.NoError(t, err)
	t.Cleanup(func() { _ = j.Close() })
	f.cm.voting = &votingGate{journal: j}
	restore := failCustodyReads(f.cm.voting, "recovery")
	require.NoError(t, f.cm.sendRecoveryRequests(f.ctx, f.block4.Qc))
	before := f.cm.blockStore()
	err = f.cm.onStateResponse(f.ctx, f.state)
	require.ErrorIs(t, err, errCustodyIncomplete)
	require.True(t, f.cm.recovery.InRecovery(), "the recovery stays pending")
	require.Same(t, before, f.cm.blockStore(), "nothing was installed")
	restore()
	require.NoError(t, f.cm.onStateResponse(f.ctx, f.state))
	require.False(t, f.cm.recovery.InRecovery())
}

// cp-twin (12-14): a copy of a custody home, started after its original signed on, must fault before it signs, also when it catches up by a
// recovery jump. Here the follower is cut off while another holder of its key votes in its place (its votes take the place of a silenced
// incumbent's, so every certificate of those rounds carries them), and it is released only after the three incumbents committed further
// rounds alone: the other holder's votes are then only in the certificates of the rounds the jump passes over, which the follower receives,
// verified, only in its reconstruction of those rounds. Before the fix the jump judged none of them, the follower voted at the next proposal,
// and from then on it judged nothing at or below its new mark: it signed on beside the other holder.
//
// The source of the reconstruction answers only once the head is installed and the chain goes on: the voting gate has to stay closed until the
// passed-over rounds are judged. This cluster has no validator registry, a configuration a root node refuses for signer custody, so the gate is
// held here by the replay gap alone; TestACustodyFollowerOnARegistryChainFaultsOnItsKeysPassedOverVotes is the same on a registry chain.
func TestACustodyFollowerFaultsOnItsKeysVotesInTheRoundsAJumpPassesOver(t *testing.T) {
	v := startVotingFollower(t)
	rc := v.rc
	c, fresh, id := rc.c, rc.fresh, rc.id
	cfg, err := fresh.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	require.Equal(t, votesig.SchemeDomainBound, cfg.Scheme)
	require.Eventually(t, func() bool {
		m, err := rc.journal.Marks(2)
		if err != nil || m.Voted <= rc.state.HighestVotedRound {
			return false
		}
		vote, _, err := rc.journal.SignedDecision(signerjournal.DecisionVote, 2, m.Voted)
		return err == nil && vote != nil
	}, 30*time.Second, 20*time.Millisecond, "the follower votes")

	// the other holder of the key: it votes for what an incumbent votes for, signed with the key (a copy outside custody, which this test
	// still holds), in place of a second incumbent whose votes are dropped
	model, silent := c.roots[0].node.PeerConf.ID, c.roots[2].node.PeerConf.ID
	var forging atomic.Bool
	forge := func(vote *abdrc.VoteMsg) *abdrc.VoteMsg {
		f := *vote
		f.Author = id.String()
		if err := f.SignDomainBound(rc.old.node.Signer, cfg); err != nil {
			return nil
		}
		if vote.UTB != nil {
			if err := f.SignUTB(rc.old.node.Signer, vote.UTB.Unsigned, vote.Envelope); err != nil {
				return nil
			}
		}
		return &f
	}
	c.net.setFilter(func(from, to peer.ID, msg any) bool {
		if from == id {
			rc.log.note(msg)
		}
		if vote, ok := msg.(*abdrc.VoteMsg); ok && forging.Load() {
			switch from {
			case silent:
				return true
			case model:
				if to != id {
					if f := forge(vote); f != nil {
						_, _ = c.net.deliver(id, to, f)
					}
				}
			}
		}
		return rc.cut.Load() && to == id
	})

	reference := c.roots[0]
	rc.cut.Store(true)
	// counted are the certificates a peer can export, of rounds above every statement of the cut-off follower
	start := reference.cm.CurrentRound() + 1
	forging.Store(true)
	require.Eventually(t, func() bool {
		head := reference.cm.blockStore().CommittedRound()
		if head < start+7 {
			return false
		}
		set, err := reference.cm.CheckpointObservations(2, start, 2, head)
		if err != nil {
			return false
		}
		n := 0
		for _, o := range set.Inputs {
			if o.RootRound > fresh.cm.CurrentRound() && o.QC != nil && namesSigner(o.QC, id.String()) {
				n++
			}
		}
		return n >= 8
	}, 2*time.Minute, 50*time.Millisecond, "eight committed certificates carry the other holder's votes")
	forging.Store(false)
	twinEnd := reference.cm.CurrentRound()
	// the chain moves on without either holder of the key, far enough that nothing the follower is handed live carries the other's votes
	require.Eventually(t, func() bool {
		head := reference.cm.blockStore().CommittedRound()
		if head < twinEnd+8 {
			return false
		}
		set, err := reference.cm.CheckpointObservations(2, twinEnd+1, 2, head)
		if err != nil || len(set.Inputs) < 3 {
			return false
		}
		for _, o := range set.Inputs {
			if o.QC == nil || namesSigner(o.QC, id.String()) {
				return false
			}
		}
		m, err := rc.journal.Marks(2)
		return err == nil && m.Voted == fresh.cm.CurrentRound()
	}, 2*time.Minute, 50*time.Millisecond,
		"three incumbents commit past the other holder's rounds")
	before, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.NoError(t, rc.journal.Usable(), "nothing the cut-off follower saw carried the other holder's votes")
	jumps := fresh.cm.CheckpointStatus().RecoveryJumps

	// the head arrives first, and live traffic goes on while the reconstruction is outstanding
	source := &blockingSource{suffixClusterSource: v.source.suffixClusterSource, release: make(chan struct{})}
	defer source.letGo()
	fresh.cm.SetSuffixSources(source)
	rc.cut.Store(false)
	require.Eventually(t, func() bool {
		st := fresh.cm.CheckpointStatus()
		return st.RecoveryJumps > jumps && st.Round > twinEnd && source.calls.Load() > 0 && !st.Backfill.Complete()
	}, 60*time.Second, 20*time.Millisecond, "the released follower is handed a peer's head before the passed-over certificates")
	require.NoError(t, rc.journal.Usable(), "the live head alone carries no evidence")
	require.Eventually(t, func() bool {
		status := fresh.cm.CheckpointVoting()
		return status.Missing == PrereqDuties && strings.Contains(status.Detail, "unexecuted blocks")
	}, 10*time.Second, 20*time.Millisecond, "the outstanding replay holds signing")
	source.letGo()
	require.Eventually(t, func() bool { return rc.journal.Usable() != nil }, 60*time.Second, 20*time.Millisecond,
		"the follower faults on the other holder's votes in the passed-over rounds")
	requireFaulted(t, rc.journal, "was not released from this journal")
	after, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.Equal(t, before.Voted, after.Voted, "the follower signed nothing after the jump")
	_, conflicts := rc.log.snapshot()
	require.Empty(t, conflicts, "no two statements of one slot were released under the identity")
}

// Without a validator registry nothing replays the rounds a jump passed over (no shard is observed, there is no source), so nothing can judge
// another holder's votes in them. The gate has to stay closed for good: the root follows and signs nothing.
func TestAnOpenReplayGapHoldsTheGateWithoutARegistry(t *testing.T) {
	rc := startReturningCustody(t)
	v := &votingFollower{rc: rc}
	fresh := rc.fresh
	require.NoError(t, rc.journal.SetGate(true, rc.generation))
	v.jump(t)
	control, _ := fresh.cm.blockStore().CommittedControl()
	require.Empty(t, control.VR, "the chain has no registry")

	heldOnTheGap := func() bool {
		status := fresh.cm.CheckpointVoting()
		return !status.Voting && !status.Readiness && status.Missing == PrereqDuties && strings.Contains(status.Detail, "unexecuted blocks")
	}
	require.Eventually(t, heldOnTheGap, 10*time.Second, 20*time.Millisecond, "the gap holds the gate")
	before, err := rc.journal.Marks(2)
	require.NoError(t, err)
	at := fresh.cm.blockStore().CommittedRound()
	require.Eventually(t, func() bool { return fresh.cm.blockStore().CommittedRound() >= at+10 }, 60*time.Second, 20*time.Millisecond,
		"the root keeps following the chain")
	require.Eventually(t, heldOnTheGap, 10*time.Second, 20*time.Millisecond, "the gap still holds the gate")
	after, err := rc.journal.Marks(2)
	require.NoError(t, err)
	require.Equal(t, before.Voted, after.Voted, "nothing was signed over the gap")
}

// #1664 review, P1: a reconstruction whose custody judgment did not complete stages nothing: the passed-over range stays owed, and it is judged
// and staged once the journal can be read.
func TestAReconstructionIsOwedWhileItsCustodyJudgmentIsIncomplete(t *testing.T) {
	v := startVotingFollower(t)
	fresh := v.rc.fresh
	restore := failCustodyReads(fresh.cm.voting, "backfill")
	v.jump(t)
	require.Eventually(t, func() bool {
		st := fresh.cm.CheckpointStatus()
		return st.Backfill != nil && !st.Backfill.Complete() && strings.Contains(st.BackfillAttempt, "signer custody judgment")
	}, 2*backfillRetryMax+60*time.Second, 20*time.Millisecond, "the attempt fails on the incomplete judgment and the range stays owed")
	// it stays owed across further attempts, not only the first
	tries := func() int {
		fresh.cm.backfillMu.Lock()
		defer fresh.cm.backfillMu.Unlock()
		return fresh.cm.backfillTries
	}
	first := max(1, tries())
	require.Eventually(t, func() bool {
		st := fresh.cm.CheckpointStatus()
		return tries() > first && st.Backfill != nil && !st.Backfill.Complete() && strings.Contains(st.BackfillAttempt, "signer custody judgment")
	}, 2*backfillRetryMax+60*time.Second, 20*time.Millisecond, "a further attempt leaves the same judgment outstanding")
	require.NoError(t, v.rc.journal.Usable())
	restore()
	require.Eventually(t, func() bool {
		st := fresh.cm.CheckpointStatus()
		return st.Backfill != nil && st.Backfill.Complete()
	}, 2*backfillRetryMax+60*time.Second, 20*time.Millisecond, "judged and staged once the journal can be read")
	require.NoError(t, v.rc.journal.Usable())
}

// clusterForger signs votes and timeouts of epoch 2 of a voting follower's cluster with any member's key, the follower's own included (a copy
// outside custody, which the test still holds; a custody home has no such copy): the certificates it builds verify, whatever they certify.
type clusterForger struct {
	t       *testing.T
	rc      *returningCustody
	cfg     votesig.Config
	tb      types.RootTrustBase
	signers map[string]abcrypto.Signer
}

func newClusterForger(t *testing.T, v *votingFollower) *clusterForger {
	rc := v.rc
	cfg, err := rc.fresh.cm.trustBaseStore.SigningConfig(2)
	require.NoError(t, err)
	tb, err := rc.fresh.cm.trustBaseStore.GetByEpoch(2)
	require.NoError(t, err)
	f := &clusterForger{t: t, rc: rc, cfg: cfg, tb: tb, signers: map[string]abcrypto.Signer{rc.id.String(): rc.old.node.Signer}}
	for _, r := range rc.c.roots[:3] {
		f.signers[r.node.PeerConf.ID.String()] = r.node.Signer
	}
	return f
}

func (f *clusterForger) member(i int) string { return f.rc.c.roots[i].node.PeerConf.ID.String() }

// vote is author's vote of round of a block with the execution hash exec, which no root executed.
func (f *clusterForger) vote(author string, round uint64, exec byte, highQC *drctypes.QuorumCert) *abdrc.VoteMsg {
	t := f.t
	vi := votesig.VoteInfo{Epoch: 2, Round: round, Parent: round - 1, Timestamp: 1_700_000_000}
	copy(vi.Exec[:], bytes32(exec))
	vh, err := f.cfg.VoteInfoHash(vi)
	require.NoError(t, err)
	m := &abdrc.VoteMsg{VoteInfo: &drctypes.RoundInfo{Version: 1, Epoch: 2, RoundNumber: round, ParentRoundNumber: round - 1,
		CurrentRootHash: bytes32(exec), Timestamp: vi.Timestamp}, LedgerCommitInfo: &types.UnicitySeal{Version: 1, PreviousHash: vh[:]},
		Author: author, HighQc: highQC}
	require.NoError(t, m.SignDomainBound(f.signers[author], f.cfg))
	if f.cfg.UTB {
		m.Envelope = f.cfg.Envelope()
	}
	return m
}

// qc is the certificate of the authors' votes of round (exec as in vote).
func (f *clusterForger) qc(round uint64, exec byte, authors ...string) *drctypes.QuorumCert {
	t := f.t
	register := NewVoteRegister()
	var qc *drctypes.QuorumCert
	var err error
	for _, author := range authors {
		qc, err = register.InsertVote(f.vote(author, round, exec, nil), f.tb)
		require.NoError(t, err)
	}
	require.NotNil(t, qc)
	require.NoError(t, qc.VerifyWith(f.rc.fresh.cm.trustBaseStore))
	return qc
}

// ownQC is a certificate carrying this key's vote of round, for a block no root executed.
func (f *clusterForger) ownQC(round uint64) *drctypes.QuorumCert {
	return f.qc(round, 0x5a, f.rc.id.String(), f.member(0), f.member(1))
}

// timeout is author's timeout of round over highQC, with the previous round's certificate lastTC.
func (f *clusterForger) timeout(author string, round uint64, highQC *drctypes.QuorumCert, lastTC *drctypes.TimeoutCert) *abdrc.TimeoutMsg {
	m := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: round, HighQc: highQC}, Author: author, LastTC: lastTC}
	require.NoError(f.t, m.SignDomainBound(f.signers[author], f.cfg))
	return m
}

// tc is the three incumbents' timeout certificate of round over highQC.
func (f *clusterForger) tc(round uint64, highQC *drctypes.QuorumCert) *drctypes.TimeoutCert {
	timeout := &drctypes.Timeout{Epoch: 2, Round: round, HighQc: highQC}
	tc := &drctypes.TimeoutCert{Timeout: timeout, Signatures: map[string]*drctypes.TimeoutVote{}, Scheme: f.cfg.Scheme}
	for i := range 3 {
		// a member's timeout signature covers the round and its high QC's round only: the certificate it went into is not part of it
		m := &abdrc.TimeoutMsg{Timeout: timeout, Author: f.member(i)}
		preimage, err := m.Preimage(f.cfg)
		require.NoError(f.t, err)
		sig, err := f.signers[m.Author].SignBytes(preimage)
		require.NoError(f.t, err)
		tc.Signatures[m.Author] = &drctypes.TimeoutVote{HqcRound: highQC.GetRound(), Signature: sig}
	}
	require.NoError(f.t, tc.Verify(f.rc.fresh.cm.trustBaseStore))
	return tc
}

// deliver hands the follower msg from the first incumbent, as the network would.
func (f *clusterForger) deliver(msg any) {
	_, err := f.rc.c.net.deliver(f.rc.c.roots[1].node.PeerConf.ID, f.rc.id, msg)
	require.NoError(f.t, err)
}

// #1664 review, P2: the high QC a verified vote carries is judged on receipt, before the vote is buffered or dropped: here that certificate
// alone carries this key's statement, at a round this journal never reached, in a future-round vote the follower only buffers.
func TestAVotesHighQCIsJudgedOnReceipt(t *testing.T) {
	v := startVotingFollower(t)
	f := newClusterForger(t, v)
	mark, err := v.rc.journal.Marks(2)
	require.NoError(t, err)
	round := v.rc.fresh.cm.CurrentRound() + 200
	require.Greater(t, round, mark.Voted)
	carrier := f.vote(f.member(1), round+1, 0x5a, f.ownQC(round))
	require.NoError(t, carrier.Verify(v.rc.fresh.cm.trustBaseStore))
	f.deliver(carrier)
	require.Eventually(t, func() bool { return v.rc.journal.Usable() != nil }, 30*time.Second, 20*time.Millisecond,
		"the vote's high QC carries this key's vote above its mark")
	requireFaulted(t, v.rc.journal, "was not released from this journal")
}

// #1664 review round 2, P2: the high QC of a verified timeout is judged on receipt, before the recovery it triggers returns: here it alone
// carries this key's vote, of a round no peer's state will hold, and a higher timeout replaces the recovery target at once.
func TestATimeoutsHighQCIsJudgedBeforeItsRecovery(t *testing.T) {
	v := startVotingFollower(t)
	f := newClusterForger(t, v)
	mark, err := v.rc.journal.Marks(2)
	require.NoError(t, err)
	round := v.rc.fresh.cm.CurrentRound() + 200
	require.Greater(t, round, mark.Voted)
	trigger := f.timeout(f.member(1), round+1, f.ownQC(round), nil)
	require.NoError(t, trigger.Verify(v.rc.fresh.cm.trustBaseStore))
	f.deliver(trigger)
	f.deliver(f.timeout(f.member(1), round+11, f.qc(round+10, 0x5b, f.member(0), f.member(1), f.member(2)), nil))
	require.Eventually(t, func() bool { return v.rc.journal.Usable() != nil }, 30*time.Second, 20*time.Millisecond,
		"the timeout's high QC carries this key's vote above its mark")
	requireFaulted(t, v.rc.journal, "was not released from this journal")
}

// #1664 review round 2, P2: the high QC of the previous round's certificate that a verified timeout carries is judged on receipt, also when it
// is of the same round as the timeout's own high QC (the consensus finds that parent known and does nothing with it): here it alone carries
// this key's vote, for another block than the one the journal released at the round.
func TestATimeoutCertificatesHighQCIsJudgedOnReceipt(t *testing.T) {
	v := startVotingFollower(t)
	f := newClusterForger(t, v)
	// a round the follower voted at (its mark may also be raised by a timeout)
	var r uint64
	require.Eventually(t, func() bool {
		mark, err := v.rc.journal.Marks(2)
		require.NoError(t, err)
		for round := mark.Voted; round > 0 && round+20 > mark.Voted; round-- {
			statement, _, err := v.rc.journal.SignedDecision(signerjournal.DecisionVote, 2, round)
			require.NoError(t, err)
			if statement != nil {
				r = round
				return true
			}
		}
		return false
	}, 30*time.Second, 20*time.Millisecond, "the follower votes")
	outer := f.qc(r, 0x5b, f.member(0), f.member(1), f.member(2)) // no statement of this key
	nested := f.ownQC(r)
	round := v.rc.fresh.cm.CurrentRound() + 200
	carrier := f.timeout(f.member(1), round+1, outer, f.tc(round, nested))
	require.NoError(t, carrier.Verify(v.rc.fresh.cm.trustBaseStore))
	f.deliver(carrier)
	require.Eventually(t, func() bool { return v.rc.journal.Usable() != nil }, 30*time.Second, 20*time.Millisecond,
		"the certificate's high QC carries this key's vote for another block")
	requireFaulted(t, v.rc.journal, "differs")
}
