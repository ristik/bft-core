package consensus

import (
	"bytes"
	gocrypto "crypto"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

// continuityAuthor is this root; the others sign the certificates with it.
const continuityAuthor = "1"

// continuityRoot is a root whose retained signing state is the only thing the cross-check reads, in a committee of four fixed keys whose epoch 2
// signs with scheme 2 (and, utb set, endorses trust-base entries). Every certificate the tests build is a real one: three votes of the slot,
// signed and assembled by the vote register, so this root's statement in it is what its own signatures authenticate.
type continuityRoot struct {
	cm      *ConsensusManager
	db      storage.BoltDB
	path    string
	store   *trustbase.TrustBaseStore
	signers map[string]abcrypto.Signer
	cfg     votesig.Config
}

func newContinuityRoot(t *testing.T) *continuityRoot { return newContinuityRootWith(t, false) }

func newContinuityRootWith(t *testing.T, utb bool) *continuityRoot {
	t.Helper()
	r := &continuityRoot{signers: map[string]abcrypto.Signer{},
		cfg: votesig.Config{Scheme: votesig.SchemeDomainBound, Network: 5, Genesis: sha256.Sum256([]byte("continuity-test-genesis")), UTB: utb}}
	var nodes []*types.NodeInfo
	for _, id := range []string{"1", "2", "3", "4"} {
		k := sha256.Sum256([]byte("continuity-test-key/" + id))
		s, err := abcrypto.NewInMemorySecp256K1SignerFromKey(k[:])
		require.NoError(t, err)
		v, err := s.Verifier()
		require.NoError(t, err)
		key, err := v.MarshalPublicKey()
		require.NoError(t, err)
		r.signers[id] = s
		nodes = append(nodes, &types.NodeInfo{NodeID: id, SigKey: key, Stake: 1})
	}
	store, err := trustbase.NewTrustBaseStore(memorydb.New(), logger.New(t))
	require.NoError(t, err)
	var prev *types.RootTrustBaseV1
	for epoch := uint64(1); epoch <= 3; epoch++ {
		opts := []types.Option{types.WithEpoch(epoch), types.WithEpochStart(1 + (epoch-1)*9)}
		if prev != nil {
			h, err := prev.Hash(gocrypto.SHA256)
			require.NoError(t, err)
			opts = append(opts, types.WithPreviousTrustBaseHash(h))
		}
		fresh := make([]*types.NodeInfo, len(nodes))
		for i, n := range nodes {
			fresh[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: bytes.Clone(n.SigKey), Stake: 1}
		}
		tb, err := quorumweight.NewTrustBase(5, fresh, opts...)
		require.NoError(t, err)
		for _, n := range nodes {
			require.NoError(t, tb.Sign(n.NodeID, r.signers[n.NodeID]))
		}
		require.NoError(t, store.Store(tb))
		prev = tb
	}
	require.NoError(t, store.ActivateSigning(2, r.cfg))
	r.store = store
	r.path = filepath.Join(t.TempDir(), "root.db")
	db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	r.db = db
	m, err := NewSafetyModule(types.NetworkID(5), continuityAuthor, r.signers[continuityAuthor], db, WithDomainBoundSigning(store, nil))
	require.NoError(t, err)
	r.cm = &ConsensusManager{safety: m, trustBaseStore: store}
	return r
}

// slot is one vote statement: every field here is signed.
type slot struct {
	epoch, round, parent, timestamp uint64
	rootHash                        []byte
	commit                          []byte // the committed root hash of a committing vote, nil for a non-committing one
	entry                           []byte // the trust-base entry the vote endorses (UTB epochs), nil for none
}

func newSlot(epoch, round, parent uint64, rootHash byte) slot {
	return slot{epoch: epoch, round: round, parent: parent, timestamp: 1_700_000_000, rootHash: bytes32(rootHash)}
}

// vote is the author's signed scheme 2 vote of the slot, as the safety module makes it.
func (r *continuityRoot) vote(t *testing.T, s slot, author string) *abdrc.VoteMsg {
	t.Helper()
	vi := votesig.VoteInfo{Epoch: s.epoch, Round: s.round, Parent: s.parent, Timestamp: s.timestamp}
	copy(vi.Exec[:], s.rootHash)
	vh, err := r.cfg.VoteInfoHash(vi)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, PreviousHash: vh[:]}
	if s.commit != nil {
		seal = &types.UnicitySeal{Version: 1, NetworkID: 5, PreviousHash: vh[:], RootChainRoundNumber: s.parent, Epoch: s.epoch, Timestamp: types.GenesisTime + 4242, Hash: s.commit}
	}
	v := &abdrc.VoteMsg{VoteInfo: &drctypes.RoundInfo{Version: 1, Epoch: s.epoch, RoundNumber: s.round, ParentRoundNumber: s.parent, CurrentRootHash: s.rootHash,
		Timestamp: s.timestamp}, LedgerCommitInfo: seal, Author: author}
	require.NoError(t, v.SignDomainBound(r.signers[author], r.cfg))
	if r.cfg.UTB {
		if s.entry != nil {
			require.NoError(t, v.SignUTB(r.signers[author], s.entry, r.cfg.Envelope()))
		} else {
			v.Envelope = r.cfg.Envelope()
		}
	}
	return v
}

// certificate is the certificate three members' votes of the slot form, this root's among them.
func (r *continuityRoot) certificate(t *testing.T, s slot, authors ...string) *drctypes.QuorumCert {
	t.Helper()
	if len(authors) == 0 {
		authors = []string{"1", "2", "3"}
	}
	tb, err := r.store.GetByEpoch(s.epoch)
	require.NoError(t, err)
	register := NewVoteRegister()
	var qc *drctypes.QuorumCert
	for _, id := range authors {
		qc, err = register.InsertVote(r.vote(t, s, id), tb)
		require.NoError(t, err)
	}
	require.NotNil(t, qc)
	return qc
}

// retain records this root's vote of the slot as the signing path does: the statement and the complete message, with the marks.
func (r *continuityRoot) retain(t *testing.T, s slot) *abdrc.VoteMsg {
	t.Helper()
	vote := r.vote(t, s, continuityAuthor)
	statement, err := abdrc.VoteDecisionStatement(r.cfg, vote.VoteInfo, vote.LedgerCommitInfo, s.entry)
	require.NoError(t, err)
	r.record(t, s, statement, cborOf(t, vote))
	return vote
}

func (r *continuityRoot) record(t *testing.T, s slot, statement, message []byte) {
	t.Helper()
	recorded, err := r.db.RecordSignedDecisionWithRounds(storage.DecisionVote, s.epoch, s.round, statement, message, s.parent, s.round)
	require.NoError(t, err)
	require.Equal(t, message, recorded, "the message this store would release is the one it kept")
}

func (r *continuityRoot) timeout(t *testing.T, epoch, round uint64) {
	t.Helper()
	timeout := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: epoch, Round: round}, Author: continuityAuthor}
	statement := []byte{0x01}
	if epoch == 2 {
		timeout.Timeout.HighQc = r.certificate(t, newSlot(epoch, round-1, round-2, 0xbb))
		require.NoError(t, timeout.SignDomainBound(r.signers[continuityAuthor], r.cfg))
		var err error
		statement, err = timeout.Preimage(r.cfg)
		require.NoError(t, err)
	}
	message, err := types.Cbor.Marshal(timeout)
	require.NoError(t, err)
	recorded, err := r.db.RecordSignedDecisionWithRounds(storage.DecisionTimeout, epoch, round, statement, message, 0, round)
	require.NoError(t, err)
	require.Equal(t, message, recorded)
}

// anchor installs an epoch-2 anchor: the store's safety record is bound to epoch 2 from now on.
func (r *continuityRoot) anchor(t *testing.T) {
	t.Helper()
	require.NoError(t, r.db.InstallEpochAnchorSafety(&drctypes.EpochAnchor{GenesisID: bytes32(0x11), Epoch: 2, Slot: 1, StateRoot: bytes32(0x22)}))
}

// A rolled back home: the retained decision for the round the certificate carries is gone, and the mark never reached it. That is the conflict the
// cross-check exists for -- this key's statement above everything this home says it signed.
func TestACertificateAboveTheHighestSignedRoundIsAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	r.timeout(t, 2, 4) // the retained state stops at round 4
	err := r.cm.SigningConflict(r.certificate(t, newSlot(2, 7, 6, 0xaa)))
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "above the highest round")
}

// An intact home can hold a vote above its committed head, and a certificate for that vote is not a conflict: the mark covers it, and the statement is
// the one retained, committing or not.
func TestAVoteAboveTheCommittedHeadIsNotAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	r.retain(t, s)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, s)))

	c := newSlot(2, 6, 5, 0xbc)
	c.commit = bytes32(0xcd)
	r.retain(t, c)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, c)), "a committing vote: its seal is compared too")
}

// A slot this root retains nothing for says nothing: decisions are compacted, and absence is never a conflict on its own.
func TestASlotThisRootRetainsNothingForIsNotAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	r.retain(t, newSlot(2, 9, 8, 0xcc))
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 4, 3, 0xdd))), "a round below the mark whose decision was compacted")
}

// A vote and a timeout are different statements and may both exist for one round: a certificate attesting the vote is no conflict with the timeout.
func TestALegacyTimeoutIsNotAConflictWithTheVotesCertificate(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	r.timeout(t, 2, 6)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 6, 5, 0xee))))
}

// The same slot with a different statement is a conflict: this root's own record says it signed something else there. Every signed part counts.
func TestTheSameSlotWithADifferentStatementIsAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	s.commit = bytes32(0x44)
	r.retain(t, s)

	for name, change := range map[string]func(*slot){
		"a different executed state": func(o *slot) { o.rootHash = bytes32(0xff) },
		"a different parent":         func(o *slot) { o.parent = 3 },
		"a different timestamp":      func(o *slot) { o.timestamp++ },
		"a different commit":         func(o *slot) { o.commit = bytes32(0x45) },
		"a non-committing vote":      func(o *slot) { o.commit = nil },
	} {
		t.Run(name, func(t *testing.T) {
			other := s
			change(&other)
			err := r.cm.SigningConflict(r.certificate(t, other))
			require.ErrorIs(t, err, ErrSigningConflict)
			require.Contains(t, err.Error(), "differs")
		})
	}
}

// The signatures are not the statement: a certificate of the same statement assembled from another set of signers is no conflict.
func TestTheSignerSetIsNotPartOfTheStatement(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	r.retain(t, s)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, s, "4", "1", "2")))
}

// A UTB vote endorses a trust-base entry, and that entry is part of its signed statement: a certificate of the slot whose aggregate this root's
// endorsement signature authenticates for another entry is a conflict; the same entry is not. A certificate without an aggregate attests nothing
// about this root's endorsement -- neither the vote nor the seal signature covers its absence -- so it is compared on the parts it does attest.
func TestTheEndorsedTrustBaseEntryIsPartOfTheStatement(t *testing.T) {
	r := newContinuityRootWith(t, true)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	s.commit, s.entry = bytes32(0x44), []byte("the successor trust-base entry")
	r.retain(t, s)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, s)))

	other := s
	other.entry = []byte("another successor trust-base entry")
	err := r.cm.SigningConflict(r.certificate(t, other))
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "endorsed trust-base entry differs")

	// the same votes with the aggregate dropped: the vote and seal signatures are this root's and agree, and the missing aggregate is no evidence
	// that it endorsed nothing -- one such reply must not fence an honest voter
	stripped := r.certificate(t, s)
	stripped.UTB = nil
	require.NoError(t, r.cm.SigningConflict(stripped))
	// and so is an aggregate of another entry that carries no signature of this root
	unsigned := r.certificate(t, other)
	delete(unsigned.UTB.Signatures, continuityAuthor)
	require.NoError(t, r.cm.SigningConflict(unsigned))

	// an aggregate whose signature of this root does not verify is not evidence either way
	forged := r.certificate(t, other)
	forged.UTB.Signatures[continuityAuthor] = bytes.Clone(forged.UTB.Signatures["2"])
	require.ErrorIs(t, r.cm.SigningConflict(forged), ErrSigningUnavailable)

	// a vote that endorsed nothing is another statement than a vote whose endorsement the certificate authenticates
	none := s
	none.entry = nil
	r2 := newContinuityRootWith(t, true)
	r2.anchor(t)
	r2.retain(t, none)
	err = r2.cm.SigningConflict(r2.certificate(t, s))
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "endorsed trust-base entry differs")
}

// A store that keeps no decision row for the slot still keeps the message beside its marks: the kept vote is compared when it covers the slot, with
// the endorsement it carries itself.
func TestTheKeptLastVoteIsComparedWithItsOwnEndorsement(t *testing.T) {
	r := newContinuityRootWith(t, true)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	s.commit, s.entry = bytes32(0x44), []byte("the successor trust-base entry")
	require.NoError(t, r.db.WriteVote(r.vote(t, s, continuityAuthor))) // the message is kept, no decision row is written
	require.NoError(t, r.db.SetHighestVotedRound(s.round))

	require.NoError(t, r.cm.SigningConflict(r.certificate(t, s)))

	other := s
	other.entry = []byte("another successor trust-base entry")
	err := r.cm.SigningConflict(r.certificate(t, other))
	require.ErrorIs(t, err, ErrSigningConflict, "the kept vote's own endorsement says this root endorsed another entry there")
	require.Contains(t, err.Error(), "endorsed trust-base entry differs")

	other = s
	other.rootHash = bytes32(0xff)
	require.ErrorIs(t, r.cm.SigningConflict(r.certificate(t, other)), ErrSigningConflict)
}

// A recorded statement this root cannot read is never agreement: it is this root's own contradiction. A part missing is a statement the signing
// path did not write.
func TestAnUnreadableRecordedStatementIsNotAgreement(t *testing.T) {
	r := newContinuityRootWith(t, true)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	s.commit, s.entry = bytes32(0x44), []byte("the successor trust-base entry")
	vote := r.vote(t, s, continuityAuthor)
	full, err := abdrc.VoteDecisionStatement(r.cfg, vote.VoteInfo, vote.LedgerCommitInfo, s.entry)
	require.NoError(t, err)
	var parts [][]byte
	require.NoError(t, types.Cbor.Unmarshal(full, &parts))
	r.record(t, s, cborOf(t, parts[:2]), cborOf(t, vote)) // the entry part is missing
	err = r.cm.SigningConflict(r.certificate(t, s))
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "cannot be read")
}

// A certificate whose signature under this root's name does not verify with this root's key in the epoch's roster proves nothing about this key: it
// is no comparison, and never agreement.
func TestACertificateWhoseSignatureOfThisRootDoesNotVerifyIsUnavailable(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	r.retain(t, s)
	cert := r.certificate(t, s)
	cert.Signatures[continuityAuthor] = bytes.Clone(cert.Signatures["2"])
	require.ErrorIs(t, r.cm.SigningConflict(cert), ErrSigningUnavailable)

	above := r.certificate(t, newSlot(2, 9, 8, 0xcc))
	above.Signatures[continuityAuthor] = bytes.Clone(above.Signatures["2"])
	require.ErrorIs(t, r.cm.SigningConflict(above), ErrSigningUnavailable, "not even a round above the mark: the statement is not this key's")
}

// A certificate that does not name this root is no evidence about it at all.
func TestACertificateWithoutThisRootsSignatureIsNoConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 7, 6, 0xaa), "2", "3", "4")))
	require.NoError(t, r.cm.SigningConflict(nil))
	require.NoError(t, r.cm.SigningConflict(&drctypes.QuorumCert{}))
}

// A mark is bound to the epoch of its safety record, the genesis epoch included: a store that installed no anchor orders certificates of the genesis
// epoch only, and an anchored store those of its anchor's epoch only.
func TestMarksAreBoundToTheirEpochIncludingGenesis(t *testing.T) {
	r := newContinuityRoot(t)
	r.timeout(t, 1, 4) // a genesis-epoch store: its mark is of epoch 1
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 7, 6, 0xaa))),
		"a certificate of epoch 2 is not ordered against the genesis epoch's mark")

	r.anchor(t)
	r.timeout(t, 2, 6) // the mark of epoch 2 is 6 now
	require.ErrorIs(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 7, 6, 0xbb))), ErrSigningConflict, "a round above this epoch's mark")
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(3, 99, 98, 0xcc))),
		"a certificate of another epoch is not ordered by this epoch's mark")
}

// The evidence a conflict record keeps is both complete statements, in the layout the signing path records them in.
func TestTheEvidenceIsBothCompleteStatements(t *testing.T) {
	r := newContinuityRootWith(t, true)
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	s.commit, s.entry = bytes32(0x44), []byte("the successor trust-base entry")
	vote := r.retain(t, s)
	want, err := abdrc.VoteDecisionStatement(r.cfg, vote.VoteInfo, vote.LedgerCommitInfo, s.entry)
	require.NoError(t, err)

	other := s
	other.entry = []byte("another successor trust-base entry")
	cert := r.certificate(t, other)
	theirsVote := r.vote(t, other, continuityAuthor)
	theirsWant, err := abdrc.VoteDecisionStatement(r.cfg, theirsVote.VoteInfo, theirsVote.LedgerCommitInfo, other.entry)
	require.NoError(t, err)
	ours, theirs := r.cm.SigningEvidence(cert)
	require.Equal(t, string(hex.Encode(want)), "0x"+ours)
	require.Equal(t, string(hex.Encode(theirsWant)), "0x"+theirs)
}

// The local check reports a retained vote that cannot be used, and a state it can read as clean, without comparing anything.
func TestTheLocalContinuityCheckReadsWhatThisRootRetained(t *testing.T) {
	r := newContinuityRoot(t)
	require.NoError(t, r.cm.CheckSigningContinuity(), "nothing recorded")
	r.anchor(t)
	s := newSlot(2, 5, 4, 0xbb)
	r.retain(t, s)
	require.NoError(t, r.cm.CheckSigningContinuity())

	// a retained message that is not a vote: this store read it and refuses it
	notAVote, err := types.Cbor.Marshal("not a vote")
	require.NoError(t, err)
	recorded, err := r.db.RecordSignedDecisionWithRounds(storage.DecisionVote, 2, 6, []byte{0x01}, notAVote, 0, 6)
	require.NoError(t, err)
	require.Equal(t, notAVote, recorded, "the store keeps the message it was given, unreadable or not")
	require.ErrorIs(t, r.cm.CheckSigningContinuity(), ErrSigningConflict, "the retained vote cannot be decoded")
	require.EqualValues(t, 6, r.cm.HighestSignedRound(), "the mark rose with the decision that cannot be decoded")
}

// A retained vote of another node, of another epoch than the anchor, or above the mark of its own epoch is a state that contradicts itself.
func TestTheLocalContinuityCheckValidatesTheRetainedVote(t *testing.T) {
	t.Run("another author", func(t *testing.T) {
		r := newContinuityRoot(t)
		r.anchor(t)
		v := r.vote(t, newSlot(2, 5, 4, 0xbb), continuityAuthor)
		v.Author = "anotherRoot"
		require.NoError(t, r.db.WriteVote(v))
		require.NoError(t, r.db.SetHighestVotedRound(5))
		err := r.cm.CheckSigningContinuity()
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "not by this root")
	})

	t.Run("above the mark", func(t *testing.T) {
		r := newContinuityRoot(t)
		r.anchor(t)
		require.NoError(t, r.db.WriteVote(r.vote(t, newSlot(2, 5, 4, 0xbb), continuityAuthor)))
		err := r.cm.CheckSigningContinuity() // no mark at all: the vote is above it, which the store cannot have written coherently
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "above the highest round")
	})

	t.Run("another epoch than the anchor", func(t *testing.T) {
		r := newContinuityRoot(t)
		r.anchor(t)
		v := r.vote(t, newSlot(2, 5, 4, 0xbb), continuityAuthor)
		v.VoteInfo.Epoch = 1
		require.NoError(t, r.db.WriteVote(v))
		require.NoError(t, r.db.SetHighestVotedRound(5))
		err := r.cm.CheckSigningContinuity()
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "safety record is of epoch 2")
	})

	t.Run("another epoch than genesis", func(t *testing.T) {
		r := newContinuityRoot(t) // no anchor: the safety record is of the genesis epoch
		require.NoError(t, r.db.WriteVote(r.vote(t, newSlot(2, 5, 4, 0xbb), continuityAuthor)))
		require.NoError(t, r.db.SetHighestVotedRound(5))
		err := r.cm.CheckSigningContinuity()
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "safety record is of epoch 1")
	})
}

// A store that cannot read its own state is not a store that says it signed nothing: the check is unavailable, never clean.
func TestAStoreThatCannotBeReadIsUnavailable(t *testing.T) {
	cm := &ConsensusManager{safety: &SafetyModule{peerID: continuityAuthor, storage: unreadableStore{}}}
	require.ErrorIs(t, cm.CheckSigningContinuity(), ErrSigningUnavailable)
	r := newContinuityRoot(t)
	require.ErrorIs(t, cm.SigningConflict(r.certificate(t, newSlot(2, 5, 4, 0xbb))), ErrSigningUnavailable)
}

// eligibility is the roster's answer and nothing else: a roster that cannot be read is not a member and not a follower, it is a start that has to say
// why it cannot go on.
func TestEligibilityComesFromTheInstalledRosterOnly(t *testing.T) {
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })

	for _, tc := range []struct {
		name string
		gate error
		want bool
		err  bool
	}{
		{name: "a member", gate: nil, want: true},
		{name: "not in the roster", gate: ErrNotAMember},
		{name: "signing disabled", gate: ErrCheckpointSigningDisabled},
		{name: "the roster cannot be read", gate: errors.New("trust base lookup failed"), err: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m, err := NewSafetyModule(types.NetworkID(3), continuityAuthor, signer, db, WithMembership(fixedMembership{err: tc.gate}))
			require.NoError(t, err)
			cm := &ConsensusManager{safety: m}
			cm.trustBase.Store(&types.RootTrustBaseV1{Epoch: 1})
			got, err := cm.IsMemberOfInstalledEpoch()
			if tc.err {
				require.ErrorIs(t, err, ErrSigningUnavailable)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// unreadableStore is a signing store that can read nothing.
type unreadableStore struct{}

func (unreadableStore) GetHighestVotedRound() (uint64, error) {
	return 0, errors.New("the store is not readable")
}
func (unreadableStore) SetHighestVotedRound(uint64) error { return nil }
func (unreadableStore) GetHighestQcRound() (uint64, error) {
	return 0, errors.New("the store is not readable")
}
func (unreadableStore) SetHighestQcRound(uint64, uint64) error { return nil }
func (unreadableStore) PeekSigningState() (storage.SigningState, error) {
	return storage.SigningState{}, errors.New("the store is not readable")
}
func (s unreadableStore) PeekSigningSummary(bool) (storage.SigningState, error) {
	return s.PeekSigningState()
}

// fixedMembership is a membership gate that answers with one error.
type fixedMembership struct{ err error }

func (m fixedMembership) Member(epoch uint64) error { return m.err }

func cborOf(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := types.Cbor.Marshal(v)
	require.NoError(t, err)
	return raw
}

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

// The timeout a store keeps beside its marks is validated the same way, and with the same consequences: it is this root's, of the anchored epoch, and
// under the mark. A retained timeout is still no evidence about a certificate.
func TestTheLocalContinuityCheckValidatesTheRetainedTimeout(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	r.timeout(t, 2, 6)
	require.NoError(t, r.cm.CheckSigningContinuity())

	foreign := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: 6}, Author: "anotherRoot"}
	require.NoError(t, r.db.WriteVote(foreign))
	err := r.cm.CheckSigningContinuity()
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "not by this root")

	// a timeout above the mark the store kept is a state the store could not have written coherently
	require.NoError(t, r.db.WriteVote(&abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: 9}, Author: continuityAuthor}))
	err = r.cm.CheckSigningContinuity()
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "above the highest round")

	// and a timeout is not a conflict with a certificate of the same round: they are different statements
	require.NoError(t, r.db.WriteVote(&abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: 2, Round: 6}, Author: continuityAuthor}))
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 6, 5, 0xee))))
}

// The timeout a root holds is sent again without the signer, so the durable conflict fence is asked on that path too (#1611): a conflict stops the
// retransmission, and releasing it lets the same message go out again.
func TestARecordedTimeoutIsNotResentWhileASigningConflictStands(t *testing.T) {
	net := testnetwork.NewRootMockNetwork()
	refused := errors.New("a signing conflict is recorded for this root")
	cm, _, _ := initConsensusManager(t, net, WithSigningRefusal(func(uint64) error { return refused }))

	// the round's timeout, already sent: the next attempt is a retransmission and asks the signer nothing
	tmo := abdrc.NewTimeoutMsg(&drctypes.Timeout{Epoch: 1, Round: 3}, cm.id.String(), nil)
	cm.pacemaker.timeoutVote = tmo
	cm.sendTimeoutVote(t.Context(), "pacemaker")
	require.Empty(t, net.SentMessages(network.ProtocolRootTimeout), "nothing is retransmitted while the conflict stands")

	// without the conflict the same held message leaves: the fence is the record, not the retransmission
	cm.signingRefusal = nil
	cm.sendTimeoutVote(t.Context(), "pacemaker")
	require.NotEmpty(t, net.SentMessages(network.ProtocolRootTimeout))
}

// legacyCertificate is a certificate of the genesis (legacy) epoch over round, with the seal signatures of the given authors.
func (r *continuityRoot) legacyCertificate(t *testing.T, round uint64, authors ...string) *drctypes.QuorumCert {
	t.Helper()
	vi := &drctypes.RoundInfo{Version: 1, Epoch: 1, RoundNumber: round, ParentRoundNumber: round - 1, CurrentRootHash: bytes32(0x5a), Timestamp: 1_700_000_000}
	h, err := vi.Hash(gocrypto.SHA256)
	require.NoError(t, err)
	seal := &types.UnicitySeal{Version: 1, PreviousHash: h}
	qc := &drctypes.QuorumCert{VoteInfo: vi, LedgerCommitInfo: seal, Signatures: map[string]hex.Bytes{}}
	for _, id := range authors {
		v := &abdrc.VoteMsg{VoteInfo: vi, LedgerCommitInfo: seal, Author: id}
		require.NoError(t, v.Sign(r.signers[id]))
		qc.Signatures[id] = v.Signature
	}
	tb, err := r.store.GetByEpoch(1)
	require.NoError(t, err)
	require.NoError(t, qc.Verify(tb))
	return qc
}

// A legacy certificate may carry an invalid signature of a known member: it adds no weight. When the others reach the quorum without it, it is no
// statement of this root at all -- never a conflict, nothing to wait for; when they do not, the certificate proves nothing and another answer is
// needed. Invalid bytes never fault the root (#1611).
func TestALegacyCertificateWithAnInvalidEntryOfThisRoot(t *testing.T) {
	r := newContinuityRoot(t)
	r.timeout(t, 1, 3) // the genesis epoch's mark is 3: a real statement of this root at round 9 would be a conflict

	full := r.legacyCertificate(t, 9, "1", "2", "3", "4")
	full.Signatures[continuityAuthor] = bytes.Clone(full.Signatures["2"])
	require.NoError(t, r.cm.SigningConflict(full), "the other three are a quorum: the entry is not this root's statement")

	short := r.legacyCertificate(t, 9, "1", "2", "3")
	short.Signatures[continuityAuthor] = bytes.Clone(short.Signatures["2"])
	err := r.cm.SigningConflict(short)
	require.ErrorIs(t, err, ErrSigningUnavailable, "without this entry it is no quorum: the answer is discarded")
	require.NotErrorIs(t, err, ErrSigningConflict)

	require.ErrorIs(t, r.cm.SigningConflict(r.legacyCertificate(t, 9, "1", "2", "3")), ErrSigningConflict, "a valid statement above the mark still is one")
}

// The activation and diagnostic readers must never request the full inventory.
// Startup alone asks for the streaming framing audit.
type signingSummaryProbe struct {
	storage.BoltDB
	audits      []bool
	auditErr    error
	decisionErr error
}

func (s *signingSummaryProbe) PeekSigningState() (storage.SigningState, error) {
	return storage.SigningState{}, errors.New("unexpected full journal read")
}

func (s *signingSummaryProbe) PeekSigningSummary(audit bool) (storage.SigningState, error) {
	s.audits = append(s.audits, audit)
	if audit && s.auditErr != nil {
		return storage.SigningState{}, s.auditErr
	}
	return s.BoltDB.PeekSigningSummary(audit)
}

func (s *signingSummaryProbe) SignedDecision(kind storage.DecisionKind, epoch, round uint64) ([]byte, []byte, error) {
	if s.decisionErr != nil {
		return nil, nil, s.decisionErr
	}
	return s.BoltDB.SignedDecision(kind, epoch, round)
}

func TestSigningComparisonUsesBoundedSummaryAndStartupAudits(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	slot := newSlot(2, 5, 4, 0xbb)
	r.retain(t, slot)
	cert := r.certificate(t, slot)
	probe := &signingSummaryProbe{BoltDB: r.db}
	r.cm.safety.storage = probe
	require.NoError(t, r.cm.SigningConflict(cert))
	require.EqualValues(t, 5, r.cm.HighestSignedRound())
	ours, theirs := r.cm.SigningEvidence(cert)
	require.NotEmpty(t, ours)
	require.Equal(t, ours, theirs)
	require.NoError(t, r.cm.CheckSigningContinuity())
	require.Equal(t, []bool{false, false, false, true}, probe.audits)

	probe.auditErr = storage.ErrCorruptDecision
	require.ErrorIs(t, r.cm.CheckSigningContinuity(), ErrSigningConflict)
	require.NoError(t, r.cm.SigningConflict(cert))
	probe.decisionErr = storage.ErrCorruptDecision
	require.ErrorIs(t, r.cm.SigningConflict(cert), ErrSigningConflict)
	probe.decisionErr = errors.New("unreadable slot")
	require.ErrorIs(t, r.cm.SigningConflict(cert), ErrSigningUnavailable)
}

// A comparison with a journal-backed vote also checks the framing of the local
// copy. The local copy may legitimately be missing after a journal-first write.
type countedCustodyRoot struct {
	storage.BoltDB
	reads int
}

func (r *countedCustodyRoot) SignedDecision(kind storage.DecisionKind, epoch, round uint64) ([]byte, []byte, error) {
	r.reads++
	return r.BoltDB.SignedDecision(kind, epoch, round)
}

func TestCustodyComparisonChecksLocalCopyAndUsesJournalMark(t *testing.T) {
	r := newContinuityRoot(t)
	home := t.TempDir()
	_, err := signerjournal.InitHome(home)
	require.NoError(t, err)
	binding := signerjournal.Binding{Network: 5, Generation: r.cfg.Genesis, NodeID: continuityAuthor}
	journal, err := signerjournal.CreateFirstUse(home, binding, signerjournal.FirstUse{Statement: []byte("fresh key"), Epoch: 2})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, journal.Close()) })
	require.NoError(t, journal.SetGate(true, binding.Generation))

	path := filepath.Join(t.TempDir(), "local.db")
	db, err := storage.NewBoltStorage(path, storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, db.InstallEpochAnchorSafety(&drctypes.EpochAnchor{GenesisID: bytes32(0x11), Epoch: 2, Slot: 1, StateRoot: bytes32(0x22)}))
	require.NoError(t, db.SetHighestVotedRound(3))
	root := &countedCustodyRoot{BoltDB: db}
	custody := &custodySafetyStore{root: root, journal: journal}
	r.cm.safety.storage = custody

	slot := newSlot(2, 5, 4, 0xbb)
	vote := r.vote(t, slot, continuityAuthor)
	statement, err := abdrc.VoteDecisionStatement(r.cfg, vote.VoteInfo, vote.LedgerCommitInfo, slot.entry)
	require.NoError(t, err)
	_, err = journal.RecordSignedDecision(signerjournal.DecisionVote, slot.epoch, slot.round, statement, cborOf(t, vote))
	require.NoError(t, err)
	require.NoError(t, journal.Raise(2, 8, 0, nil))
	for _, audit := range []bool{false, true} {
		summary, err := custody.PeekSigningSummary(audit)
		require.NoError(t, err)
		require.EqualValues(t, 8, summary.HighestVotedRound)
	}
	cert := r.certificate(t, slot)
	require.NoError(t, r.cm.SigningConflict(cert), "the journal can have committed before the local copy exists")
	require.Equal(t, 1, root.reads)
	require.NoError(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 8, 7, 0xbb))), "the journal mark covers this round")
	require.ErrorIs(t, r.cm.SigningConflict(r.certificate(t, newSlot(2, 9, 8, 0xbb))), ErrSigningConflict)

	// A readable copy is checked for its framing; the authoritative statement
	// remains the journal's, exactly as with the previous full-store check.
	_, err = db.RecordSignedDecision(storage.DecisionVote, slot.epoch, slot.round, []byte{0xff}, []byte{1})
	require.NoError(t, err)
	root.reads = 0
	require.NoError(t, r.cm.SigningConflict(cert))
	require.Equal(t, 1, root.reads)

	// Damage the actual on-disk framing of the compared local slot.
	require.NoError(t, db.Close())
	raw, err := bbolt.Open(path, 0600, nil)
	require.NoError(t, err)
	key := binary.BigEndian.AppendUint64([]byte{byte(storage.DecisionVote)}, slot.epoch)
	key = binary.BigEndian.AppendUint64(key, slot.round)
	require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
		return tx.Bucket([]byte("decisions")).Put(key, []byte{1})
	}))
	require.NoError(t, raw.Close())
	db, err = storage.NewBoltStorage(path, storage.WithNoSync())
	require.NoError(t, err)
	root.BoltDB = db

	_, err = custody.PeekSigningSummary(false)
	require.NoError(t, err)
	_, err = custody.PeekSigningSummary(true)
	require.NoError(t, err, "an older local slot is checked by the scrub, or by comparison when used")
	root.reads = 0
	require.ErrorIs(t, r.cm.SigningConflict(cert), ErrSigningConflict)
	require.Equal(t, 1, root.reads, "the comparison reads only the local copy of the slot")
	// The signing-path lookup itself still uses the journal as before.
	got, _, err := custody.SignedDecision(storage.DecisionVote, slot.epoch, slot.round)
	require.NoError(t, err)
	require.Equal(t, statement, got)
	require.Equal(t, 1, root.reads)
}

func TestSigningAdmissionChecksBothCurrentDecisionRows(t *testing.T) {
	for _, kind := range []storage.DecisionKind{storage.DecisionVote, storage.DecisionTimeout} {
		for _, missing := range []bool{false, true} {
			t.Run(map[storage.DecisionKind]string{storage.DecisionVote: "vote", storage.DecisionTimeout: "timeout"}[kind]+map[bool]string{true: "/missing", false: "/conflict"}[missing], func(t *testing.T) {
				r := newContinuityRoot(t)
				r.anchor(t)
				if kind == storage.DecisionVote {
					r.retain(t, newSlot(2, 6, 5, 0xaa))
				} else {
					r.timeout(t, 2, 6)
				}
				require.NoError(t, r.cm.CheckSigningContinuity())
				require.NoError(t, r.db.Close())
				raw, err := bbolt.Open(r.path, 0600, nil)
				require.NoError(t, err)
				key := binary.BigEndian.AppendUint64([]byte{byte(kind)}, 2)
				key = binary.BigEndian.AppendUint64(key, 6)
				require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
					b := tx.Bucket([]byte("decisions"))
					if missing {
						return b.Delete(key)
					}
					// The row is well framed but its statement differs from
					// the exact signed message stored beside the mark.
					value := bytes.Clone(b.Get(key))
					require.Greater(t, len(value), 4)
					value[4] ^= 0x01
					return b.Put(key, value)
				}))
				require.NoError(t, raw.Close())
				db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
				require.NoError(t, err)
				t.Cleanup(func() { require.NoError(t, db.Close()) })
				r.cm.safety.storage = db
				require.ErrorIs(t, r.cm.CheckSigningContinuity(), ErrSigningConflict)
			})
		}
	}
}

func TestSigningAdmissionAllowsMarkAdvancedWithoutDecision(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	r.retain(t, newSlot(2, 5, 4, 0xaa))
	require.NoError(t, r.db.SetHighestVotedRound(6))
	require.NoError(t, r.cm.CheckSigningContinuity())
}

func TestSigningAdmissionChecksVoteEvenWhenTimeoutIsKept(t *testing.T) {
	r := newContinuityRoot(t)
	r.anchor(t)
	r.retain(t, newSlot(2, 6, 5, 0xaa))
	r.timeout(t, 2, 6)
	require.NoError(t, r.cm.CheckSigningContinuity())
	require.NoError(t, r.db.Close())
	raw, err := bbolt.Open(r.path, 0600, nil)
	require.NoError(t, err)
	key := binary.BigEndian.AppendUint64([]byte{byte(storage.DecisionVote)}, 2)
	key = binary.BigEndian.AppendUint64(key, 6)
	require.NoError(t, raw.Update(func(tx *bbolt.Tx) error {
		b := tx.Bucket([]byte("decisions"))
		value := bytes.Clone(b.Get(key))
		value[4] ^= 0x01
		return b.Put(key, value)
	}))
	require.NoError(t, raw.Close())
	db, err := storage.NewBoltStorage(r.path, storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	r.cm.safety.storage = db
	require.ErrorIs(t, r.cm.CheckSigningContinuity(), ErrSigningConflict)
}
