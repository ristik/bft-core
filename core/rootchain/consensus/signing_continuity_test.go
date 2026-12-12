package consensus

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	testnetwork "github.com/unicitynetwork/bft-core/internal/testutils/network"
)

const continuityAuthor = "node1"

// continuityRoot is a root whose retained signing state is the only thing the cross-check reads.
type continuityRoot struct {
	cm *ConsensusManager
	db storage.BoltDB
}

func newContinuityRoot(t *testing.T) *continuityRoot {
	t.Helper()
	db, err := storage.NewBoltStorage(filepath.Join(t.TempDir(), "root.db"), storage.WithNoSync())
	require.NoError(t, err)
	t.Cleanup(func() { _ = db.Close() })
	signer, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	m, err := NewSafetyModule(types.NetworkID(3), continuityAuthor, signer, db)
	require.NoError(t, err)
	return &continuityRoot{cm: &ConsensusManager{safety: m}, db: db}
}

// slot is one (epoch, round) of a vote: every field here is signed.
type slot struct {
	epoch, round, parent, timestamp uint64
	rootHash                        []byte
	seal                            *types.UnicitySeal
	commitSignature                 bool
}

func newSlot(epoch, round, parent uint64, rootHash []byte) slot {
	return slot{epoch: epoch, round: round, parent: parent, timestamp: 1_700_000_000, rootHash: rootHash,
		seal: &types.UnicitySeal{Version: 1, PreviousHash: []byte("vote info hash of the slot")}}
}

// info is the round data both sides sign.
func (s slot) info() *drctypes.RoundInfo {
	return &drctypes.RoundInfo{Version: 1, Epoch: s.epoch, RoundNumber: s.round, Timestamp: s.timestamp, ParentRoundNumber: s.parent,
		CurrentRootHash: s.rootHash}
}

// vote is this root's retained message for the slot.
func (s slot) vote() *abdrc.VoteMsg {
	v := &abdrc.VoteMsg{VoteInfo: s.info(), LedgerCommitInfo: s.seal, Author: continuityAuthor}
	if s.commitSignature {
		v.SealSignature = []byte{0x7e}
	}
	return v
}

// certificate is another root's certificate naming this root at the slot, carrying the same statement.
func (s slot) certificate() *drctypes.QuorumCert {
	return &drctypes.QuorumCert{VoteInfo: s.info(), LedgerCommitInfo: s.seal, Signatures: map[string]hex.Bytes{continuityAuthor: {0x01}}}
}

// retain records the vote as the signing path does: the decision and its statement first, the mark with it, and the message the store kept.
func (r *continuityRoot) retain(t *testing.T, s slot, statement []byte) *abdrc.VoteMsg {
	t.Helper()
	vote := s.vote()
	message, err := types.Cbor.Marshal(vote)
	require.NoError(t, err)
	if statement == nil {
		statement, err = types.Cbor.Marshal([][]byte{[]byte("pv"), []byte("seal bytes")})
		require.NoError(t, err)
	}
	recorded, err := r.db.RecordSignedDecisionWithRounds(storage.DecisionVote, s.epoch, s.round, statement, message, s.parent, s.round)
	require.NoError(t, err)
	require.Equal(t, message, recorded, "the message this store would release is the one it kept")
	return vote
}

func (r *continuityRoot) timeout(t *testing.T, epoch, round uint64) {
	t.Helper()
	timeout := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: epoch, Round: round}, Author: continuityAuthor}
	message, err := types.Cbor.Marshal(timeout)
	require.NoError(t, err)
	recorded, err := r.db.RecordSignedDecisionWithRounds(storage.DecisionTimeout, epoch, round, []byte{0x01}, message, 0, round)
	require.NoError(t, err)
	require.Equal(t, message, recorded)
}

// A rolled back home: the retained decision for the round the certificate commits is gone, and the mark never reached it. That is the conflict the
// cross-check exists for -- a signature above everything this home says it signed.
func TestACertificateAboveTheHighestSignedRoundIsAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.timeout(t, 2, 4) // the retained state stops at round 4
	err := r.cm.SigningConflict(newSlot(2, 7, 6, []byte{0xaa}).certificate())
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "above the highest round")
}

// An intact home can hold a vote above its committed head, and a certificate for that vote is not a conflict: the mark covers it.
func TestAVoteAboveTheCommittedHeadIsNotAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	s := newSlot(2, 5, 4, []byte{0xbb})
	r.retain(t, s, nil)
	require.NoError(t, r.cm.SigningConflict(s.certificate()))
}

// A slot this root retains nothing for says nothing: decisions are compacted, and absence is never a conflict on its own.
func TestASlotThisRootRetainsNothingForIsNotAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.retain(t, newSlot(2, 9, 8, []byte{0xcc}), nil)
	require.NoError(t, r.cm.SigningConflict(newSlot(2, 4, 3, []byte{0xdd}).certificate()), "a round below the mark whose decision was compacted")
}

// A vote and a timeout are different statements and may both exist for one round: a certificate attesting the vote is no conflict with the timeout.
func TestALegacyTimeoutIsNotAConflictWithTheVotesCertificate(t *testing.T) {
	r := newContinuityRoot(t)
	r.timeout(t, 2, 6)
	require.NoError(t, r.cm.SigningConflict(newSlot(2, 6, 5, []byte{0xee}).certificate()))
}

// The same slot with a different statement is a conflict: this root's own record says it signed something else there.
func TestTheSameSlotWithADifferentStatementIsAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	s := newSlot(2, 5, 4, []byte{0xbb})
	r.retain(t, s, nil)

	other := s
	other.rootHash = []byte{0xff}
	require.ErrorIs(t, r.cm.SigningConflict(other.certificate()), ErrSigningConflict, "a different executed state")

	other = s
	other.parent = 3
	require.ErrorIs(t, r.cm.SigningConflict(other.certificate()), ErrSigningConflict, "a different parent")

	other = s
	other.timestamp++
	err := r.cm.SigningConflict(other.certificate())
	require.ErrorIs(t, err, ErrSigningConflict, "a different signed timestamp")
	require.Contains(t, err.Error(), "timestamp differs")

	other = s
	other.seal = &types.UnicitySeal{Version: 1, PreviousHash: []byte("another vote info hash")}
	require.ErrorIs(t, r.cm.SigningConflict(other.certificate()), ErrSigningConflict, "a different commit side")

	withASeal := s.certificate()
	withASeal.SealSignatures = map[string]hex.Bytes{continuityAuthor: {0x05}}
	require.ErrorIs(t, r.cm.SigningConflict(withASeal), ErrSigningConflict, "a commit signature this root's vote did not carry")
}

// The signature bytes are not the statement: a certificate of the same statement that differs in what the statement does not name is no conflict.
func TestSignatureBytesAreNotPartOfTheStatement(t *testing.T) {
	r := newContinuityRoot(t)
	s := newSlot(2, 5, 4, []byte{0xbb})
	r.retain(t, s, nil)

	cert := s.certificate()
	cert.Signatures[continuityAuthor] = []byte("a longer signature of the same statement")
	cert.Scheme = 2
	cert.Envelope = 4
	require.NoError(t, r.cm.SigningConflict(cert))
}

// A UTB vote endorses a trust-base entry, and that entry is part of its signed statement: a certificate of the slot that carries another one is a
// conflict.
func TestTheEndorsedTrustBaseEntryIsPartOfTheStatement(t *testing.T) {
	cfg := votesig.Config{UTB: true}
	entry := []byte("the successor trust-base entry")
	statement, err := types.Cbor.Marshal([][]byte{[]byte("pv"), []byte("seal bytes"), entry})
	require.NoError(t, err)
	got, ok := endorsedEntry(cfg, statement)
	require.True(t, ok)
	require.Equal(t, entry, got)

	ours, err := signedVoteOf(cborOf(t, newSlot(2, 5, 4, []byte{0xbb}).vote()))
	require.NoError(t, err)
	ours.Entry, _ = endorsedEntry(cfg, statement)

	theirs, err := signedVoteOfCertificate(newSlot(2, 5, 4, []byte{0xbb}).certificate(), continuityAuthor)
	require.NoError(t, err)
	theirs.Entry = []byte("another successor trust-base entry")
	require.Equal(t, "endorsed trust-base entry", ours.differs(theirs))

	theirs.Entry = entry
	require.Empty(t, ours.differs(theirs), "the same statement")
}

// A store that keeps no decision row for the slot still keeps the message beside its marks: the legacy last vote is compared when it covers the slot.
func TestTheKeptLastVoteIsComparedWhenNoDecisionRowIsRetained(t *testing.T) {
	r := newContinuityRoot(t)
	s := newSlot(2, 5, 4, []byte{0xbb})
	require.NoError(t, r.db.WriteVote(s.vote())) // the legacy path: the vote is kept, no decision and no mark are written
	require.NoError(t, r.db.SetHighestVotedRound(s.round))

	require.NoError(t, r.cm.SigningConflict(s.certificate()))

	other := s
	other.rootHash = []byte{0xff}
	err := r.cm.SigningConflict(other.certificate())
	require.ErrorIs(t, err, ErrSigningConflict, "the kept message says this root signed another statement there")
	require.Contains(t, err.Error(), "executed state differs")
}

// A certificate that does not name this root is no evidence about it at all.
func TestACertificateWithoutThisRootsSignatureIsNoConflict(t *testing.T) {
	r := newContinuityRoot(t)
	cert := newSlot(2, 7, 6, []byte{0xaa}).certificate()
	cert.Signatures = map[string]hex.Bytes{"anotherRoot": {0x02}}
	require.NoError(t, r.cm.SigningConflict(cert))
	require.NoError(t, r.cm.SigningConflict(nil))
	require.NoError(t, r.cm.SigningConflict(&drctypes.QuorumCert{}))
}

// The seal signatures of a committing certificate carry the same signers, so a certificate that only has those still names this root.
func TestASealSignatureNamesThisRootToo(t *testing.T) {
	r := newContinuityRoot(t)
	cert := newSlot(2, 7, 6, []byte{0xaa}).certificate()
	cert.Signatures = nil
	cert.SealSignatures = map[string]hex.Bytes{continuityAuthor: {0x03}}
	require.ErrorIs(t, r.cm.SigningConflict(cert), ErrSigningConflict)
}

// An anchor binds the mark to its epoch: a certificate of another epoch is never ordered against it, and the state is not a record of rounds that can
// be compared across epochs.
func TestOverlappingEpochsAreNotOrderedByOneMark(t *testing.T) {
	r := newContinuityRoot(t)
	require.NoError(t, r.db.InstallEpochAnchorSafety(&drctypes.EpochAnchor{GenesisID: bytes32(0x11), Epoch: 2, Slot: 5, StateRoot: bytes32(0x22)}))

	require.ErrorIs(t, r.cm.SigningConflict(newSlot(2, 6, 5, []byte{0xbb}).certificate()), ErrSigningConflict,
		"a round above this epoch's mark")

	r.timeout(t, 2, 6) // the mark of epoch 2 is 6 now
	require.NoError(t, r.cm.SigningConflict(newSlot(3, 99, 98, []byte{0xcc}).certificate()),
		"a certificate of another epoch is not ordered by this epoch's mark")
}

// The local check reports a retained vote that cannot be used, and a state it can read as clean, without comparing anything.
func TestTheLocalContinuityCheckReadsWhatThisRootRetained(t *testing.T) {
	r := newContinuityRoot(t)
	require.NoError(t, r.cm.CheckSigningContinuity(), "nothing recorded")
	s := newSlot(2, 5, 4, []byte{0xbb})
	r.retain(t, s, nil)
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
		v := newSlot(2, 5, 4, []byte{0xbb}).vote()
		v.Author = "anotherRoot"
		require.NoError(t, r.db.WriteVote(v))
		require.NoError(t, r.db.SetHighestVotedRound(5))
		err := r.cm.CheckSigningContinuity()
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "not by this root")
	})

	t.Run("above the mark", func(t *testing.T) {
		r := newContinuityRoot(t)
		require.NoError(t, r.db.WriteVote(newSlot(2, 5, 4, []byte{0xbb}).vote()))
		err := r.cm.CheckSigningContinuity() // no mark at all: the vote is above it, which the store cannot have written coherently
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "above the highest round")
	})

	t.Run("another epoch than the anchor", func(t *testing.T) {
		r := newContinuityRoot(t)
		require.NoError(t, r.db.InstallEpochAnchorSafety(&drctypes.EpochAnchor{GenesisID: bytes32(0x11), Epoch: 2, Slot: 5, StateRoot: bytes32(0x22)}))
		require.NoError(t, r.db.WriteVote(newSlot(1, 5, 4, []byte{0xbb}).vote()))
		err := r.cm.CheckSigningContinuity()
		require.ErrorIs(t, err, ErrSigningConflict)
		require.Contains(t, err.Error(), "anchored in epoch 2")
	})
}

// A store that cannot read its own state is not a store that says it signed nothing: the check is unavailable, never clean.
func TestAStoreThatCannotBeReadIsUnavailable(t *testing.T) {
	cm := &ConsensusManager{safety: &SafetyModule{peerID: continuityAuthor, storage: unreadableStore{}}}
	require.ErrorIs(t, cm.CheckSigningContinuity(), ErrSigningUnavailable)
	require.ErrorIs(t, cm.SigningConflict(newSlot(2, 5, 4, []byte{0xbb}).certificate()), ErrSigningUnavailable)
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

func (unreadableStore) GetHighestVotedRound() uint64           { return 0 }
func (unreadableStore) SetHighestVotedRound(uint64) error      { return nil }
func (unreadableStore) GetHighestQcRound() uint64              { return 0 }
func (unreadableStore) SetHighestQcRound(uint64, uint64) error { return nil }
func (unreadableStore) PeekSigningState() (storage.SigningState, error) {
	return storage.SigningState{}, errors.New("the store is not readable")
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
	require.NoError(t, r.cm.SigningConflict(newSlot(2, 6, 5, []byte{0xee}).certificate()))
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
