package consensus

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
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

// vote records what this root retained for (epoch, round) and raises the mark with it, as the signing path does before it releases a signature.
func (r *continuityRoot) vote(t *testing.T, epoch, round uint64, rootHash []byte, parent uint64) {
	t.Helper()
	info := &drctypes.RoundInfo{Version: 1, Epoch: epoch, RoundNumber: round, Timestamp: 1_700_000_000, ParentRoundNumber: parent, CurrentRootHash: rootHash}
	message, err := types.Cbor.Marshal(&abdrc.VoteMsg{VoteInfo: info, Author: continuityAuthor})
	require.NoError(t, err)
	statement, err := types.Cbor.Marshal(info)
	require.NoError(t, err)
	recorded, err := r.db.RecordSignedDecision(storage.DecisionVote, epoch, round, statement, message)
	require.NoError(t, err)
	require.Equal(t, message, recorded, "the message this store would release is the one it kept")
	require.NoError(t, r.db.SetHighestVotedRound(round))
}

func (r *continuityRoot) timeout(t *testing.T, epoch, round uint64) {
	t.Helper()
	timeout := &abdrc.TimeoutMsg{Timeout: &drctypes.Timeout{Epoch: epoch, Round: round}, Author: continuityAuthor}
	message, err := types.Cbor.Marshal(timeout)
	require.NoError(t, err)
	recorded, err := r.db.RecordSignedDecision(storage.DecisionTimeout, epoch, round, []byte{0x01}, message)
	require.NoError(t, err)
	require.Equal(t, message, recorded)
	require.NoError(t, r.db.SetHighestVotedRound(round))
}

// certificate is a peer's certificate naming this root at (epoch, round), carrying the vote info it signed.
func certificate(epoch, round, parent uint64, rootHash []byte) *drctypes.QuorumCert {
	return &drctypes.QuorumCert{
		VoteInfo:   &drctypes.RoundInfo{Version: 1, Epoch: epoch, RoundNumber: round, ParentRoundNumber: parent, CurrentRootHash: rootHash},
		Signatures: map[string]hex.Bytes{continuityAuthor: {0x01}},
	}
}

// A rolled back home: the retained decision for the round the certificate commits is gone, and the mark never reached it. That is the conflict the
// cross-check exists for -- a signature above everything this home says it signed.
func TestACertificateAboveTheHighestSignedRoundIsAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.timeout(t, 2, 4) // the retained state stops at round 4
	err := r.cm.SigningConflict(certificate(2, 7, 6, []byte{0xaa}))
	require.ErrorIs(t, err, ErrSigningConflict)
	require.Contains(t, err.Error(), "above the highest round")
}

// An intact home can hold a vote above its committed head, and a certificate for that vote is not a conflict: the mark covers it.
func TestAVoteAboveTheCommittedHeadIsNotAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.vote(t, 2, 5, []byte{0xbb}, 4)
	require.NoError(t, r.cm.SigningConflict(certificate(2, 5, 4, []byte{0xbb})))
	require.NoError(t, r.cm.SigningConflict(certificate(2, 5, 4, []byte{0xbb})), "the same slot, the same statement")
}

// A slot this root retains nothing for says nothing: decisions are compacted, and absence is never a conflict on its own.
func TestASlotThisRootRetainsNothingForIsNotAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.vote(t, 2, 9, []byte{0xcc}, 8)
	require.NoError(t, r.cm.SigningConflict(certificate(2, 4, 3, []byte{0xdd})), "a round below the mark whose decision was compacted")
}

// A vote and a timeout are different statements and may both exist for one round: a certificate attesting the vote is no conflict with the timeout.
func TestALegacyTimeoutIsNotAConflictWithTheVotesCertificate(t *testing.T) {
	r := newContinuityRoot(t)
	r.timeout(t, 2, 6)
	require.NoError(t, r.cm.SigningConflict(certificate(2, 6, 5, []byte{0xee})))
}

// The same slot with a different statement is a conflict: this root's own record says it signed something else there.
func TestTheSameSlotWithADifferentStatementIsAConflict(t *testing.T) {
	r := newContinuityRoot(t)
	r.vote(t, 2, 5, []byte{0xbb}, 4)
	err := r.cm.SigningConflict(certificate(2, 5, 4, []byte{0xff}))
	require.ErrorIs(t, err, ErrSigningConflict, "a different root hash in the same slot")
	err = r.cm.SigningConflict(certificate(2, 5, 3, []byte{0xbb}))
	require.ErrorIs(t, err, ErrSigningConflict, "a different parent in the same slot")
}

// A certificate that does not name this root is no evidence about it at all.
func TestACertificateWithoutThisRootsSignatureIsNoConflict(t *testing.T) {
	r := newContinuityRoot(t)
	cert := certificate(2, 7, 6, []byte{0xaa})
	cert.Signatures = map[string]hex.Bytes{"anotherRoot": {0x02}}
	require.NoError(t, r.cm.SigningConflict(cert))
	require.NoError(t, r.cm.SigningConflict(nil))
	require.NoError(t, r.cm.SigningConflict(&drctypes.QuorumCert{}))
}

// The seal signatures of a committing certificate carry the same signers, so a certificate that only has those still names this root.
func TestASealSignatureNamesThisRootToo(t *testing.T) {
	r := newContinuityRoot(t)
	cert := certificate(2, 7, 6, []byte{0xaa})
	cert.Signatures = nil
	cert.SealSignatures = map[string]hex.Bytes{continuityAuthor: {0x03}}
	require.ErrorIs(t, r.cm.SigningConflict(cert), ErrSigningConflict)
}

// The local check reports a retained decision that does not decode, and a state it can read as clean, without comparing anything.
func TestTheLocalContinuityCheckReadsWhatThisRootRetained(t *testing.T) {
	r := newContinuityRoot(t)
	require.NoError(t, r.cm.CheckSigningContinuity(), "nothing recorded")
	r.vote(t, 2, 5, []byte{0xbb}, 4)
	require.NoError(t, r.cm.CheckSigningContinuity())

	// the last vote the store kept decodes as CBOR but not as a vote: the store reads it and refuses it
	notAVote, err := types.Cbor.Marshal("not a vote")
	require.NoError(t, err)
	recorded, err := r.db.RecordSignedDecisionWithRounds(storage.DecisionTimeout, 2, 6, []byte{0x01}, notAVote, 0, 6)
	require.NoError(t, err)
	require.Equal(t, notAVote, recorded, "the store keeps the message it was given, unreadable or not")
	require.ErrorIs(t, r.cm.CheckSigningContinuity(), ErrSigningConflict, "the retained timeout cannot be decoded")
	require.EqualValues(t, 6, r.cm.HighestSignedRound(), "the mark rose with the decision that cannot be decoded")
}
