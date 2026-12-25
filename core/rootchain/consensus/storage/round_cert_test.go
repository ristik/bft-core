package storage

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

func roundTC(epoch, round uint64) *rctypes.TimeoutCert {
	return &rctypes.TimeoutCert{Timeout: &rctypes.Timeout{Epoch: epoch, Round: round}, Signatures: map[string]*rctypes.TimeoutVote{"a": {HqcRound: 1}}}
}

func keptTC(t *testing.T, db BoltDB) uint64 {
	t.Helper()
	tc, err := db.RoundTC()
	require.NoError(t, err)
	return tc.GetRound()
}

func signTimeout(db BoltDB, epoch, round uint64) error {
	_, message := testVote(round, "root")
	return errOf(db.RecordSignedDecisionWithRounds(DecisionTimeout, epoch, round, fmt.Appendf(nil, "timeout %d", round), message, 0, round))
}

// The certificate that led into a round is written with this root's signature of that round, in the same transaction, whichever write records
// the signature. A certificate of another round, or of another epoch, is not.
func TestSignatureKeepsTheCertificateOfItsRound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db := openSplitDB(t, path)
	require.Zero(t, keptTC(t, db), "a database of an earlier version has none")
	for i, sign := range []func(round uint64) error{
		func(round uint64) error { return signTimeout(db, 1, round) },
		func(round uint64) error { return voteFor(db, "vote", voteBlock(1, round, 1)) },
		db.SetHighestVotedRound,
		func(round uint64) error { return db.SetHighestQcRound(1, round) },
	} {
		round := uint64(10 * (i + 1))
		db.StageRoundTC(roundTC(1, round-1))
		require.Less(t, keptTC(t, db), round-1, "nothing is written before the signature")
		before := writeTx(t, db)
		require.NoError(t, sign(round))
		require.Equal(t, before+1, writeTx(t, db), "one transaction")
		require.Equal(t, round-1, keptTC(t, db))
	}

	db.StageRoundTC(roundTC(1, 49))
	require.NoError(t, signTimeout(db, 1, 52))
	require.EqualValues(t, 39, keptTC(t, db), "it does not lead to round 52")
	db.StageRoundTC(nil)
	require.NoError(t, signTimeout(db, 1, 53))
	require.EqualValues(t, 39, keptTC(t, db), "the round was entered by a quorum certificate")
	db.StageRoundTC(roundTC(2, 53))
	require.NoError(t, signTimeout(db, 1, 54))
	require.EqualValues(t, 39, keptTC(t, db), "a certificate of another epoch")
	db.StageRoundTC(roundTC(1, 29))
	require.NoError(t, db.SetHighestVotedRound(30))
	require.EqualValues(t, 39, keptTC(t, db), "a repeated signature of an earlier round")

	// the signing database alone holds it: the chain database is lost in an unclean stop
	require.NoError(t, db.Close())
	require.NoError(t, os.Remove(chainPath(path)))
	require.EqualValues(t, 39, keptTC(t, openSplitDB(t, path)))
}

// The certificate of an old epoch does not get into the next one, also when the stop comes between the writes of the two databases.
func TestEpochChangeDropsTheRoundCertificate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "root.db")
	db := openSplitDB(t, path)
	require.NoError(t, db.WriteBlock(cacheBlock(4), true))
	db.StageRoundTC(roundTC(1, 19))
	require.NoError(t, signTimeout(db, 1, 20))
	require.EqualValues(t, 19, keptTC(t, db))
	before, err := os.ReadFile(path + ".signing")
	require.NoError(t, err)

	anchor := &rctypes.EpochAnchor{GenesisID: bytes.Repeat([]byte{1}, 32), Epoch: 2, Slot: 14, StateRoot: bytes.Repeat([]byte{2}, 32)}
	root := cacheBlock(anchor.Slot)
	root.BlockData.Epoch, root.BlockData.Anchor, root.CommitQc = anchor.Epoch, anchor, nil
	db.StageRoundTC(roundTC(1, 20))
	require.NoError(t, db.InstallEpochAnchorRoot(root, anchor, nil))
	require.Zero(t, keptTC(t, db))
	require.NoError(t, signTimeout(db, 2, 21))
	require.Zero(t, keptTC(t, db), "nor the one that was staged")

	require.NoError(t, db.Close())
	require.NoError(t, os.WriteFile(path+".signing", before, 0600))
	require.NoError(t, os.Remove(chainPath(path)))
	require.Zero(t, keptTC(t, openSplitDB(t, path)))
}

func TestUnreadableRoundCertificateIsReported(t *testing.T) {
	db := openSplitDB(t, filepath.Join(t.TempDir(), "root.db"))
	require.NoError(t, db.signingDB().Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Put(keyRoundTC, []byte{0xff}) }))
	tc, err := db.RoundTC()
	require.Error(t, err)
	require.Nil(t, tc)
}

// The size of the certificate when every member has signed both the timeout and the certificate it carries.
func TestRoundCertificateSize(t *testing.T) {
	for _, test := range []struct{ members, limit int }{{4, 2 << 10}, {16, 6 << 10}, {100, 36 << 10}} {
		sig := func() []byte {
			b := make([]byte, 65)
			_, _ = rand.Read(b)
			return b
		}
		h := bytes.Repeat([]byte{7}, 32)
		qc := &rctypes.QuorumCert{VoteInfo: &rctypes.RoundInfo{Version: 1, RoundNumber: 1 << 20, ParentRoundNumber: 1<<20 - 1, Epoch: 9, Timestamp: 1 << 40, CurrentRootHash: h},
			LedgerCommitInfo: &types.UnicitySeal{Version: 1, NetworkID: 3, RootChainRoundNumber: 1 << 20, Epoch: 9, Timestamp: 1 << 40, PreviousHash: h, Hash: h}, Signatures: map[string]hex.Bytes{}}
		tc := &rctypes.TimeoutCert{Timeout: rctypes.NewTimeout(1<<20+2, 9, qc), Signatures: map[string]*rctypes.TimeoutVote{}}
		for i := range test.members {
			id := fmt.Sprintf("16Uiu2HAm%044d", i) // the length of a node identifier
			qc.Signatures[id] = sig()
			tc.Signatures[id] = &rctypes.TimeoutVote{HqcRound: 1 << 20, Signature: sig()}
		}
		raw, err := types.Cbor.Marshal(tc)
		require.NoError(t, err)
		t.Logf("%d members: %d bytes", test.members, len(raw))
		require.Less(t, len(raw), test.limit)
	}
}
