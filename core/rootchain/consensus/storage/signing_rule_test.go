package storage

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func TestBindSigningRule(t *testing.T) {
	rule, other := []byte{1, 2}, []byte{1, 3}
	open := func(t *testing.T) (BoltDB, string) {
		file := filepath.Join(t.TempDir(), "root.db")
		db, err := NewBoltStorage(file, WithNoSync())
		require.NoError(t, err)
		return db, file
	}

	t.Run("a fresh database", func(t *testing.T) {
		db, file := open(t)
		require.NoError(t, db.BindSigningRule(rule))
		require.NoError(t, db.SetHighestVotedRound(9))
		require.NoError(t, db.Close())

		db, err := NewBoltStorage(file, WithNoSync())
		require.NoError(t, err)
		defer func() { _ = db.Close() }()
		require.NoError(t, db.BindSigningRule(rule), "the same rule, with the signing state it has now")
		require.ErrorIs(t, db.BindSigningRule(other), ErrSigningRule)
		require.ErrorIs(t, db.BindSigningRule(nil), ErrSigningRule, "a chain without a rule")
		version, err := db.getVersion()
		require.NoError(t, err)
		require.NotEqual(t, currentDBVersion, version, "an executable that does not know the mark refuses the database")
	})

	t.Run("without a rule nothing is written", func(t *testing.T) {
		db, _ := open(t)
		defer func() { _ = db.Close() }()
		stats := db.db.Stats()
		before := stats.TxStats.GetWrite()
		require.NoError(t, db.BindSigningRule(nil))
		stats = db.db.Stats()
		require.Equal(t, before, stats.TxStats.GetWrite())
		version, err := db.getVersion()
		require.NoError(t, err)
		require.Equal(t, currentDBVersion, version)
	})

	for name, use := range map[string]func(BoltDB) error{
		"a vote round":       func(db BoltDB) error { return db.SetHighestVotedRound(rctypes.GenesisRootRound + 1) },
		"a signing decision": func(db BoltDB) error { return db.RecordSignedDecision(DecisionTimeout, 1, 2, []byte{1}, []byte{2}) },
		"a proposal":         func(db BoltDB) error { return db.ReserveProposal(ProposalRecord{Epoch: 1, Round: 2}) },
		"a legacy proposal fence": func(db BoltDB) error {
			if err := db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Delete(keyProposalRecord) }); err != nil {
				return err
			}
			return db.FenceLegacyProposals(1)
		},
		"an unfenced legacy database": func(db BoltDB) error {
			return db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Delete(keyProposalRecord) })
		},
		"an epoch anchor": func(db BoltDB) error {
			return db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketSafety).Put(keyEpochAnchor, []byte{1}) })
		},
		"a block": func(db BoltDB) error {
			return db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketBlocks).Put([]byte{1}, []byte{1}) })
		},
		"a vote": func(db BoltDB) error {
			return db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketVotes).Put(keyVote, []byte{1}) })
		},
		"a timeout certificate": func(db BoltDB) error {
			return db.db.Update(func(tx *bbolt.Tx) error { return tx.Bucket(bucketCertificates).Put(keyTimeoutCert, []byte{1}) })
		},
	} {
		t.Run("used without a rule: "+name, func(t *testing.T) {
			db, _ := open(t)
			defer func() { _ = db.Close() }()
			require.NoError(t, use(db))
			require.ErrorIs(t, db.BindSigningRule(rule), ErrSigningRule)
			require.NoError(t, db.BindSigningRule(nil), "it goes on as it was")
		})
	}
}
