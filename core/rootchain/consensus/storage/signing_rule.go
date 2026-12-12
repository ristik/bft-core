package storage

import (
	"bytes"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

var (
	keySigningRule = []byte("signingRule")

	// ErrSigningRule refuses a database whose signing state belongs to another signing rule than the root is started with.
	ErrSigningRule = errors.New("the root database was written under another signing rule than this root is started with")
)

// boundDBVersion is the version of a database with a bound signing rule. An executable that does not know the marker knows only currentDBVersion and refuses
// the database, so it cannot sign with this state under the rule it was built for.
const boundDBVersion = currentDBVersion + 1

// BindSigningRule binds the signing state to a signing rule, named by the identity of the chain's pinned protocol tuple, before the first signature. The same
// rule is accepted again. Another one is refused, and so is a database that has been used without a rule: what its key signed then followed the default rule.
//
// Without a rule (nil: a chain that never names one) nothing is written, and only a database that is bound to one is refused.
func (db BoltDB) BindSigningRule(rule []byte) error {
	var bound []byte
	if err := db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return errNoSafetyBucket
		}
		bound = bytes.Clone(b.Get(keySigningRule))
		return nil
	}); err != nil {
		return err
	}
	switch {
	case bytes.Equal(bound, rule):
		return nil
	case bound != nil:
		return fmt.Errorf("%w: it is bound to the rule of protocol tuple %X, not %X", ErrSigningRule, bound, rule)
	}
	// The legacy rule cannot be changed after this root has stored chain
	// data, even when its signing state is now in a different file.
	if db.signing != nil {
		if err := db.db.View(func(tx *bbolt.Tx) error { return requireUnusedSigningState(tx, rule) }); err != nil {
			return err
		}
	}
	return db.signingDB().Update(func(tx *bbolt.Tx) error {
		if err := requireUnusedSigningState(tx, rule); err != nil {
			return err
		}
		if err := tx.Bucket(bucketSafety).Put(keySigningRule, rule); err != nil {
			return err
		}
		if tx.Bucket(bucketMetadata).Get(checkpointEntryKey) != nil {
			return nil // preserve the follower store's downgrade fence
		}
		return setVersion(tx, boundDBVersion)
	})
}

func requireUnusedSigningState(tx *bbolt.Tx, rule []byte) error {
	used, err := signingStateUsed(tx)
	if err == nil && used != "" {
		return fmt.Errorf("%w: it is bound to no rule and holds %s, the rule of protocol tuple %X needs a fresh database", ErrSigningRule, used, rule)
	}
	return err
}

// signingStateUsed names what a root has left in the database, empty for one that no root has run with.
func signingStateUsed(tx *bbolt.Tx) (string, error) {
	safety := tx.Bucket(bucketSafety)
	if safety == nil {
		return "", errNoSafetyBucket
	}
	for _, b := range []struct {
		name []byte
		what string
	}{{bucketBlocks, "blocks"}, {bucketDecisions, "signing decisions"}, {bucketVotes, "a vote"}, {bucketCertificates, "a certificate"}} {
		if bucket := tx.Bucket(b.name); bucket != nil {
			if k, _ := bucket.Cursor().First(); k != nil {
				return b.what, nil
			}
		}
	}
	if safety.Get(keyEpochAnchor) != nil {
		return "an epoch anchor", nil
	}
	voted, err := readUint64(safety, keyHighestVoted)
	if err != nil {
		return "", err
	}
	if voted != rctypes.GenesisRootRound {
		return fmt.Sprintf("the voted round %d", voted), nil
	}
	if p, err := readProposalRecord(safety); err != nil || p.Round != 0 {
		return "a proposal", nil
	}
	return "", nil
}
