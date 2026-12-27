package storage

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"sync"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// keyRoundTC, in the safety bucket of the signing database, is the timeout certificate that led into the round of this root's highest signature.
// The chain database holds the last certificate too, but an unclean stop loses that one. The root would then stand in an earlier round, where its
// marks let it sign nothing any more.
var keyRoundTC = []byte("roundTC")

// RoundCertStore keeps the timeout certificate of a root's round with its signing records.
type RoundCertStore interface {
	// StageRoundTC names the certificate the current round was entered by, nil if it was no timeout certificate. The write that records a
	// signature for that round writes it too. Nothing is written until then.
	StageRoundTC(tc *rctypes.TimeoutCert)
	// RoundTC is the certificate written last, nil if there is none. It can be of a round far behind.
	RoundTC() (*rctypes.TimeoutCert, error)
}

type stagedRoundTC struct {
	mu sync.Mutex
	tc *rctypes.TimeoutCert
}

func (s *stagedRoundTC) set(tc *rctypes.TimeoutCert) {
	if s != nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.tc = tc
	}
}

// leadsTo is the staged certificate if it is that of the round before round, else nil.
func (s *stagedRoundTC) leadsTo(round uint64) *rctypes.TimeoutCert {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tc == nil || s.tc.Timeout == nil || s.tc.GetRound() == math.MaxUint64 || s.tc.GetRound()+1 != round {
		return nil
	}
	return s.tc
}

func (db BoltDB) StageRoundTC(tc *rctypes.TimeoutCert) { db.roundTC.set(tc) }

func (db BoltDB) RoundTC() (tc *rctypes.TimeoutCert, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketSafety)
		if b == nil {
			return errNoSafetyBucket
		}
		if raw := b.Get(keyRoundTC); raw != nil {
			if err := types.Cbor.Unmarshal(raw, &tc); err != nil {
				tc = nil
				return fmt.Errorf("decoding the timeout certificate of the signed round: %w", err)
			}
		}
		return nil
	})
	return tc, err
}

// keepRoundTC is the part of the transaction of a signature for round that keeps the certificate which led there. voted is the highest voted
// round before the signature: a repeated signature of an earlier round does not replace the certificate of a later one.
func (db BoltDB) keepRoundTC(safety *bbolt.Bucket, round, voted uint64) error {
	tc := db.roundTC.leadsTo(round)
	if db.boundary == nil || tc == nil || round < voted { // without a boundary database the chain database itself is synced
		return nil
	}
	if err := checkDecisionEpoch(safety, tc.Timeout.Epoch); err != nil {
		if errors.Is(err, ErrDecisionEpoch) {
			return nil
		}
		return err
	}
	raw, err := types.Cbor.Marshal(tc)
	if err != nil {
		return fmt.Errorf("serializing the timeout certificate of round %d: %w", tc.GetRound(), err)
	}
	if bytes.Equal(safety.Get(keyRoundTC), raw) {
		return nil
	}
	return safety.Put(keyRoundTC, raw)
}
