package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
)

// DecisionKind separates the signing decisions a node makes in one round: a vote and a timeout are different statements,
// and the safety module signs at most one of each per (epoch, round).
type DecisionKind byte

const (
	DecisionVote    DecisionKind = 1
	DecisionTimeout DecisionKind = 2
)

var (
	bucketDecisions = []byte("decisions")

	// ErrDecisionConflict is returned when a different statement is already recorded for the same (epoch, round, kind).
	ErrDecisionConflict = errors.New("conflicting signing decision already recorded")
	// ErrDecisionEpoch refuses a new row outside the installed signing epoch.
	ErrDecisionEpoch = errors.New("decision outside the installed signing epoch")
	// ErrBelowMark refuses a new vote at or below the voted round or a new timeout below it.
	ErrBelowMark = errors.New("decision round conflicts with the highest voted round")
	// ErrEmptyDecision is returned for a decision recorded without its statement or without its signed message.
	ErrEmptyDecision = errors.New("decision needs a statement and a signed message")
	// ErrCorruptDecision is returned for a stored decision that cannot be split into statement and message.
	ErrCorruptDecision = errors.New("stored signing decision is corrupt")
	// ErrCorruptSigningState is a retained signing state that is present and self-contradictory: an anchor that does not decode, a mark that is
	// not one, or two stores that disagree about the epoch. Like ErrCorruptVote it is a state this store read and refused, not an I/O error.
	ErrCorruptSigningState = errors.New("the retained signing state is inconsistent")
)

func decisionKey(kind DecisionKind, epoch, round uint64) []byte {
	k := make([]byte, 0, 17)
	k = append(k, byte(kind))
	k = binary.BigEndian.AppendUint64(k, epoch)
	return binary.BigEndian.AppendUint64(k, round)
}

// decisionValue is the stored form: the length of the statement, the statement, then the complete signed message.
func decisionValue(statement, message []byte) []byte {
	v := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(statement)+len(message)), uint32(len(statement)))
	v = append(v, statement...)
	return append(v, message...)
}

// decisionParts returns views into the stored value. They are valid only as long
// as the caller holds the transaction that owns v.
func decisionParts(v []byte) (statement, message []byte, err error) {
	if len(v) < 4 {
		return nil, nil, ErrCorruptDecision
	}
	n := binary.BigEndian.Uint32(v)
	if uint64(n) > uint64(len(v)-4) {
		return nil, nil, ErrCorruptDecision
	}
	return v[4 : 4+n], v[4+n:], nil
}

func splitDecisionValue(v []byte) (statement, message []byte, err error) {
	statement, message, err = decisionParts(v)
	if err != nil {
		return nil, nil, err
	}
	return bytes.Clone(statement), bytes.Clone(message), nil
}

// SignedDecision returns the statement and the complete signed message recorded for (kind, epoch, round), or nils when there
// is none.
func (db BoltDB) SignedDecision(kind DecisionKind, epoch, round uint64) (statement, message []byte, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		b := tx.Bucket(bucketDecisions)
		if b == nil {
			return nil
		}
		v := b.Get(decisionKey(kind, epoch, round))
		if v == nil {
			return nil
		}
		var serr error
		statement, message, serr = splitDecisionValue(v)
		return serr
	})
	return statement, message, err
}

// Decision returns the statement recorded for (kind, epoch, round), or nil when there is none.
func (db BoltDB) Decision(kind DecisionKind, epoch, round uint64) ([]byte, error) {
	statement, _, err := db.SignedDecision(kind, epoch, round)
	return statement, err
}

// RecordSignedDecision durably records, in one transaction, the statement about to be released for (kind, epoch, round)
// together with the complete signed message that carries it (the vote or timeout with its HighQC and the signatures). The
// caller returns the message only after this call succeeded, so the message that left the node is always the one on disk and
// a restart can send it again. It is idempotent for the same statement (the message first recorded is kept) and returns
// ErrDecisionConflict, without writing, for a different one. The bucket is created on first use so that databases written
// before the scheme 2 signing existed need no migration.
//
// It returns the message recorded for the statement: message when the decision is new, and the message first recorded when the same
// statement was recorded before. The two can differ in what the statement does not sign (a vote's HighQC, a timeout's HighQC certificate
// and last TC), and only the recorded one may leave the node.
func (db BoltDB) RecordSignedDecision(kind DecisionKind, epoch, round uint64, statement, message []byte) (recorded []byte, err error) {
	if len(statement) == 0 || len(message) == 0 {
		return nil, ErrEmptyDecision
	}
	err = db.updateSigning(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketDecisions)
		if err != nil {
			return fmt.Errorf("creating bucket for decisions: %w", err)
		}
		key := decisionKey(kind, epoch, round)
		if v := b.Get(key); v != nil {
			prior, priorMessage, err := splitDecisionValue(v)
			if err != nil {
				return err
			}
			if !bytes.Equal(prior, statement) {
				return fmt.Errorf("%w: kind %d epoch %d round %d", ErrDecisionConflict, kind, epoch, round)
			}
			recorded = priorMessage
			return nil
		}
		recorded = message
		return b.Put(key, decisionValue(statement, message))
	})
	if err != nil {
		return nil, err
	}
	return recorded, nil
}

// RecordSignedDecisionWithRounds is RecordSignedDecision that also, in the same transaction, raises the voting rounds the decision implies
// (the highest QC round to qcRound and the highest voted round to votedRound, as SetHighestQcRound does; a mark never goes down) and
// stores the decision's signed message as the node's last vote (a vote or a timeout by kind, as WriteVote stores it). The decision, its
// rounds and its last vote are durable together, with one write, or none of them is; the caller returns the message only after this call
// succeeded. A decision already recorded with the same statement keeps its first message, which is then the last vote; a different
// statement is ErrDecisionConflict and writes nothing. It returns the recorded message, as RecordSignedDecision does.
func (db BoltDB) RecordSignedDecisionWithRounds(kind DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64) (recorded []byte, err error) {
	return db.recordDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound, false)
}

// MirrorJournalDecision copies only a fenced, recorded journal decision. A missing
// local row may lag its mark after a crash. The signing epoch must still match.
func (db BoltDB) MirrorJournalDecision(j *signerjournal.Journal, kind DecisionKind, epoch, round, qcRound, votedRound uint64) error {
	statement, message, err := j.SignedDecision(signerjournal.DecisionKind(kind), epoch, round)
	if err != nil {
		return err
	}
	_, err = db.recordDecisionWithRounds(kind, epoch, round, statement, message, qcRound, votedRound, true)
	return err
}

func checkDecisionEpoch(safety *bbolt.Bucket, epoch uint64) error {
	installed := rctypes.GenesisRootEpoch
	if raw := safety.Get(keyEpochAnchor); raw != nil {
		var a rctypes.EpochAnchor
		if err := types.Cbor.Unmarshal(raw, &a); err != nil {
			return fmt.Errorf("%w: decoding signing anchor: %w", ErrCorruptSigningState, err)
		}
		if err := a.IsValid(); err != nil {
			return fmt.Errorf("%w: invalid signing anchor: %w", ErrCorruptSigningState, err)
		}
		installed = a.Epoch
	}
	if epoch != installed {
		return fmt.Errorf("%w: got %d, installed %d", ErrDecisionEpoch, epoch, installed)
	}
	return nil
}

func (db BoltDB) recordDecisionWithRounds(kind DecisionKind, epoch, round uint64, statement, message []byte, qcRound, votedRound uint64, mirror bool) (recorded []byte, err error) {
	if len(statement) == 0 || len(message) == 0 {
		return nil, ErrEmptyDecision
	}
	voteType := VoteMsg
	switch kind {
	case DecisionVote:
	case DecisionTimeout:
		voteType = TimeoutVoteMsg
	default:
		return nil, fmt.Errorf("unknown decision kind %d", kind)
	}
	err = db.updateSigning(func(tx *bbolt.Tx) error {
		b, err := tx.CreateBucketIfNotExists(bucketDecisions)
		if err != nil {
			return fmt.Errorf("creating bucket for decisions: %w", err)
		}
		key := decisionKey(kind, epoch, round)
		recorded = message
		v := b.Get(key)
		if v != nil {
			prior, priorMessage, err := splitDecisionValue(v)
			if err != nil {
				return err
			}
			if !bytes.Equal(prior, statement) {
				return fmt.Errorf("%w: kind %d epoch %d round %d", ErrDecisionConflict, kind, epoch, round)
			}
			recorded = priorMessage
		}
		safety := tx.Bucket(bucketSafety)
		if safety == nil {
			return errNoSafetyBucket
		}
		hQC, err := readUint64(safety, keyHighestQc)
		if err != nil {
			return err
		}
		hVR, err := readUint64(safety, keyHighestVoted)
		if err != nil {
			return err
		}
		if v == nil {
			if err := checkDecisionEpoch(safety, epoch); err != nil {
				return err
			}
			// A timeout may follow a vote in the same round. A new vote must advance the mark.
			if !mirror && (round < hVR || (kind == DecisionVote && round == hVR)) {
				return fmt.Errorf("%w: kind %d epoch %d round %d, voted %d", ErrBelowMark, kind, epoch, round, hVR)
			}
			if err := b.Put(key, decisionValue(statement, message)); err != nil {
				return err
			}
		}
		if kind == DecisionVote {
			if err := db.keepVoteBlocks(tx, round); err != nil {
				return err
			}
		}
		if err := db.keepRoundTC(safety, votedRound, hVR); err != nil {
			return err
		}
		if err := writeUint64(safety, keyHighestQc, max(qcRound, hQC)); err != nil {
			return err
		}
		if err := writeUint64(safety, keyHighestVoted, max(votedRound, hVR)); err != nil {
			return err
		}
		last, err := types.Cbor.Marshal(VoteStore{VoteType: voteType, VoteMsg: recorded})
		if err != nil {
			return fmt.Errorf("vote info serialization failed: %w", err)
		}
		votes := tx.Bucket(bucketVotes)
		if votes == nil {
			return errNoVoteBucket
		}
		return votes.Put(keyVote, last)
	})
	if err != nil {
		return nil, err
	}
	if kind == DecisionVote {
		db.voteBlocks.release()
	}
	return recorded, nil
}

// LastWriteTx is the id of the store's last committed write transaction: it grows by one with every durable write.
func (db BoltDB) LastWriteTx() (id uint64, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		id = uint64(tx.ID())
		return nil
	})
	return id, err
}
