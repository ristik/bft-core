package storage

import (
	"bytes"
	"errors"
	"fmt"

	"go.etcd.io/bbolt"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// signerTransferredDBVersion is the version of a root store whose signing state was transferred out to another home. An executable that
// predates the transfer knows no such version and refuses the store, so it cannot sign from the state that left.
const signerTransferredDBVersion = checkpointFollowerDBVersion + 1

var (
	signerTransferredKey = []byte("custody/signer-transferred")
	signerPackageKey     = []byte("custody/signer-package")

	// ErrSignerTransferred is returned by every path that would sign from a root store whose signing state was transferred out.
	ErrSignerTransferred = errors.New("the signing state of this root store was transferred out: it signs nothing")
)

// SignerTransferred returns the destination home the store's signing state was transferred to, or zero.
func (db BoltDB) SignerTransferred() (dest [32]byte, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		if raw := meta.Get(signerTransferredKey); raw != nil {
			if len(raw) != len(dest) {
				return errors.New("invalid signer transfer marker")
			}
			copy(dest[:], raw)
		}
		return nil
	})
	return dest, err
}

// SigningState is a root store's authoritative signing state: the epoch of its safety record and the rounds there, the proposal
// reservation and every recorded decision.
type SigningState struct {
	Epoch uint64
	// FirstRound is the round the store's epoch starts its voting at: the genesis round, or the installed epoch anchor's slot; a store
	// whose voted round is not above it never voted in its epoch
	FirstRound        uint64
	HighestVotedRound uint64
	HighestQcRound    uint64
	// HighQC is the certificate of HighestQcRound when a retained block carries it (the key's lock)
	HighQC []byte
	// RoundTC is the last timeout certificate kept with a signature.
	RoundTC  []byte
	Proposal ProposalRecord
	// LastVote is the complete message of the vote (or timeout) the store kept beside the marks, nil when it keeps none, and LastVoteKind its
	// kind. It is what a signing decision reads to see whether the message of a slot is still there; the Decisions carry every one retained.
	LastVote     []byte
	LastVoteKind VoteType
	Decisions    []RecordedDecision
	// CheckedRound is the local voted mark whose exact decision rows were read.
	CheckedRound uint64
}

// MarkOf is the highest round this root recorded signing in epoch, and whether the retained state can order a certificate of that epoch at all.
// A safety record is bound to one epoch: the epoch of its installed anchor, or the genesis epoch for a store that installed none. The mark belongs
// to that epoch alone, the genesis one included -- comparing a round of another epoch with it would order two epochs by one number (#1611).
func (s SigningState) MarkOf(epoch uint64) (uint64, bool) {
	return s.HighestVotedRound, s.Epoch != 0 && s.Epoch == epoch
}

// RecordedDecision is one decision of the decisions bucket.
type RecordedDecision struct {
	Kind         DecisionKind
	Epoch, Round uint64
	Statement    []byte
	Message      []byte
}

// SignerPackage returns the transfer package recorded for the fenced store (nil before one was recorded).
func (db BoltDB) SignerPackage() (pkg []byte, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		if raw := tx.Bucket(bucketMetadata).Get(signerPackageKey); raw != nil {
			pkg = bytes.Clone(raw)
		}
		return nil
	})
	return pkg, err
}

// RecordSignerPackage records the transfer package built from the fenced state, before the key is erased from the home: an interrupted
// export resumes with exactly this package.
func (db BoltDB) RecordSignerPackage(destination [32]byte, pkg []byte) error {
	return db.signingDB().Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if !bytes.Equal(meta.Get(signerTransferredKey), destination[:]) {
			return fmt.Errorf("%w: the store is not fenced for this destination", ErrSignerTransferred)
		}
		if raw := meta.Get(signerPackageKey); raw != nil {
			if bytes.Equal(raw, pkg) {
				return nil
			}
			return errors.New("another transfer package is already recorded")
		}
		return meta.Put(signerPackageKey, pkg)
	})
}

// FenceSignerTransfer fences the store's signing state for transfer to one destination home and returns the state, read in the same
// transaction. The store signs nothing afterwards: the marker refuses a signer, the proposal record covers every slot, and the version keeps an
// older executable from opening the store at all. It is idempotent for the same destination, so an interrupted transfer is resumed; a different
// destination is refused, since the first package may already have been delivered.
func (db BoltDB) FenceSignerTransfer(destination [32]byte) (st SigningState, err error) {
	if destination == ([32]byte{}) {
		return st, errors.New("a signer transfer needs a destination home")
	}
	err = db.signingDB().Update(func(tx *bbolt.Tx) error {
		meta, safety := tx.Bucket(bucketMetadata), tx.Bucket(bucketSafety)
		if meta == nil || safety == nil {
			return errNoSafetyBucket
		}
		if raw := meta.Get(signerTransferredKey); raw != nil {
			if !bytes.Equal(raw, destination[:]) {
				return fmt.Errorf("%w: to another destination home", ErrSignerTransferred)
			}
		} else {
			// read the proposal reservation before it is fenced. A store that never adopted the proposal fence cannot say which slots its
			// key signed: it is refused (running the root once adopts the fence) rather than transferred as an empty reservation.
			prior, err := readProposalRecord(safety)
			if err != nil {
				return err
			}
			if err := meta.Put(signerTransferredKey, destination[:]); err != nil {
				return err
			}
			if err := meta.Put(transferredProposalKey, encodeProposal(prior)); err != nil {
				return err
			}
			if err := writeProposalRecord(safety, ProposalRecord{Epoch: ^uint64(0), Round: ^uint64(0)}); err != nil {
				return err
			}
			if err := setVersion(tx, signerTransferredDBVersion); err != nil {
				return err
			}
		}
		if err := readSigningState(tx, &st); err != nil {
			return err
		}
		return db.completeSigningLock(&st)
	})
	return st, err
}

// PeekSigningState reads the store's signing state without fencing it, so that the store can be judged before anything is changed.
func (db BoltDB) PeekSigningState() (SigningState, error) {
	return db.peekSigningState(readSigningState)
}

// PeekSigningSummary reads the safety metadata and kept vote without retaining
// any decision history. When audit is true, it also reads both decision keys
// at the local voted mark in the same transaction.
func (db BoltDB) PeekSigningSummary(audit bool) (SigningState, error) {
	return db.peekSigningState(func(tx *bbolt.Tx, st *SigningState) error {
		if err := readSigningSummary(tx, st); err != nil {
			return err
		}
		if audit {
			return readMarkedDecisions(tx, st)
		}
		return nil
	})
}

func (db BoltDB) peekSigningState(read func(*bbolt.Tx, *SigningState) error) (st SigningState, err error) {
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		if tx.Bucket(bucketMetadata) == nil || tx.Bucket(bucketSafety) == nil {
			return errNoSafetyBucket
		}
		if err := read(tx, &st); err != nil {
			return err
		}
		if tx.Bucket(bucketMetadata).Get(transferredProposalKey) == nil {
			var err error
			if st.Proposal, err = readProposalRecord(tx.Bucket(bucketSafety)); err != nil {
				return err
			}
		}
		return db.completeSigningLock(&st)
	})
	return st, err
}

func (db BoltDB) completeSigningLock(st *SigningState) error {
	if db.signing == nil || len(st.HighQC) != 0 {
		return nil
	}
	return db.db.View(func(tx *bbolt.Tx) error { return readHighQC(tx, st) })
}

var transferredProposalKey = []byte("custody/transferred-proposal")

func encodeProposal(p ProposalRecord) []byte {
	raw, _ := types.Cbor.Marshal(p)
	return raw
}

func readSigningState(tx *bbolt.Tx, st *SigningState) error {
	if err := readSigningSummary(tx, st); err != nil {
		return err
	}
	st.RoundTC = bytes.Clone(tx.Bucket(bucketSafety).Get(keyRoundTC))
	return scanSigningDecisions(tx, func(k, statement, message []byte) {
		st.Decisions = append(st.Decisions, RecordedDecision{Kind: DecisionKind(k[0]), Epoch: beUint64(k[1:9]), Round: beUint64(k[9:17]),
			Statement: bytes.Clone(statement), Message: bytes.Clone(message)})
	})
}

func readSigningSummary(tx *bbolt.Tx, st *SigningState) error {
	safety := tx.Bucket(bucketSafety)
	st.Epoch, st.FirstRound = 1, rctypes.GenesisRootRound // a store that installed no successor anchor signs in the genesis epoch
	if data := safety.Get(keyEpochAnchor); data != nil {
		var a rctypes.EpochAnchor
		if err := types.Cbor.Unmarshal(data, &a); err != nil {
			return fmt.Errorf("%w: the epoch anchor does not decode: %w", ErrCorruptSigningState, err)
		}
		st.Epoch, st.FirstRound = a.Epoch, a.Slot
	}
	var err error
	if st.HighestVotedRound, err = readUint64(safety, keyHighestVoted); err != nil {
		return err
	}
	if st.HighestQcRound, err = readUint64(safety, keyHighestQc); err != nil {
		return err
	}
	if raw := tx.Bucket(bucketMetadata).Get(transferredProposalKey); raw != nil {
		if err := types.Cbor.Unmarshal(raw, &st.Proposal); err != nil {
			return err
		}
	}
	if err := readHighQC(tx, st); err != nil {
		return err
	}
	if votes := tx.Bucket(bucketVotes); votes != nil {
		if k, v := votes.Cursor().Seek(keyVote); bytes.Equal(k, keyVote) && v != nil {
			var stored VoteStore
			if err := types.Cbor.Unmarshal(v, &stored); err != nil {
				return fmt.Errorf("%w: %w", ErrCorruptVote, err)
			}
			if stored.VoteType != VoteMsg && stored.VoteType != TimeoutVoteMsg {
				return fmt.Errorf("%w: unsupported vote kind %d", ErrCorruptVote, stored.VoteType)
			}
			st.LastVote, st.LastVoteKind = bytes.Clone(stored.VoteMsg), stored.VoteType
		}
	}
	return nil
}

// readMarkedDecisions reads the vote and timeout at the mark in the same
// verified transaction as the safety summary. An absent row may be legitimate
// (a mark advanced without a decision); the caller checks the kept message.
func readMarkedDecisions(tx *bbolt.Tx, st *SigningState) error {
	st.CheckedRound = st.HighestVotedRound
	bucket := tx.Bucket(bucketDecisions)
	if bucket == nil {
		return nil
	}
	for _, kind := range []DecisionKind{DecisionVote, DecisionTimeout} {
		key := decisionKey(kind, st.Epoch, st.CheckedRound)
		if value := bucket.Get(key); value != nil {
			statement, message, err := checkedDecisionParts(key, value)
			if err != nil {
				return err
			}
			st.Decisions = append(st.Decisions, RecordedDecision{Kind: kind, Epoch: st.Epoch, Round: st.CheckedRound, Statement: bytes.Clone(statement), Message: bytes.Clone(message)})
		}
	}
	return nil
}

func checkedDecisionParts(key, value []byte) ([]byte, []byte, error) {
	if len(key) != 17 || (DecisionKind(key[0]) != DecisionVote && DecisionKind(key[0]) != DecisionTimeout) {
		return nil, nil, fmt.Errorf("%w: key %x", ErrCorruptDecision, key)
	}
	statement, message, err := decisionParts(value)
	if err != nil || len(statement) == 0 || len(message) == 0 {
		return nil, nil, fmt.Errorf("%w: key %x", ErrCorruptDecision, key)
	}
	return statement, message, nil
}

// ScrubSigningDecisions checks a bounded batch of immutable retained rows.
// A nil continuation means the sweep reached the end; the next sweep starts
// at the beginning, covering inserts behind the previous cursor as well.
func (db BoltDB) ScrubSigningDecisions(after []byte, limit int) (next []byte, err error) {
	if limit <= 0 || limit > 1024 {
		return nil, errors.New("invalid signing scrub batch size")
	}
	err = db.signingDB().View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket(bucketDecisions)
		if bucket == nil {
			if db.signing != nil {
				return fmt.Errorf("%w: missing decisions bucket", ErrCorruptDecision)
			}
			return nil
		}
		c := bucket.Cursor()
		key, value := c.First()
		if after != nil {
			key, value = c.Seek(after)
			if bytes.Equal(key, after) {
				key, value = c.Next()
			}
		}
		for i := 0; key != nil && i < limit; i++ {
			next = bytes.Clone(key)
			if _, _, err := checkedDecisionParts(key, value); err != nil {
				return err
			}
			key, value = c.Next()
		}
		if key == nil {
			next = nil
		}
		return nil
	})
	return next, err
}

// scanSigningDecisions checks the full retained inventory synchronously for
// transfer. A visitor must copy the transaction-owned slices it retains.
func scanSigningDecisions(tx *bbolt.Tx, visit func(k, statement, message []byte)) error {
	decisions := tx.Bucket(bucketDecisions)
	if decisions == nil {
		return nil
	}
	return decisions.ForEach(func(k, v []byte) error {
		statement, message, err := checkedDecisionParts(k, v)
		if err != nil {
			return err
		}
		if visit != nil {
			visit(k, statement, message)
		}
		return nil
	})
}

func beUint64(b []byte) uint64 {
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v
}

// readHighQC finds the certificate of the store's highest QC round among the retained blocks.
func readHighQC(tx *bbolt.Tx, st *SigningState) error {
	blocks := tx.Bucket(bucketBlocks)
	if blocks == nil || st.HighestQcRound == 0 {
		return nil
	}
	return blocks.ForEach(func(_, v []byte) error {
		if st.HighQC != nil {
			return nil
		}
		var b ExecutedBlock
		if err := types.Cbor.Unmarshal(v, &b); err != nil {
			return err
		}
		for _, qc := range []*rctypes.QuorumCert{b.Qc, b.CommitQc, qcOf(b.BlockData)} {
			if qc != nil && qc.VoteInfo != nil && qc.VoteInfo.RoundNumber == st.HighestQcRound && qc.VoteInfo.Epoch == st.Epoch {
				raw, err := types.Cbor.Marshal(qc)
				if err != nil {
					return err
				}
				st.HighQC = raw
				return nil
			}
		}
		return nil
	})
}

func qcOf(b *rctypes.BlockData) *rctypes.QuorumCert {
	if b == nil {
		return nil
	}
	return b.Qc
}
