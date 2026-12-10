package storage

import (
	"bytes"
	"crypto/rand"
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
	homeIDKey            = []byte("custody/home-id")
	signerTransferredKey = []byte("custody/signer-transferred")

	// ErrSignerTransferred is returned by every path that would sign from a root store whose signing state was transferred out.
	ErrSignerTransferred = errors.New("the signing state of this root store was transferred out: it signs nothing")
)

// HomeID returns the identity of the root home this store belongs to, creating it on first use. A signer journal is bound to it, and a
// transfer package names the one home that may import it.
func (db BoltDB) HomeID() (id [32]byte, err error) {
	err = db.db.Update(func(tx *bbolt.Tx) error {
		meta := tx.Bucket(bucketMetadata)
		if meta == nil {
			return errors.New("missing root metadata bucket")
		}
		if raw := meta.Get(homeIDKey); raw != nil {
			if len(raw) != len(id) {
				return errors.New("invalid root home identity")
			}
			copy(id[:], raw)
			return nil
		}
		if _, err := rand.Read(id[:]); err != nil {
			return err
		}
		return meta.Put(homeIDKey, id[:])
	})
	return id, err
}

// SignerTransferred returns the destination home the store's signing state was transferred to, or zero.
func (db BoltDB) SignerTransferred() (dest [32]byte, err error) {
	err = db.db.View(func(tx *bbolt.Tx) error {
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
	Epoch             uint64
	HighestVotedRound uint64
	HighestQcRound    uint64
	Proposal          ProposalRecord
	Decisions         []RecordedDecision
}

// RecordedDecision is one decision of the decisions bucket.
type RecordedDecision struct {
	Kind         DecisionKind
	Epoch, Round uint64
	Statement    []byte
	Message      []byte
}

// FenceSignerTransfer fences the store's signing state for transfer to one destination home and returns the state, read in the same
// transaction. The store signs nothing afterwards: the marker refuses a signer, the proposal record covers every slot, and the version keeps an
// older executable from opening the store at all. It is idempotent for the same destination, so an interrupted transfer is resumed; a different
// destination is refused, since the first package may already have been delivered.
func (db BoltDB) FenceSignerTransfer(destination [32]byte) (st SigningState, err error) {
	if destination == ([32]byte{}) {
		return st, errors.New("a signer transfer needs a destination home")
	}
	err = db.db.Update(func(tx *bbolt.Tx) error {
		meta, safety := tx.Bucket(bucketMetadata), tx.Bucket(bucketSafety)
		if meta == nil || safety == nil {
			return errNoSafetyBucket
		}
		if raw := meta.Get(signerTransferredKey); raw != nil {
			if !bytes.Equal(raw, destination[:]) {
				return fmt.Errorf("%w: to another destination home", ErrSignerTransferred)
			}
		} else {
			if home := meta.Get(homeIDKey); bytes.Equal(home, destination[:]) {
				return errors.New("the destination is this store's own home")
			}
			// read the proposal reservation before it is fenced
			prior, err := readProposalRecord(safety)
			if err != nil && !errors.Is(err, ErrLegacyProposalStore) {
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
		return readSigningState(tx, &st)
	})
	return st, err
}

var transferredProposalKey = []byte("custody/transferred-proposal")

func encodeProposal(p ProposalRecord) []byte {
	raw, _ := types.Cbor.Marshal(p)
	return raw
}

func readSigningState(tx *bbolt.Tx, st *SigningState) error {
	safety := tx.Bucket(bucketSafety)
	st.Epoch = 1 // a store that installed no successor anchor signs in the genesis epoch
	if data := safety.Get(keyEpochAnchor); data != nil {
		var a rctypes.EpochAnchor
		if err := types.Cbor.Unmarshal(data, &a); err != nil {
			return err
		}
		st.Epoch = a.Epoch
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
	decisions := tx.Bucket(bucketDecisions)
	if decisions == nil {
		return nil
	}
	return decisions.ForEach(func(k, v []byte) error {
		if len(k) != 17 {
			return ErrCorruptDecision
		}
		statement, message, err := splitDecisionValue(v)
		if err != nil {
			return err
		}
		st.Decisions = append(st.Decisions, RecordedDecision{Kind: DecisionKind(k[0]), Epoch: beUint64(k[1:9]), Round: beUint64(k[9:17]),
			Statement: statement, Message: message})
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
