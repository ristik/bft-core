package signerjournal

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-go-base/types"
	"go.etcd.io/bbolt"

	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
)

// One signing decision, one journal transaction (bft-core#1602, option 2). A scheme 2 vote or timeout of a checkpoint-started root used to
// cost a journal transaction for every signature it carries (SignConsensus records each raw signature before returning it) and one more for
// the decision. DecideVote and DecideTimeout build the message inside this package, sign it with the fenced key into local variables, and
// commit the decision, its marks and the history floor in one transaction. Nothing they sign leaves the package before that transaction and
// the fence update both succeeded, and what they return is the recorded message.
//
// They write no raw-signature records: a decision's signatures live only in its recorded message, so nothing of a decision is ever a cached
// result SignConsensus could hand out. A retry finds the decision itself. Scheme 2 vote and timeout preimages are domain-separated and signed
// only by these builders on this path.
//
// The history floor (Header.MaxEpoch) is the maximum epoch over every committed decision (a decision committed and never released because a
// crash followed counts), every proposal reservation, every SignConsensus record, every IssueView record and every IssueAssembly record. A
// decision that is refused or rolls back contributes nothing: nothing of it left the package, so no one saw a signature in its epoch.

// VoteInput is a scheme 2 vote to decide: the unsigned vote message as the safety module built it, the epoch's signing configuration, and the
// certificate the vote locks on (the block's QC; nil for the anchored first vote of an epoch). It is plain data.
type VoteInput struct {
	_      struct{}             `cbor:",toarray"`
	Config votesig.Config       // the vote's epoch's signing configuration
	Vote   *abdrc.VoteMsg       // unsigned: no signature of any kind, and no endorsement
	Lock   *drctypes.QuorumCert // the block's QC
	// LastTC is the timeout certificate the vote's round was entered by, nil if it was none. It is kept with the vote.
	LastTC *drctypes.TimeoutCert
}

// TimeoutInput is a scheme 2 timeout to decide: the unsigned timeout message and its epoch's signing configuration. It is plain data.
type TimeoutInput struct {
	_       struct{}          `cbor:",toarray"`
	Config  votesig.Config    // the timeout's epoch's signing configuration
	Timeout *abdrc.TimeoutMsg // unsigned
}

var (
	// ErrDecisionInput is returned, before anything is signed, for an input this path does not take: a message that already carries a
	// signature, a vote that endorses a trust-base entry (it keeps the verified endorsement path), or one whose slot is not complete.
	ErrDecisionInput = errors.New("the decision input is not an unsigned scheme 2 message this path signs")
	// ErrSlotEpoch is returned, before anything is signed, when the admitted epoch is not the epoch of the decision's slot.
	ErrSlotEpoch = errors.New("the admitted epoch is not the decision's epoch")
	// ErrBelowLock is returned for a timeout whose high QC is below the epoch's recorded QC round: a vote that raised the lock was recorded
	// after the timeout was checked.
	ErrBelowLock = errors.New("the timeout's high QC is below the signer journal's QC round")
)

// snapshot is an owned deep copy of v: what the caller still holds is never read again, so nothing the caller (or admit) changes after the
// call starts can separate the slot that is checked from the bytes that are signed.
func snapshot[T any](v *T) (*T, error) {
	raw, err := types.Cbor.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecisionInput, err)
	}
	var out T
	if err := types.Cbor.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecisionInput, err)
	}
	return &out, nil
}

// DecideVote signs and records one scheme 2 vote. It returns the statement and the message recorded for the vote's slot: the vote it signed,
// or the vote recorded first with the same statement. A different statement at the slot is ErrDecisionConflict, a round at or below the
// epoch's voted round ErrBelowMark; both commit nothing. The marks raised are those of the ordinary vote: the voted round to the slot round,
// the QC round to the parent round with the lock certificate. The attached high QC raises nothing.
func (j *Journal) DecideVote(admit Admit, in VoteInput) (statement, message []byte, err error) {
	// the fields the encoding leaves out are checked on the input itself, before the snapshot drops them
	if !unsignedVote(in.Vote) {
		return nil, nil, ErrDecisionInput
	}
	own, err := snapshot(&in)
	if err != nil {
		return nil, nil, err
	}
	v := own.Vote
	if !unsignedVote(v) {
		return nil, nil, ErrDecisionInput
	}
	slot := slotOf(DecisionVote, v.VoteInfo.Epoch, v.VoteInfo.RoundNumber)
	if statement, err = abdrc.VoteDecisionStatement(own.Config, v.VoteInfo, v.LedgerCommitInfo, nil); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrDecisionInput, err)
	}
	tc, err := encodeTC(own.LastTC)
	if err != nil {
		return nil, nil, err
	}
	raises := []MarkRaise{{Voted: slot.round, QCRound: v.VoteInfo.ParentRoundNumber, TC: tc}}
	if own.Lock != nil && own.Lock.VoteInfo != nil {
		qc, err := types.Cbor.Marshal(own.Lock)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", ErrDecisionInput, err)
		}
		raises = append(raises, MarkRaise{QCRound: own.Lock.GetRound(), QC: qc})
	}
	message, err = j.decide(admit, slot, statement, raises, nil, func() ([]byte, error) {
		if err := v.SignDomainBound(j.key, own.Config); err != nil {
			return nil, err
		}
		v.Envelope = own.Config.Envelope()
		return types.Cbor.Marshal(v)
	})
	if err != nil {
		return nil, nil, err
	}
	return statement, message, nil
}

// DecideTimeout signs and records one scheme 2 timeout. It returns the statement and the message recorded for the slot: the timeout it signed,
// or the timeout recorded first with the same statement, which the caller releases whole (its high QC certificate and last TC are not in the
// statement). Inside the transaction it re-checks the timeout against the epoch's marks: the round at least the voted round, and the high QC
// round at least the QC round (ErrBelowLock), so a lock raised after the caller's check is never timed out below.
func (j *Journal) DecideTimeout(admit Admit, in TimeoutInput) (statement, message []byte, err error) {
	if in.Timeout == nil || len(in.Timeout.Signature) != 0 || in.Timeout.Scheme != 0 {
		return nil, nil, ErrDecisionInput
	}
	own, err := snapshot(&in)
	if err != nil {
		return nil, nil, err
	}
	t := own.Timeout
	if t == nil || t.Timeout == nil || len(t.Signature) != 0 || t.Scheme != 0 {
		return nil, nil, ErrDecisionInput
	}
	slot := slotOf(DecisionTimeout, t.Timeout.Epoch, t.Timeout.Round)
	if statement, err = t.Preimage(own.Config); err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrDecisionInput, err)
	}
	hqc := t.Timeout.GetHqcRound()
	recheck := func(m Marks) error {
		if hqc < m.QCRound {
			return fmt.Errorf("%w: high QC round %d, QC round %d", ErrBelowLock, hqc, m.QCRound)
		}
		return nil
	}
	tc, err := encodeTC(t.LastTC)
	if err != nil {
		return nil, nil, err
	}
	message, err = j.decide(admit, slot, statement, []MarkRaise{{Voted: slot.round, TC: tc}}, recheck, func() ([]byte, error) {
		if err := t.SignDomainBound(j.key, own.Config); err != nil {
			return nil, err
		}
		return types.Cbor.Marshal(t)
	})
	if err != nil {
		return nil, nil, err
	}
	return statement, message, nil
}

func encodeTC(tc *drctypes.TimeoutCert) ([]byte, error) {
	if tc == nil {
		return nil, nil
	}
	raw, err := types.Cbor.Marshal(tc)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrDecisionInput, err)
	}
	return raw, nil
}

// unsignedVote reports whether v is a vote this path signs: complete, with no signature of any kind and no endorsement.
func unsignedVote(v *abdrc.VoteMsg) bool {
	return v != nil && v.VoteInfo != nil && v.LedgerCommitInfo != nil && len(v.Signature) == 0 && len(v.SealSignature) == 0 && v.UTB == nil &&
		v.Envelope == 0 && v.Scheme == 0
}

type decisionSlot struct {
	kind         DecisionKind
	epoch, round uint64
}

func slotOf(kind DecisionKind, epoch, round uint64) decisionSlot {
	return decisionSlot{kind: kind, epoch: epoch, round: round}
}

// afterDecisionSigned, when set (by this package's tests only), runs after a decision is signed and before its write: two callers of one
// slot can both pass the first read there, and only the write's own check decides between them.
var afterDecisionSigned func()

// decide is the one transaction of a decision. Under the section (gate, usability, admission, history floor) it refuses an admitted epoch
// that is not the slot's before anything is signed. A slot already recorded with the same statement returns the recorded message and signs
// nothing; otherwise sign makes the message into local variables, and one write re-checks the slot and the marks, records the decision with
// its raises and advances the floor. The message is returned only after the write and the fence update both succeeded.
func (j *Journal) decide(admit Admit, slot decisionSlot, statement []byte, raises []MarkRaise, recheck func(Marks) error, sign func() ([]byte, error)) (recorded []byte, err error) {
	if slot.epoch == 0 || len(statement) == 0 {
		return nil, ErrDecisionInput
	}
	err = j.section(admit, func(epoch uint64) error {
		if epoch != slot.epoch {
			return fmt.Errorf("%w: admitted %d, slot %d", ErrSlotEpoch, epoch, slot.epoch)
		}
		// a recorded decision is the answer: nothing is signed again for it
		prior, priorMessage, err := j.SignedDecision(slot.kind, slot.epoch, slot.round)
		if err != nil {
			return err
		}
		if prior != nil {
			if !bytes.Equal(prior, statement) {
				return fmt.Errorf("%w: kind %d epoch %d round %d", ErrDecisionConflict, slot.kind, slot.epoch, slot.round)
			}
			recorded = priorMessage
			return nil
		}
		message, err := sign()
		if err != nil {
			return err
		}
		if afterDecisionSigned != nil {
			afterDecisionSigned()
		}
		return j.writeDecision(func(h Header) error { return h.signable(epoch) }, func(tx *bbolt.Tx, h *Header) error {
			b := tx.Bucket(bucketDecisions)
			key := decisionKey(slot.kind, slot.epoch, slot.round)
			m, err := readMarks(tx, slot.epoch)
			if err != nil {
				return err
			}
			if v := b.Get(key); v != nil {
				// recorded since the read above: the first one is the decision, and this one's signatures are dropped with the frame
				prior, priorMessage, err := splitDecision(v)
				if err != nil {
					return err
				}
				if !bytes.Equal(prior, statement) {
					return fmt.Errorf("%w: kind %d epoch %d round %d", ErrDecisionConflict, slot.kind, slot.epoch, slot.round)
				}
				recorded = priorMessage
				return errNoChange
			}
			if slot.round < m.Voted || (slot.kind == DecisionVote && slot.round == m.Voted && slot.round != 0) {
				return fmt.Errorf("%w: kind %d epoch %d round %d, voted through round %d", ErrBelowMark, slot.kind, slot.epoch, slot.round, m.Voted)
			}
			if recheck != nil {
				if err := recheck(m); err != nil {
					return err
				}
			}
			if err := b.Put(key, decisionValue(statement, message)); err != nil {
				return err
			}
			voted := m.Voted
			m.Voted = max(m.Voted, slot.round)
			for _, r := range raises {
				if _, err := keepRoundTC(tx, r, voted); err != nil {
					return err
				}
				m.raise(r)
			}
			h.MaxEpoch = max(h.MaxEpoch, slot.epoch)
			recorded = message
			return writeMarks(tx, slot.epoch, m)
		})
	})
	if errors.Is(err, errNoChange) {
		err = nil
	}
	if err != nil {
		return nil, err
	}
	return recorded, nil
}
