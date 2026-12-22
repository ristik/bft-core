package storage

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
)

// The evidence of H (bft-core#1381). An assignment-bearing endorsed Freeze records the digest of its candidate in the authenticated control
// state (ControlState.CandidateDigest); H executes only on a root that retains bytes of that digest. Every root also needs the successor body
// the Freeze names (NextBodyID): the committing vote, its certificate and the finalized trust-base entry are derived from it. A root that never
// executed the Freeze (it recovered from a committed head past it, or joined with a fresh database) holds neither. It fetches both from the
// other roots, content-addressed by the authenticated digest and body id over the witness protocol, before it executes or proposes H.

// IsCommitRecord reports whether data decodes as an ordered Commit (H) record: the only record whose execution needs the candidate.
func IsCommitRecord(data []byte) bool {
	r, err := decodeOrderedRecord(data)
	return err == nil && r.Kind == "commit"
}

// MaxCandidateBytes bounds a fetched candidate or body: both travel inside the Freeze companion, which is bounded the same.
const MaxCandidateBytes = 1 << 20

// EvidenceNeed is what a control's handoff needs that a store does not hold: the successor body (by BodyID) and, for an endorsed
// assignment-bearing Freeze, the candidate of Digest.
type EvidenceNeed struct {
	BodyID   []byte
	NeedBody bool
	Digest   []byte // nil: no candidate is needed (root-only, held, or not endorsed)
	// Held is retained v6 bytes of the bound digest whose v5 view is missing (an interrupted retention), found by a read-only lookup: they
	// need no fetch, and their view is promoted with the rest of the evidence (HandoffEvidenceNeedReadOnly).
	Held []byte
}

// Missing reports whether anything must be fetched.
func (n EvidenceNeed) Missing() bool { return n.NeedBody || len(n.Digest) != 0 }

// StagedEvidence is fetched evidence checked against the authenticated control it was fetched for: a body whose identity is BodyID and a
// candidate of Digest. It is not yet durable: during a recovery it is an overlay of the staging until the head is authenticated.
type StagedEvidence struct {
	BodyID, Digest  []byte
	Body, Candidate []byte
}

// Empty reports whether nothing was staged.
func (e StagedEvidence) Empty() bool { return len(e.Body) == 0 && len(e.Candidate) == 0 }

// HandoffEvidenceNeed is the evidence the handoff of control c needs from this store. An endorsed or committed control needs the body its
// record names; an endorsed one with a candidate digest also needs the candidate. A partial VR retention is repaired here from what the store
// already holds: the v5 view is derived from retained v6 bytes of the bound digest (an interrupted retention wrote the v6 bytes only); a v5
// view without its v6 bytes is reported missing, so the v6 bytes are fetched (#1381 review).
func (x *BlockStore) HandoffEvidenceNeed(c *handoffstate.ControlState) (EvidenceNeed, error) {
	return handoffEvidenceNeed(x.storage, c, true)
}

// HandoffEvidenceNeedReadOnly is HandoffEvidenceNeed for a control that is not yet authenticated (a recovery response's head): it writes
// nothing. A partial VR retention it finds is reported in Held, for the caller to promote once the head is authenticated (#1381 review).
func (x *BlockStore) HandoffEvidenceNeedReadOnly(c *handoffstate.ControlState) (EvidenceNeed, error) {
	return handoffEvidenceNeed(x.storage, c, false)
}

func handoffEvidenceNeed(src any, c *handoffstate.ControlState, repair bool) (EvidenceNeed, error) {
	if c == nil || (c.Phase != "endorsed" && c.Phase != "committed") || len(c.RecordBytes) == 0 {
		return EvidenceNeed{}, nil
	}
	r, err := decodeOrderedRecord(c.RecordBytes)
	if err != nil || len(r.NextBodyID) != 32 {
		return EvidenceNeed{}, nil
	}
	need := EvidenceNeed{BodyID: bytes.Clone(r.NextBodyID)}
	body, err := readHandoffBody(src, r.NextBodyID)
	if err != nil {
		return EvidenceNeed{}, err
	}
	need.NeedBody = len(body) == 0
	if c.Phase != "endorsed" || len(c.CandidateDigest) != 32 {
		return need, nil
	}
	held, derived, err := candidateHeld(src, r.NextBodyID, c.CandidateDigest, repair)
	if err != nil {
		return EvidenceNeed{}, err
	}
	if !held {
		need.Digest = bytes.Clone(c.CandidateDigest)
	}
	need.Held = derived
	return need, nil
}

func readHandoffBody(src any, id []byte) ([]byte, error) {
	if a, ok := src.(interface{ HandoffBody([]byte) ([]byte, error) }); ok {
		return a.HandoffBody(id)
	}
	return nil, nil
}

// candidateHeld reports whether src holds the committed candidate of digest for the body. A partial VR retention (v6 bytes without their v5
// view) is completed from the v6 bytes when repair is set; otherwise it is held, and the v6 bytes are returned for a later promotion.
func candidateHeld(src any, bodyID, digest []byte, repair bool) (held bool, derived []byte, err error) {
	if a, ok := src.(vrCandidateSource); ok {
		v6, err := a.HandoffVRCandidate(bodyID)
		if err != nil {
			return false, nil, errors.Join(ErrAssignmentHistory, err)
		}
		if len(v6) != 0 {
			cc, err := resolveCommittedCandidate(v6)
			if err != nil || !cc.vr || !bytes.Equal(cc.digest[:], digest) {
				return false, nil, fmt.Errorf("%w: the retained candidate v6 is not the one the endorsed Freeze bound", ErrAssignmentHistory)
			}
			v5, err := readCandidate(src, bodyID)
			if err != nil {
				return false, nil, err
			}
			if len(v5) == 0 {
				// an interrupted retention: the view is derived from the authenticated v6 bytes
				if !repair {
					return true, bytes.Clone(v6), nil
				}
				archive, ok := src.(interface{ StoreHandoffCandidate([]byte, []byte) error })
				if !ok {
					return false, nil, ErrAssignmentHistory
				}
				if err := archive.StoreHandoffCandidate(bodyID, cc.view); err != nil {
					return false, nil, err
				}
			} else if !bytes.Equal(v5, cc.view) {
				return false, nil, fmt.Errorf("%w: the retained v5 view is not the view of the retained candidate v6", ErrAssignmentHistory)
			}
			return true, nil, nil
		}
	}
	preimage, err := readCandidate(src, bodyID)
	if err != nil || len(preimage) == 0 {
		return false, nil, err
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return false, nil, err
	}
	// a v5 view whose v6 bytes are missing does not hash to a VR digest: missing, the v6 bytes are fetched
	return bytes.Equal(cc.digest[:], digest), nil, nil
}

func readCandidate(src any, bodyID []byte) ([]byte, error) {
	if a, ok := src.(candidateSource); ok {
		v, err := a.HandoffCandidate(bodyID)
		if err != nil {
			return nil, errors.Join(ErrAssignmentHistory, err)
		}
		return v, nil
	}
	return nil, nil
}

// CheckStagedEvidence checks fetched bytes against the need they were fetched for: the body is the one of the authenticated body id (its
// SHA-256 and its decoded identity), the candidate a committed candidate of the authenticated digest.
func CheckStagedEvidence(need EvidenceNeed, body, candidate []byte) (StagedEvidence, error) {
	e := StagedEvidence{BodyID: bytes.Clone(need.BodyID), Digest: bytes.Clone(need.Digest)}
	if len(body) != 0 {
		if len(body) > MaxCandidateBytes || !bytes.Equal(sha256Of(body), need.BodyID) {
			return StagedEvidence{}, fmt.Errorf("%w: the fetched bytes are not the successor body", ErrAssignmentEvidence)
		}
		rb, err := decodeRetainedBody(body)
		if err != nil || !bytes.Equal(rb.id, need.BodyID) {
			return StagedEvidence{}, fmt.Errorf("%w: the fetched successor body does not decode as the committed one", ErrAssignmentEvidence)
		}
		e.Body = bytes.Clone(body)
	}
	if len(candidate) != 0 {
		if len(candidate) > MaxCandidateBytes || len(need.Digest) != 32 {
			return StagedEvidence{}, ErrAssignmentEvidence
		}
		cc, err := resolveCommittedCandidate(candidate)
		if err != nil || !bytes.Equal(cc.digest[:], need.Digest) {
			return StagedEvidence{}, fmt.Errorf("%w: the fetched bytes are not the bound candidate", ErrAssignmentEvidence)
		}
		e.Candidate = bytes.Clone(candidate)
	}
	return e, nil
}

func sha256Of(b []byte) []byte { h := sha256.Sum256(b); return h[:] }

// RetainStagedEvidence makes checked evidence durable, for a control the store holds (a live parent) or once a recovered head that names it
// has been authenticated by the staging. Bytes conflicting with what is retained under the body id are refused by the store.
func (x *BlockStore) RetainStagedEvidence(e StagedEvidence) error {
	return RetainEvidenceIn(x.storage, e)
}

// RetainEvidenceIn is RetainStagedEvidence over a store's database.
func RetainEvidenceIn(db any, e StagedEvidence) error {
	if len(e.Body) != 0 {
		archive, ok := db.(interface{ StoreHandoffBody([]byte, []byte) error })
		if !ok {
			return ErrAssignmentHistory
		}
		if err := archive.StoreHandoffBody(e.BodyID, e.Body); err != nil {
			return err
		}
	}
	if len(e.Candidate) != 0 {
		return retainHandoffCandidate(db, e.BodyID, e.Candidate)
	}
	return nil
}

// EvidenceNeedIn is HandoffEvidenceNeed over a store's database.
func EvidenceNeedIn(db any, c *handoffstate.ControlState) (EvidenceNeed, error) {
	return handoffEvidenceNeed(db, c, true)
}

// ConflictsWith reports staged evidence that differs from what db already holds under its body id: the durable store keeps the first value
// and refuses another, so evidence that conflicts can never be promoted and must not be read by a staging in place of the durable value
// (#1381 review). Absent values are no conflict.
func (e StagedEvidence) ConflictsWith(db any) error {
	if len(e.Body) != 0 {
		held, err := readHandoffBody(db, e.BodyID)
		if err != nil {
			return err
		}
		if len(held) != 0 && !bytes.Equal(held, e.Body) {
			return fmt.Errorf("%w: another successor body is retained under the body id", ErrAssignmentHistory)
		}
	}
	if len(e.Candidate) != 0 {
		cc, err := resolveCommittedCandidate(e.Candidate)
		if err != nil {
			return err
		}
		v5, err := readCandidate(db, e.BodyID)
		if err != nil {
			return err
		}
		if len(v5) != 0 && !bytes.Equal(v5, cc.view) {
			return fmt.Errorf("%w: another candidate is retained under the body id", ErrAssignmentHistory)
		}
		if a, ok := db.(vrCandidateSource); ok && cc.vr {
			v6, err := a.HandoffVRCandidate(e.BodyID)
			if err != nil {
				return err
			}
			if len(v6) != 0 && !bytes.Equal(v6, e.Candidate) {
				return fmt.Errorf("%w: another candidate v6 is retained under the body id", ErrAssignmentHistory)
			}
		}
	}
	return nil
}

// Overlay is local with the staged evidence visible, read only: the recovery staging reads it as the replay will read the durable copy.
func (e StagedEvidence) Overlay(local PersistentStore) PersistentStore {
	if e.Empty() {
		return local
	}
	o := &evidenceOverlay{PersistentStore: local, id: string(e.BodyID), body: e.Body}
	if len(e.Candidate) != 0 {
		if cc, err := resolveCommittedCandidate(e.Candidate); err == nil {
			o.view = cc.view
			if cc.vr {
				o.v6 = e.Candidate
			}
		}
	}
	return o
}

type evidenceOverlay struct {
	PersistentStore
	id             string
	body, view, v6 []byte
}

// The overlay reads the durable value first and the staged one only where the database holds none: exactly what the replay will read once
// the staged evidence is promoted (staged evidence that conflicts with a durable value is refused before the staging, ConflictsWith).

func (o *evidenceOverlay) HandoffBody(id []byte) ([]byte, error) {
	held, err := readHandoffBody(o.PersistentStore, id)
	if err != nil || len(held) != 0 || string(id) != o.id {
		return held, err
	}
	return bytes.Clone(o.body), nil
}

func (o *evidenceOverlay) HandoffCandidate(id []byte) ([]byte, error) {
	held, err := readCandidate(o.PersistentStore, id)
	if err != nil || len(held) != 0 || string(id) != o.id {
		return held, err
	}
	return bytes.Clone(o.view), nil
}

func (o *evidenceOverlay) HandoffVRCandidate(id []byte) ([]byte, error) {
	var held []byte
	if a, ok := o.PersistentStore.(vrCandidateSource); ok {
		var err error
		if held, err = a.HandoffVRCandidate(id); err != nil {
			return nil, err
		}
	}
	if len(held) != 0 || string(id) != o.id {
		return held, nil
	}
	return bytes.Clone(o.v6), nil
}

func (o *evidenceOverlay) HandoffReceipts(id []byte) ([]byte, error) {
	if a, ok := o.PersistentStore.(interface{ HandoffReceipts([]byte) ([]byte, error) }); ok {
		return a.HandoffReceipts(id)
	}
	return nil, nil
}

// Recovery's memory store also consults the retained finalized freeze to
// check the staged execution. An unrelated staged candidate must not hide it.
func (o *evidenceOverlay) FinalizedFreeze(body []byte) (*FreezeEvidence, error) {
	if local, ok := o.PersistentStore.(interface {
		FinalizedFreeze([]byte) (*FreezeEvidence, error)
	}); ok {
		return local.FinalizedFreeze(body)
	}
	return nil, nil
}

// HandoffEvidence serves the retained evidence of the given hash to a root that needs it: the successor body (by its identity) or the committed
// candidate (by its digest) of a body some control of the block tree names (the committed root's or a pending block's). ErrWitnessUnavailable
// otherwise.
func (x *BlockStore) HandoffEvidence(hash [32]byte) ([]byte, error) {
	seen := map[string]struct{}{}
	for _, c := range x.tree().controls() {
		if c == nil || len(c.RecordBytes) == 0 {
			continue
		}
		r, err := decodeOrderedRecord(c.RecordBytes)
		if err != nil || len(r.NextBodyID) != 32 {
			continue
		}
		if _, ok := seen[string(r.NextBodyID)]; ok {
			continue
		}
		seen[string(r.NextBodyID)] = struct{}{}
		if bytes.Equal(r.NextBodyID, hash[:]) {
			if body, err := readHandoffBody(x.storage, r.NextBodyID); err == nil && len(body) != 0 && sha256.Sum256(body) == hash {
				return body, nil
			}
			continue
		}
		preimage, err := retainedCommittedPreimage(x, r.NextBodyID)
		if err != nil || len(preimage) == 0 {
			continue
		}
		if cc, err := resolveCommittedCandidate(preimage); err == nil && cc.digest == hash {
			return preimage, nil
		}
	}
	return nil, ErrWitnessUnavailable
}

// CommittedCandidateFor is the retained committed candidate (the v6 bytes on a VR handoff) of the endorsed control's digest, or nil when the
// control binds none or this store does not hold it: what a leader that lost its plan builds H from.
func (x *BlockStore) CommittedCandidateFor(c *handoffstate.ControlState) ([]byte, error) {
	bodyID, digest, ok := CommitEvidence(c)
	if !ok {
		return nil, nil
	}
	held, _, err := candidateHeld(x.storage, bodyID, digest, true)
	if err != nil || !held {
		return nil, err
	}
	return retainedCommittedPreimage(x, bodyID)
}

// controls are the control states of the root and of every uncommitted block.
func (bt *BlockTree) controls() []*handoffstate.ControlState {
	bt.m.Lock()
	defer bt.m.Unlock()
	out := []*handoffstate.ControlState{}
	if bt.root != nil && bt.root.data != nil {
		out = append(out, bt.root.data.ShardState.Control)
	}
	for _, b := range bt.allUncommittedNodes() {
		if b != nil {
			out = append(out, b.ShardState.Control)
		}
	}
	return out
}
