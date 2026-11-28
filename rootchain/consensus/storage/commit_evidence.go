package storage

import (
	"bytes"
	"fmt"

	"github.com/unicitynetwork/bft-core/evmroot"
)

// The assignment evidence of H (bft-core#1381). An assignment-bearing endorsed Freeze records the digest of its candidate in the
// authenticated control state (ControlState.CandidateDigest); H executes only on a root that retains bytes of that digest. A root that
// never executed the Freeze (it recovered from a committed head past it, or joined with a fresh database) fetches them from the other
// roots, content-addressed by the digest over the witness protocol, before it executes H.

// IsCommitRecord reports whether data decodes as an ordered Commit (H) record: the only record whose execution needs the evidence.
func IsCommitRecord(data []byte) bool {
	r, err := decodeOrderedRecord(data)
	return err == nil && r.Kind == "commit"
}

// MaxCandidateBytes bounds a fetched candidate: a candidate travels inside its Freeze companion, which is bounded the same.
const MaxCandidateBytes = 1 << 20

// MissingCommitEvidence reports the candidate the endorsed control c binds for its H when this store does not retain bytes of its digest:
// the successor body id it is retained under and the digest. missing is false for any other control.
func (x *BlockStore) MissingCommitEvidence(c *evmroot.ControlState) (bodyID, digest []byte, missing bool, err error) {
	bodyID, digest, ok := CommitEvidence(c)
	if !ok {
		return nil, nil, false, nil
	}
	preimage, err := retainedCommittedPreimage(x, bodyID)
	if err != nil {
		return nil, nil, false, err
	}
	if len(preimage) == 0 {
		return bodyID, digest, true, nil
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return nil, nil, false, err
	}
	if !bytes.Equal(cc.digest[:], digest) {
		return nil, nil, false, fmt.Errorf("%w: the retained candidate is not the one the endorsed Freeze bound", ErrAssignmentHistory)
	}
	return bodyID, digest, false, nil
}

// RetainCommitEvidence retains fetched candidate bytes for the successor body bodyID after checking that they are the committed candidate
// of the given digest (the canonical v6 bytes of a VR handoff, whose v5 view is retained beside them).
func (x *BlockStore) RetainCommitEvidence(bodyID, digest, preimage []byte) error {
	if len(bodyID) != 32 || len(digest) != 32 || len(preimage) == 0 || len(preimage) > MaxCandidateBytes {
		return ErrAssignmentEvidence
	}
	cc, err := resolveCommittedCandidate(preimage)
	if err != nil {
		return err
	}
	if !bytes.Equal(cc.digest[:], digest) {
		return fmt.Errorf("%w: the fetched bytes are not the bound candidate", ErrAssignmentEvidence)
	}
	return x.RetainHandoffArtifacts(bodyID, nil, preimage)
}

// CommitCandidate serves the retained committed candidate of the given digest to a root that needs it as H's evidence: the candidate of
// a successor body some control of the block tree names (the committed root's or a pending block's). ErrWitnessUnavailable otherwise.
func (x *BlockStore) CommitCandidate(digest [32]byte) ([]byte, error) {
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
		preimage, err := retainedCommittedPreimage(x, r.NextBodyID)
		if err != nil || len(preimage) == 0 {
			continue
		}
		if cc, err := resolveCommittedCandidate(preimage); err == nil && cc.digest == digest {
			return preimage, nil
		}
	}
	return nil, ErrWitnessUnavailable
}

// controls are the control states of the root and of every uncommitted block.
func (bt *BlockTree) controls() []*evmroot.ControlState {
	bt.m.Lock()
	defer bt.m.Unlock()
	out := []*evmroot.ControlState{}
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
