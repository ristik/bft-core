// Package state defines the root handoff records, control leaf and checkpoint.
package state

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"errors"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	base "github.com/unicitynetwork/bft-go-base/types"
)

const D4Profile uint64 = 2
const D4ControlPartition base.PartitionID = 0xffffffff
const PipelineDepth uint64 = 3 // scheduling margin, never a vote fence

var (
	ErrD4Control  = errors.New("d4: invalid control leaf")
	ErrD4Snapshot = errors.New("d4: invalid full snapshot")
)

// The record payload omits its ID, signatures and proof. OrderedRound is in
// the ID, even when a later empty suffix supplies the commit seal.
type OrderedHandoffRecord struct {
	Network, Epoch, Attempt, OrderedRound, ActivationRound   uint64
	PredecessorBodyID, FrozenID, NextBodyID, SuccessorTRHash []byte
	Kind                                                     string
}

func (r OrderedHandoffRecord) payload() canonicalcbor.Array {
	return canonicalcbor.Array{canonicalcbor.Bytes(r.FrozenID), canonicalcbor.Bytes(r.NextBodyID), canonicalcbor.Uint(r.ActivationRound), canonicalcbor.Bytes(r.SuccessorTRHash)}
}
func (r OrderedHandoffRecord) Bytes() []byte {
	return canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_ORDERED_HANDOFF_RECORD"), canonicalcbor.Uint(1), canonicalcbor.Uint(r.Network), canonicalcbor.Uint(r.Epoch), canonicalcbor.Bytes(r.PredecessorBodyID), canonicalcbor.Uint(r.Attempt), canonicalcbor.Text(r.Kind), canonicalcbor.Uint(r.OrderedRound), r.payload()})
}
func (r OrderedHandoffRecord) ID() []byte { h := sha256.Sum256(r.Bytes()); return h[:] }
func (r OrderedHandoffRecord) Valid() bool {
	return r.Kind == "commit" && r.OrderedRound > 0 && r.ActivationRound >= r.OrderedRound && r.ActivationRound-r.OrderedRound >= PipelineDepth && len(r.PredecessorBodyID) == 32 && len(r.FrozenID) == 32 && len(r.NextBodyID) == 32 && len(r.SuccessorTRHash) == 32
}

type ControlState struct {
	Network, Epoch, Attempt, OrderedRound uint64
	PredecessorBodyID                     []byte
	Phase                                 string
	RecordBytes, PreviousDigest           []byte
	FrozenParent                          []byte
	// Pos is the canonical encoding of the root's P85 source state (rootrecords.State): the progress tracker, the committed handoffs
	// awaiting their EVM acknowledgement and the cursor of the record log. It is committed by this state's digest, so a checkpoint
	// carries it verifiably. Empty on a chain that does not project records.
	Pos []byte `cbor:",omitempty"`
	// UnackedParent is the frozen parent of a committed root-only handoff (one that installs no EVM assignment) until the designated EVM shard has
	// certified a block after it. A root-only step leaves no shard-epoch difference to show it pending, so this is what keeps the next Prepare from
	// binding the same stalled parent again: two such steps could never be folded into one acknowledgement. It survives the epoch change into the
	// successor's idle state and is empty otherwise (and then absent from the digest).
	UnackedParent []byte `cbor:",omitempty"`
	// VR is the canonical encoding of the root's validator-registry mode control state (vradmit.RootState: the handoff backoff, the open
	// time of the bound intent's latest view, the rule-support table and the acknowledged result), committed by this state's digest. Empty
	// on a pre-VR (P85) chain, whose encoding is then unchanged; a VR-mode chain carries it from genesis (VT-05a, design section 5.5.1).
	VR []byte `cbor:",omitempty"`
	// PrimaryResult is the Election result of the primary candidate an endorsed Freeze retained, on a P85 chain: set in the endorsed state
	// only, so that whether a later Abort closes a session is a fact of this authenticated state, never of what a root retained (a root
	// recovered past the Freeze holds no candidate). Empty otherwise, and then absent from the digest.
	PrimaryResult []byte `cbor:",omitempty"`
	// CandidateDigest is the digest of the candidate an assignment-bearing endorsed Freeze bound, the SHA-256 the successor body's
	// change-record hash commits (of the canonical candidate v6 bytes behind a VR Freeze v5): set in the endorsed state only, so that whether
	// H is an assignment handoff is a fact of this authenticated state, never of what a root retained (bft-core#1381). Empty for a root-only
	// Freeze and in every other phase, and then absent from the digest.
	CandidateDigest []byte `cbor:",omitempty"`
	// CommitDeadlineRounds is the rule selected at Prepare. CommitExpiryRound is the first
	// round requiring Abort and is fixed at Freeze. Zero in both fields denotes a legacy attempt.
	CommitDeadlineRounds uint64 `cbor:",omitempty"`
	CommitExpiryRound    uint64 `cbor:",omitempty"`
	// ProtectedBlocks counts the ordinary children still owed after an opted-in endorsed Abort.
	ProtectedBlocks uint64 `cbor:",omitempty"`
	// FreezeCompanionHash authenticates the exact readiness and support witness
	// of a quorum-profile Freeze. H retains it for old-epoch checkpoint recovery.
	FreezeCompanionHash []byte `cbor:",omitempty"`
	// PrepareFreezeRounds is the revision 4 window when greater than the default.
	// It is authenticated from Prepare until the attempt leaves the prepared phase.
	PrepareFreezeRounds uint64 `cbor:",omitempty"`
}

func (s ControlState) Bytes() []byte {
	fields := canonicalcbor.Array{canonicalcbor.Text("UNICITY_ROOT_HANDOFF_STATE"), canonicalcbor.Uint(1), canonicalcbor.Uint(s.Network), canonicalcbor.Uint(s.Epoch), canonicalcbor.Bytes(s.PredecessorBodyID), canonicalcbor.Uint(s.Attempt), canonicalcbor.Text(s.Phase), canonicalcbor.Uint(s.OrderedRound), canonicalcbor.Bytes(s.RecordBytes), canonicalcbor.Bytes(s.PreviousDigest)}
	switch {
	case s.CommitDeadlineRounds != 0 || s.CommitExpiryRound != 0 || s.ProtectedBlocks != 0 || len(s.FreezeCompanionHash) != 0 || s.PrepareFreezeRounds != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent), canonicalcbor.Bytes(s.Pos), canonicalcbor.Bytes(s.UnackedParent), canonicalcbor.Bytes(s.VR), canonicalcbor.Bytes(s.PrimaryResult), canonicalcbor.Bytes(s.CandidateDigest),
			canonicalcbor.Array{canonicalcbor.Uint(1), canonicalcbor.Uint(s.CommitDeadlineRounds), canonicalcbor.Uint(s.CommitExpiryRound), canonicalcbor.Uint(s.ProtectedBlocks)})
	case len(s.CandidateDigest) != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent), canonicalcbor.Bytes(s.Pos), canonicalcbor.Bytes(s.UnackedParent), canonicalcbor.Bytes(s.VR), canonicalcbor.Bytes(s.PrimaryResult), canonicalcbor.Bytes(s.CandidateDigest)) // positional
	case len(s.PrimaryResult) != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent), canonicalcbor.Bytes(s.Pos), canonicalcbor.Bytes(s.UnackedParent), canonicalcbor.Bytes(s.VR), canonicalcbor.Bytes(s.PrimaryResult)) // positional
	case len(s.VR) != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent), canonicalcbor.Bytes(s.Pos), canonicalcbor.Bytes(s.UnackedParent), canonicalcbor.Bytes(s.VR)) // positional, as below
	case len(s.UnackedParent) != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent), canonicalcbor.Bytes(s.Pos), canonicalcbor.Bytes(s.UnackedParent)) // positional: the earlier slots stay even when empty
	case len(s.Pos) != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent), canonicalcbor.Bytes(s.Pos)) // positional: the parent slot stays even when it is empty
	case len(s.FrozenParent) != 0:
		fields = append(fields, canonicalcbor.Bytes(s.FrozenParent))
	}
	if len(s.FreezeCompanionHash) != 0 {
		fields = append(fields, canonicalcbor.Bytes(s.FreezeCompanionHash))
	}
	if s.PrepareFreezeRounds != 0 {
		fields = append(fields, canonicalcbor.Uint(s.PrepareFreezeRounds))
	}
	return canonicalcbor.Marshal(fields)
}
func (s ControlState) Digest() []byte { h := sha256.Sum256(s.Bytes()); return h[:] }
func (s ControlState) Matches(r OrderedHandoffRecord) bool {
	return s.Phase == "committed" && s.Network == r.Network && s.Epoch == r.Epoch && s.Attempt == r.Attempt && s.OrderedRound == r.OrderedRound && bytes.Equal(s.PredecessorBodyID, r.PredecessorBodyID) && bytes.Equal(s.RecordBytes, r.Bytes())
}

type ShardSnapshot struct {
	Partition                                                           base.PartitionID
	Root, InputRecord, TechnicalRecord, LastCR, PendingConfig, FeeStats []byte
}

func (s ShardSnapshot) CalculatedRoot() []byte {
	h := sha256.Sum256(canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_D4_SHARD_CHECKPOINT"), canonicalcbor.Uint(1), canonicalcbor.Uint(uint64(s.Partition)), canonicalcbor.Bytes(s.InputRecord), canonicalcbor.Bytes(s.TechnicalRecord), canonicalcbor.Bytes(s.LastCR), canonicalcbor.Bytes(s.PendingConfig), canonicalcbor.Bytes(s.FeeStats)}))
	return h[:]
}

type FullSnapshot struct {
	Control ControlState
	Shards  []ShardSnapshot
}

// Leaves are the control leaf and the shard leaves. It has no leader-state leaf (#886), so VerifyHandoff refuses, with ErrD4Snapshot, the
// checkpoint of an epoch with committed reputation history: it fails closed. Its only non-test caller, shardnode/profile2.go, is reached by nothing in
// production today; the H4 fetcher that would use it needs this leaf added.
func (s FullSnapshot) Leaves() ([]*base.UnicityTreeData, error) {
	if s.Control.Phase != "committed" {
		return nil, ErrD4Control
	}
	out := []*base.UnicityTreeData{{Partition: D4ControlPartition, ShardTreeRoot: s.Control.Digest()}}
	seen := map[base.PartitionID]bool{D4ControlPartition: true}
	for _, v := range s.Shards {
		if seen[v.Partition] || len(v.Root) != 32 || !bytes.Equal(v.Root, v.CalculatedRoot()) {
			return nil, ErrD4Snapshot
		}
		seen[v.Partition] = true
		out = append(out, &base.UnicityTreeData{Partition: v.Partition, ShardTreeRoot: bytes.Clone(v.Root)})
	}
	return out, nil
}
func (s FullSnapshot) Tree() (*base.UnicityTree, error) {
	leaves, err := s.Leaves()
	if err != nil {
		return nil, err
	}
	return base.NewUnicityTree(crypto.SHA256, leaves)
}
func (s FullSnapshot) Root() ([]byte, error) {
	t, e := s.Tree()
	if e != nil {
		return nil, e
	}
	return t.RootHash(), nil
}
func (s FullSnapshot) ControlPath() (*base.UnicityTreeCertificate, error) {
	t, e := s.Tree()
	if e != nil {
		return nil, e
	}
	return t.Certificate(D4ControlPartition)
}

// G is a typed checkpoint, not an old block, QC or UC subject.
type EpochGenesis struct {
	Network, Epoch, Start, OrderedRound                                  uint64
	NextBodyID, RecordID, Root, ControlDigest, FrozenID, SuccessorTRHash []byte
}

func (g EpochGenesis) Bytes() []byte {
	return canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_EPOCH_GENESIS"), canonicalcbor.Uint(1), canonicalcbor.Uint(g.Network), canonicalcbor.Uint(g.Epoch), canonicalcbor.Bytes(g.NextBodyID), canonicalcbor.Uint(g.Start), canonicalcbor.Bytes(g.RecordID), canonicalcbor.Uint(g.OrderedRound), canonicalcbor.Bytes(g.Root), canonicalcbor.Bytes(g.ControlDigest), canonicalcbor.Bytes(g.FrozenID), canonicalcbor.Bytes(g.SuccessorTRHash)})
}
func (g EpochGenesis) ID() []byte { h := sha256.Sum256(g.Bytes()); return h[:] }
