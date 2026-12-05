package q3format

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/weightvalidation"
	"github.com/unicitynetwork/bft-go-base/types"
)

var (
	// ErrSuccessor is a successor (body and candidate) that is not one a root can install.
	ErrSuccessor = errors.New("q3format: invalid successor")
	// ErrCandidateMissing is a coupled successor without the bytes of its candidate. A missing candidate is never evidence that only the root
	// committee changes: a root-only successor commits the operator candidate of its own members.
	ErrCandidateMissing = errors.New("q3format: the successor's candidate is missing")
	// ErrDirectShardChange is a candidate that itself replaces the validators of another shard (assignment.ChangeReplaceShardValidators). Such a
	// change has no coupling to the root committee and no authorization of its own, so revision 4 takes it from the registry only.
	ErrDirectShardChange = errors.New("q3format: the candidate itself replaces the validators of another shard")
)

// ReadinessRoster is derived from the validated candidate and authenticated assignments.
// The caller must distinguish root-only changes from a missing coupled shard projection.
type ReadinessRoster struct {
	RootOnly bool
	Shards   []ReadinessShard
}

// ReadinessShard projects the installed policy and the complete roster of a coupled shard.
// Independent shards are outside this projection and keep their own authorization rules.
type ReadinessShard struct {
	ID       types.PartitionShardID
	Policy   quorumweight.RequestPolicy
	Bindings []ReadinessBinding
}

// ReadinessBinding binds a member of the root body to one installed shard validator.
type ReadinessBinding struct {
	RootID    string
	Validator *types.NodeInfo
}

// SuccessorRoster checks a successor of protocol revision 4 without any state and returns its committee as the root and the coupled shards see it. It is the
// one rule for every place that plans, orders, commits, replays or installs an epoch change: the plan and its endorsements, the Prepare, the
// Freeze, and the verified history that every install passes.
//
// The digest is the candidate the successor commits. It is either the operator candidate of the body's own members, which is the positive
// statement that only the root committee changes and has no bytes, or the digest of the canonical candidate. The candidate must be the one the
// body's change-record hash names and describe exactly the body's members, with one validator of the coupled shard for each, its proofs of
// possession (or, for a recovery, exactly the members K of its authorization) and no change of another shard of its own.
func SuccessorRoster(b BodyV3, attempt uint64, digest [32]byte, preimage []byte) (ReadinessRoster, error) {
	if !b.Config.Derived() {
		return ReadinessRoster{}, fmt.Errorf("%w: revision %d", ErrConfig, b.Config.Revision)
	}
	operator, err := handoffstate.D4OperatorCandidateDigest(b.Members)
	if err != nil {
		return ReadinessRoster{}, errors.Join(ErrSuccessor, err)
	}
	switch {
	case digest == operator && len(preimage) != 0:
		return ReadinessRoster{}, fmt.Errorf("%w: a change of the root committee alone has no candidate bytes", ErrSuccessor)
	case digest == operator:
		return ReadinessRoster{RootOnly: true}, nil
	case len(preimage) == 0:
		return ReadinessRoster{}, ErrCandidateMissing
	case len(preimage) > maxPreimage:
		return ReadinessRoster{}, fmt.Errorf("%w: candidate of %d bytes", ErrTooLarge, len(preimage))
	case sha256.Sum256(preimage) != digest:
		return ReadinessRoster{}, fmt.Errorf("%w: the candidate is not the committed one", ErrSuccessor)
	}
	c, err := assignment.DecodeCommittedCandidate(preimage)
	if err != nil {
		return ReadinessRoster{}, errors.Join(ErrSuccessor, err)
	}
	if len(c.Changes) != 0 {
		return ReadinessRoster{}, ErrDirectShardChange
	}
	if len(c.Predecessor) != 32 || !bytes.Equal(b.ChangeRecordHash, handoffstate.D4CandidateContextHash(b.Network, c.Predecessor, attempt, digest[:], b.EarliestActivation)) {
		return ReadinessRoster{}, fmt.Errorf("%w: the body's change record names another candidate, predecessor, attempt or start", ErrSuccessor)
	}
	ctx := assignment.BindingContext{Digest: digest[:], ControlPartition: handoffstate.D4ControlPartition,
		PoPContext: assignment.PoPContext{Network: b.Network, Attempt: attempt, Predecessor: [32]byte(c.Predecessor)},
		Rules:      weightvalidation.EVMRules(weightvalidation.ModeWeighted)}
	for _, m := range b.Members {
		ctx.SuccessorRoot = append(ctx.SuccessorRoot, trust.RootMember{NodeID: m.NodeID, Key: m.ConsensusKey, Weight: m.Weight})
	}
	slices.SortFunc(ctx.SuccessorRoot, func(x, y trust.RootMember) int { return strings.Compare(x.NodeID, y.NodeID) }) // the canonical order of the body and the candidate
	succ, err := assignment.VerifyCandidateBinding(c, ctx)
	if err != nil {
		return ReadinessRoster{}, errors.Join(ErrSuccessor, err)
	}
	// the coupling is one to one (VerifyCandidateBinding), so every member has exactly one validator here and every validator one member
	nodes := make(map[string]*types.NodeInfo, len(succ.Validators))
	for _, v := range succ.Validators {
		nodes[v.NodeID] = v
	}
	shard := ReadinessShard{ID: types.PartitionShardID{PartitionID: succ.PartitionID, ShardID: succ.ShardID.Key()}, Policy: quorumweight.PolicyEVMWeighted}
	for _, l := range c.Bindings {
		shard.Bindings = append(shard.Bindings, ReadinessBinding{RootID: l.RootNodeID, Validator: nodes[l.EVMNodeID]})
	}
	return ReadinessRoster{Shards: []ReadinessShard{shard}}, nil
}
