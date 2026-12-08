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
	// The profile pins the codec, never the bytes: on the standing-consent profile a primary is a standing candidate and the exact-K recovery,
	// which has no standing encoding, is the one committed candidate (assignment.VerifyCommittedKind); no other profile has standing candidates.
	standing, standingErr := assignment.DecodeStandingCandidate(preimage)
	c := standing.Candidate
	switch profile := b.Config.StandingConsent(); {
	case standingErr == nil && !profile:
		return ReadinessRoster{}, fmt.Errorf("%w: %w outside the standing-consent profile", ErrSuccessor, assignment.ErrStandingCandidate)
	case standingErr != nil:
		c, err = assignment.DecodeCommittedCandidate(preimage)
		if err != nil {
			return ReadinessRoster{}, errors.Join(ErrSuccessor, err)
		}
		if profile && c.Kind != assignment.KindRecovery {
			return ReadinessRoster{}, errors.Join(ErrSuccessor, fmt.Errorf("%w: a primary of the standing-consent profile is a standing candidate",
				assignment.ErrStandingCandidate))
		}
	}
	if len(c.Changes) != 0 {
		return ReadinessRoster{}, ErrDirectShardChange
	}
	if len(c.Predecessor) != 32 || !bytes.Equal(b.ChangeRecordHash, handoffstate.D4CandidateContextHash(b.Network, c.Predecessor, attempt, digest[:], b.EarliestActivation)) {
		return ReadinessRoster{}, fmt.Errorf("%w: the body's change record names another candidate, predecessor, attempt or start", ErrSuccessor)
	}
	ctx := assignment.BindingContext{Digest: digest[:], ControlPartition: handoffstate.D4ControlPartition,
		PoPContext: assignment.PoPContext{Network: b.Network, Attempt: attempt, Predecessor: [32]byte(c.Predecessor)},
		Rules:      weightvalidation.EVMRules(weightvalidation.ModeWeighted), Derived: true} // the roster is of revision 4 only
	for _, m := range b.Members {
		ctx.SuccessorRoot = append(ctx.SuccessorRoot, trust.RootMember{NodeID: m.NodeID, Key: m.ConsensusKey, Weight: m.Weight})
	}
	slices.SortFunc(ctx.SuccessorRoot, func(x, y trust.RootMember) int { return strings.Compare(x.NodeID, y.NodeID) }) // the canonical order of the body and the candidate
	var succ *types.PartitionDescriptionRecord
	if standingErr == nil {
		succ, err = assignment.VerifyStandingCandidateBinding(standing, ctx)
	} else {
		succ, err = assignment.VerifyCandidateBinding(c, ctx)
	}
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
	if err := feasible(b.Members, shard); err != nil {
		return ReadinessRoster{}, err
	}
	return ReadinessRoster{Shards: []ReadinessShard{shard}}, nil
}

// ErrRosterInfeasible is a successor whose coupled shard can lose its request majority to root members that the root quorum tolerates as
// faulty: their silence would stop the shard while the root goes on.
var ErrRosterInfeasible = errors.New("q3format: root members the root quorum tolerates as faulty can block a coupled shard's majority")

// feasible is the election feasibility rule of #1511: for root weight W with quorum Q = floor(2W/3)+1 the root tolerates faulty weight F = W-Q,
// and no members of root weight at most F may together hold enough shard weight to block the shard's majority floor(S/2)+1 of its total S. It is
// exact: the least root weight that blocks the majority (removes shard weight at least S-floor(S/2)) is found by a knapsack over shard weight,
// at most 256 members times 2^15 weights. Under the mirrored EVM policy each validator weighs what its root member does, which always passes;
// the rule stands for any other weighting.
func feasible(members trust.WeightSet, shard ReadinessShard) error {
	root := make(map[string]uint64, len(members))
	var w uint64
	for _, m := range members {
		root[m.NodeID] = m.Weight
		var err error
		if w, err = quorumweight.Add(w, m.Weight); err != nil {
			return errors.Join(ErrSuccessor, err)
		}
	}
	f, err := quorumweight.FaultyBound(w)
	if err != nil {
		return errors.Join(ErrSuccessor, err)
	}
	type item struct{ root, shard uint64 }
	items := make([]item, 0, len(shard.Bindings))
	var s uint64
	for _, b := range shard.Bindings {
		rw, ok := root[b.RootID]
		if !ok || b.Validator == nil {
			return fmt.Errorf("%w: binding of %q", ErrSuccessor, b.RootID)
		}
		sw := uint64(1)
		if shard.Policy == quorumweight.PolicyEVMWeighted {
			sw = b.Validator.Stake
		}
		if sw == 0 || sw > quorumweight.MaxTotalWeight {
			return fmt.Errorf("%w: shard weight %d of %q", ErrSuccessor, sw, b.RootID)
		}
		if s, err = quorumweight.Add(s, sw); err != nil || s > quorumweight.MaxTotalWeight {
			return errors.Join(fmt.Errorf("%w: shard weight total", ErrSuccessor), err)
		}
		items = append(items, item{rw, sw})
	}
	majority, err := quorumweight.MajorityThreshold(s)
	if err != nil {
		return errors.Join(ErrSuccessor, err)
	}
	block := s - majority + 1 // removing this much shard weight leaves less than the majority
	// least[x] is the least root weight of members holding shard weight at least x (capped at block)
	const unreachable = ^uint64(0)
	least := make([]uint64, block+1)
	for x := range least {
		least[x] = unreachable
	}
	least[0] = 0
	for _, it := range items {
		for x := block; ; x-- {
			from := uint64(0)
			if x > it.shard {
				from = x - it.shard
			}
			if least[from] != unreachable {
				if c := least[from] + it.root; c < least[x] && c >= least[from] {
					least[x] = c
				}
			}
			if x == 0 {
				break
			}
		}
	}
	if least[block] <= f {
		return fmt.Errorf("%w: root weight %d of %d blocks shard %s's majority %d of %d (F = %d)", ErrRosterInfeasible, least[block], w, shard.ID, majority, s, f)
	}
	return nil
}
