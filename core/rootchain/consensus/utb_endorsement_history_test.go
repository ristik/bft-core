package consensus

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/quorumweight"
)

var (
	errUTBQuorumConflict      = errors.New("more than one entry has an endorsement quorum for its predecessor")
	errUTBQuorumWithoutCommit = errors.New("endorsement quorum has no matching committed handoff")
)

// For entry-only endorsements, binding is zero. For an endorsement carrying a
// commit binding, the observer supplies the identity of the verified statement.
type utbEndorsementClaim struct {
	predecessor [32]byte
	entry       [32]byte
	binding     [32]byte
}

type utbEndorsementObservation struct {
	claim  utbEndorsementClaim
	author string
}

// checkUTBEndorsementHistory checks a completed trace. The observer supplies
// authenticated issuance events, including those never delivered, and obtains
// committed independently from consensus. Retries count once per claim.
func checkUTBEndorsementHistory(committee map[[32]byte][]*types.NodeInfo, issued []utbEndorsementObservation, committed map[utbEndorsementClaim]struct{}) error {
	type authority struct {
		weights   map[string]uint64
		threshold uint64
	}
	authorities := make(map[[32]byte]authority, len(committee))
	for predecessor, members := range committee {
		total, err := quorumweight.TotalWeight(members)
		if err != nil {
			return err
		}
		threshold, err := quorumweight.Threshold(total)
		if err != nil {
			return err
		}
		weights := make(map[string]uint64, len(members))
		for _, member := range members {
			weights[member.NodeID] = member.Stake
		}
		authorities[predecessor] = authority{weights: weights, threshold: threshold}
	}

	tallies := make(map[utbEndorsementClaim]*quorumweight.Tally)
	quorumEntries := make(map[[32]byte][32]byte)
	for _, share := range issued {
		claim := share.claim
		old := authorities[claim.predecessor]
		weight, ok := old.weights[share.author]
		if !ok {
			return fmt.Errorf("unknown endorsement signer %q for predecessor %x", share.author, claim.predecessor)
		}
		tally := tallies[claim]
		if tally == nil {
			tally = &quorumweight.Tally{}
			tallies[claim] = tally
		}
		if err := tally.Add(share.author, weight); errors.Is(err, quorumweight.ErrDuplicateSigner) {
			continue
		} else if err != nil {
			return err
		}
		if !tally.Reached(old.threshold) {
			continue
		}
		if previous, ok := quorumEntries[claim.predecessor]; ok && previous != claim.entry {
			return fmt.Errorf("%w %x: %x and %x", errUTBQuorumConflict, claim.predecessor, previous, claim.entry)
		}
		if _, ok := committed[claim]; !ok {
			return fmt.Errorf("%w: predecessor %x, entry %x, binding %x", errUTBQuorumWithoutCommit, claim.predecessor, claim.entry, claim.binding)
		}
		quorumEntries[claim.predecessor] = claim.entry
	}
	return nil
}

func TestUTBEndorsementHistory(t *testing.T) {
	predecessor := [32]byte{1}
	members := []*types.NodeInfo{{NodeID: "a", Stake: 4}, {NodeID: "b", Stake: 2}, {NodeID: "c", Stake: 1}, {NodeID: "d", Stake: 1}}
	committee := map[[32]byte][]*types.NodeInfo{predecessor: members} // threshold 6
	first := utbEndorsementClaim{predecessor: predecessor, entry: [32]byte{2}, binding: [32]byte{3}}
	suffix := first
	suffix.binding = [32]byte{4}
	other := first
	other.entry = [32]byte{5}
	share := func(claim utbEndorsementClaim, author string) utbEndorsementObservation {
		return utbEndorsementObservation{claim: claim, author: author}
	}

	t.Run("replays and distinct bindings do not add weight", func(t *testing.T) {
		issued := []utbEndorsementObservation{share(first, "a"), share(first, "a"), share(suffix, "b")}
		require.NoError(t, checkUTBEndorsementHistory(committee, issued, nil))
	})
	t.Run("a quorum requires a matched commit", func(t *testing.T) {
		issued := []utbEndorsementObservation{share(first, "a"), share(first, "b")}
		require.ErrorIs(t, checkUTBEndorsementHistory(committee, issued, map[utbEndorsementClaim]struct{}{suffix: {}}), errUTBQuorumWithoutCommit)
	})
	t.Run("two witnesses can certify one entry", func(t *testing.T) {
		issued := []utbEndorsementObservation{share(first, "a"), share(first, "b"), share(suffix, "a"), share(suffix, "c"), share(suffix, "d")}
		require.NoError(t, checkUTBEndorsementHistory(committee, issued, map[utbEndorsementClaim]struct{}{first: {}, suffix: {}}))
	})
	t.Run("a predecessor has only one committed successor", func(t *testing.T) {
		issued := []utbEndorsementObservation{share(first, "a"), share(first, "b"), share(other, "a"), share(other, "c"), share(other, "d")}
		require.ErrorIs(t, checkUTBEndorsementHistory(committee, issued, map[utbEndorsementClaim]struct{}{first: {}, other: {}}), errUTBQuorumConflict)
	})
}
