package cmd

import (
	"fmt"
	"io"
	"math/big"
	"text/tabwriter"

	"github.com/unicitynetwork/bft-core/core/continuity"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func printStakePreview(w io.Writer, seats []vrclient.QualityStatusSeat, nMin int, unit, minimum, limit *big.Int) error {
	fmt.Fprintf(w, "Proposed minimum bond %s, voting limit %s\n", stakeAmount(minimum), stakeAmount(limit))
	fmt.Fprintln(w, "Members keep their seats and votes through the election that carries the change.")
	fmt.Fprintln(w, "Projected votes assume only members meeting the minimum stay, at their current stakes. Each gets at most a quarter of the votes.")
	fmt.Fprintln(w, "If the group safety rule blocks cutting all affected members’ votes at once, they keep their votes and the voting limit must come down in steps.")
	principals := make([]*big.Int, len(seats))
	var eligible []*big.Int
	for i, seat := range seats {
		principal, ok := new(big.Int).SetString(seat.Principal, 10)
		if !ok || principal.Sign() < 0 {
			return fmt.Errorf("%w: invalid principal for member %d", ErrGovernance, seat.ID)
		}
		principals[i] = principal
		if principal.Cmp(minimum) >= 0 {
			eligible = append(eligible, principal)
		}
	}
	below := len(seats) - len(eligible)
	var raw, votes []uint64
	if len(eligible) >= max(nMin, continuity.MinGovernedSeats) {
		var err error
		raw, votes, err = assignment.QualityGenesisVotes(eligible, assignment.StakeValues{
			BondUnit: unit, MinBond: minimum, VotingLimit: limit,
		})
		if err != nil {
			return err
		}
	}
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "member\tprincipal\tvotes now\traw now\traw projected\tvotes projected\teffect at current stake")
	j := 0
	for i, seat := range seats {
		principal := principals[i]
		projectedRaw, projectedVotes, effect := "-", "-", "meets minimum"
		if principal.Cmp(minimum) < 0 {
			effect = "below minimum, may leave"
		} else if votes != nil {
			projectedRaw = fmt.Sprint(raw[j])
			projectedVotes = fmt.Sprint(votes[j])
			if raw[j] < seat.RawWeight {
				effect += ", raw votes may fall"
			}
			if votes[j] < seat.Weight {
				effect += ", votes may fall"
			}
			j++
		}
		fmt.Fprintf(table, "%d\t%s\t%d\t%d\t%s\t%s\t%s\n", seat.ID, stakeAmount(principal), seat.Weight, seat.RawWeight, projectedRaw, projectedVotes, effect)
	}
	if err := table.Flush(); err != nil {
		return err
	}
	fmt.Fprintf(w, "%d of %d below the minimum. At most a quarter may be below it and at least %d must meet it.\n", below, len(seats), nMin)
	if !rootregistry.MinimumHeld(len(seats), below, nMin) {
		fmt.Fprintln(w, "The sitting committee fails this test. Execution would revert and the change would stay queued.")
	}
	fmt.Fprintln(w, "The roots check both the primary and recovery committees of the result that carries the change.")
	return nil
}
