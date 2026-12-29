package cmd

import (
	"fmt"
	"io"
	"math/big"
	"text/tabwriter"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

func printStakePreview(w io.Writer, seats []vrclient.QualityStatusSeat, nMin int, unit, minimum, limit *big.Int) error {
	fmt.Fprintf(w, "Proposed minimum bond %s, voting limit %s\n", stakeAmount(minimum), stakeAmount(limit))
	fmt.Fprintln(w, "Members keep their seats and votes through the election that carries the change.")
	fmt.Fprintln(w, "At the following election, departures and reductions depend on the election limits.")
	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "member\tprincipal\tvotes now\traw now\traw limit\teffect at current stake")
	below := 0
	for _, seat := range seats {
		principal, ok := new(big.Int).SetString(seat.Principal, 10)
		if !ok {
			return fmt.Errorf("%w: invalid principal for member %d", ErrGovernance, seat.ID)
		}
		counted := principal
		if counted.Cmp(limit) > 0 {
			counted = limit
		}
		raw := new(big.Int).Quo(counted, unit)
		effect := "meets minimum"
		if principal.Cmp(minimum) < 0 {
			below++
			effect = "below minimum, may leave"
		}
		if raw.Cmp(new(big.Int).SetUint64(seat.RawWeight)) < 0 {
			effect += ", raw votes may fall"
		}
		fmt.Fprintf(table, "%d\t%s\t%d\t%d\t%s\t%s\n", seat.ID, stakeAmount(principal), seat.Weight, seat.RawWeight, raw, effect)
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
