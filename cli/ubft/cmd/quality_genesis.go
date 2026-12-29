package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"slices"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/continuity"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	"github.com/unicitynetwork/bft-core/core/handoff/assignment"
	"github.com/unicitynetwork/bft-go-base/types"
)

// A fresh governed PDR and its independently pinned tuple must select the
// same genesis rules. An old tuple can never reinterpret a governed genesis,
// and an ordinary genesis cannot opt into the new rules via a runtime flag.
func checkGenesisQualityProfile(cfg q3format.ProtocolConfig, confs ...*types.PartitionDescriptionRecord) error {
	governed := 0
	for _, conf := range confs {
		profile, err := assignment.QualityProfile(conf)
		if err != nil {
			return err
		}
		if profile != 0 {
			if conf.PartitionTypeID != epochtrust.EVMPartitionTypeID {
				return fmt.Errorf("governed genesis requires the EVM shard")
			}
			governed++
		}
	}
	if governed > 1 || cfg.GovernedGenesis() != (governed == 1) {
		return fmt.Errorf("governed genesis: the shard quality profile and pinned protocol tuple must agree")
	}
	return nil
}

// parseGenesisPrincipals validates the genesis custody amounts (one uint128 lot per seat).
func parseGenesisPrincipals(values []string) ([]*big.Int, error) {
	out := make([]*big.Int, len(values))
	for i, value := range values {
		principal, ok := new(big.Int).SetString(value, 10)
		if !ok || principal.Sign() <= 0 || principal.BitLen() > 128 || principal.String() != value {
			return nil, fmt.Errorf("invalid genesis principal at seat %d", i+1)
		}
		out[i] = principal
	}
	return out, nil
}

func newQualityGenesisVotesCmd() *cobra.Command {
	var principals []string
	var bondUnit, minBond, votingLimit string
	cmd := &cobra.Command{Use: "quality-votes", Short: "Derive the governed genesis raw and voting weights from exact custody principal", RunE: func(cmd *cobra.Command, _ []string) error {
		amounts, err := parseGenesisPrincipals(principals)
		if err != nil {
			return err
		}
		// The same reading as of the genesis configuration, where both values are given or neither.
		params := map[string]string{assignment.QualityGenesisBondUnitParam: bondUnit}
		if minBond != "" {
			params[assignment.QualityGenesisMinBondParam] = minBond
		}
		if votingLimit != "" {
			params[assignment.QualityGenesisVotingLimitParam] = votingLimit
		}
		stakes, err := assignment.GenesisStakeValues(&types.PartitionDescriptionRecord{PartitionParams: params})
		if err != nil {
			return err
		}
		raw, votes, err := assignment.QualityGenesisVotes(amounts, stakes)
		if err != nil {
			return err
		}
		reportGenesisRemovals(cmd.ErrOrStderr(), amounts, stakes, votes)
		return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
			Raw   []uint64 `json:"raw"`
			Votes []uint64 `json:"votes"`
		}{raw, votes})
	}}
	cmd.Flags().StringSliceVar(&principals, "principals", nil, "one positive decimal principal per seat")
	cmd.Flags().StringVar(&bondUnit, "bond-unit", "", "decimal base units per bond unit")
	cmd.Flags().StringVar(&minBond, "min-bond", "", "minimum bond in base units, together with --voting-limit (default 100 UCT)")
	cmd.Flags().StringVar(&votingLimit, "voting-limit", "", "voting limit in base units, together with --min-bond (default 200 UCT)")
	return cmd
}

// reportGenesisRemovals checks the package's 4..16 range. Assume one silent
// validator, fully healthy survivors, no applicant and unchanged bindings.
// In Routine the removal trial assumes two consecutive complete measurements.
// Input order is validator directory order, before root IDs are sorted.
// A negative trial is diagnostic only and never invalidates genesis.
func reportGenesisRemovals(out io.Writer, amounts []*big.Int, stakes assignment.StakeValues, votes []uint64) {
	old := make([]continuity.Member, len(votes))
	var total uint64
	for i, weight := range votes {
		// Only equality of retained bindings matters for this trial.
		old[i].ID[31] = byte(i + 1)
		old[i].Weight = weight
		total += weight
	}
	fault, smallest := (total-1)/3, slices.Min(votes)
	for i, weight := range votes {
		mode, label := continuity.Routine, "Routine"
		if fault-weight < smallest {
			mode, label = continuity.EmergencyRepair, "EmergencyRepair"
		}
		err := singleRemovalTrial(old, amounts, stakes, i, mode)
		if err != nil {
			fmt.Fprintf(out, "warning: validator%d (weight %d, %s) cannot be removed alone without an applicant: %v\n", i+1, weight, label, err)
		} else {
			fmt.Fprintf(out, "validator%d (weight %d, %s) can be removed alone without an applicant\n", i+1, weight, label)
		}
	}
}

func singleRemovalTrial(old []continuity.Member, amounts []*big.Int, stakes assignment.StakeValues, i int, mode continuity.Mode) error {
	if len(old) == continuity.MinGovernedSeats {
		return fmt.Errorf("minimum of %d validators", continuity.MinGovernedSeats)
	}
	// Reconvert full principal, since removing a member can change both caps.
	_, votes, err := assignment.QualityGenesisVotes(slices.Delete(slices.Clone(amounts), i, i+1), stakes)
	if err != nil {
		return err
	}
	next := slices.Delete(slices.Clone(old), i, i+1)
	for j, weight := range votes {
		next[j].Weight = weight
	}
	bit := uint16(1) << i
	reasons := make([]continuity.Departure, len(old))
	reasons[i] = continuity.PoorService
	return continuity.CheckGoverned(old, next, continuity.Decision{
		Authority: continuity.ServicePoS, Mode: mode, Reasons: reasons,
		Classes: continuity.Classes{
			Healthy: uint16(1<<len(old)-1) &^ bit,
			Poor:    bit, PoorVotes: bit, Silent: bit,
		},
	})
}
