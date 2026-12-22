package cmd

import (
	"encoding/json"
	"fmt"
	"github.com/spf13/cobra"
	"math/big"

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

// For offline EVM genesis/profile composition the PDR already selects the
// new profile. At node startup the independently provided tuple is compared
// to the actual shard configuration before selecting this history.
func genesisHistoryForShard(tb *types.RootTrustBaseV1, conf *types.PartitionDescriptionRecord) (*q3format.History, error) {
	profile, err := assignment.QualityProfile(conf)
	if err != nil {
		return nil, err
	}
	if profile == 0 {
		return q3format.NewHistory(tb)
	}
	cfg, err := q3format.ConfigOf(tb, q3format.Q3ConfigGovernedGenesis)
	if err != nil {
		return nil, err
	}
	return q3format.NewHistoryWithProtocol(tb, cfg)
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
	var bondUnit string
	cmd := &cobra.Command{Use: "quality-votes", Short: "Derive the governed genesis raw and voting weights from exact custody principal", RunE: func(cmd *cobra.Command, _ []string) error {
		amounts, err := parseGenesisPrincipals(principals)
		if err != nil {
			return err
		}
		unit, ok := new(big.Int).SetString(bondUnit, 10)
		if !ok || unit.String() != bondUnit {
			return fmt.Errorf("invalid bond unit")
		}
		raw, votes, err := assignment.QualityGenesisVotes(amounts, unit)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
			Raw   []uint64 `json:"raw"`
			Votes []uint64 `json:"votes"`
		}{raw, votes})
	}}
	cmd.Flags().StringSliceVar(&principals, "principals", nil, "one positive decimal principal per seat")
	cmd.Flags().StringVar(&bondUnit, "bond-unit", "", "decimal base units per bond unit")
	return cmd
}
