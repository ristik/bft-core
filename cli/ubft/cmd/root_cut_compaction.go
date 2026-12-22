package cmd

import (
	"encoding/json"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
)

func rootCutCompactionCmd() *cobra.Command {
	var db string
	cmd := &cobra.Command{
		Use:   "compact-cuts",
		Short: "Compact legacy control cuts in a cleanly stopped, interned-layout root database",
		Long:  "Compact the durable and replica root stores offline. Keep the root stopped until this command succeeds; after interruption, rerun with the same database path. The signing database is kept unchanged.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			report, err := storage.CompactRootCutHistory(cmd.Context(), db)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(report)
		},
	}
	cmd.Flags().StringVar(&db, "db", "", "path to the stopped root's durable rootchain.db")
	_ = cmd.MarkFlagRequired("db")
	return cmd
}
