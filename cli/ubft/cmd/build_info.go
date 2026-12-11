package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
)

// buildInfo is what a package build and the generation ceremony compare: the clean source this binary was built from,
// and the checkpoint-voting build allowlist. build-images.py refuses a binary whose allowlist is not the one it asked
// for; generate.py refuses a generation the binary does not permit, or a permit the operator did not intend.
type buildInfo struct {
	Revision                    string   `json:"revision"`
	Modified                    bool     `json:"modified"`
	Go                          string   `json:"go"`
	BFTGoBase                   string   `json:"bftGoBase,omitempty"`
	CheckpointVotingGenerations []string `json:"checkpointVotingGenerations"`
}

// newBuildInfoCmd reports the build without opening any home, store or key.
func newBuildInfoCmd() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "build-info",
		Short: "Print the source revision and the checkpoint-voting build allowlist of this binary",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			revision, modified, goBase, goVersion := currentBuild()
			report := buildInfo{
				Revision:                    revision,
				Modified:                    modified,
				Go:                          goVersion,
				BFTGoBase:                   goBase,
				CheckpointVotingGenerations: consensus.CheckpointVotingGenerations(),
			}
			if asJSON {
				encoder := json.NewEncoder(os.Stdout)
				encoder.SetEscapeHTML(false)
				return encoder.Encode(report)
			}
			fmt.Printf("revision %s\nmodified %t\ngo %s\n", report.Revision, report.Modified, report.Go)
			fmt.Printf("checkpoint-voting-generations %s\n", strings.Join(report.CheckpointVotingGenerations, ","))
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the report as JSON")
	return cmd
}
