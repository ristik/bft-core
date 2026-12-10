package cmd

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

func rootCheckpointExportCmd() *cobra.Command {
	var dir, genesis, config, successor string
	var network uint64
	var inputs []string
	cmd := &cobra.Command{
		Use:   "checkpoint-export",
		Short: "Write a transport manifest for a root boundary archive",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			ids := make([]string, 0, 3)
			for _, pin := range []struct{ name, value string }{{"utb-genesis-id", genesis}, {"config-id", config}, {"entry-id", successor}} {
				id, err := parseCheckpointPin(pin.name, pin.value)
				if err != nil {
					return err
				}
				ids = append(ids, hex.EncodeToString(id[:]))
			}
			files := make([]checkpoint.RootArchiveObject, 0, len(inputs))
			for _, input := range inputs {
				role, name, ok := strings.Cut(input, "=")
				if !ok {
					return fmt.Errorf("expected role=path for --file, got %q", input)
				}
				files = append(files, checkpoint.RootArchiveObject{Role: role, Path: name})
			}
			root, err := os.OpenRoot(dir)
			if err != nil {
				return err
			}
			defer root.Close()
			key := checkpoint.RootArchiveKey{Network: network, GenesisEntryID: ids[0], ProtocolConfigID: ids[1], SuccessorEntryID: ids[2]}
			manifest, err := checkpoint.BuildRootArchiveManifest(root, key, files)
			if err != nil {
				return err
			}
			raw, err := json.MarshalIndent(manifest, "", "  ")
			if err != nil {
				return err
			}
			raw = append(raw, '\n')
			if len(raw) > checkpoint.RootArchiveManifestLimit {
				return checkpoint.ErrBounds
			}
			return writeAtomic(filepath.Join(dir, checkpoint.RootArchiveManifestName), raw, 0o644)
		},
	}
	cmd.Flags().StringVar(&dir, "dir", "", "archive directory containing the evidence files")
	cmd.Flags().Uint64Var(&network, "network", 0, "root network ID")
	cmd.Flags().StringVar(&genesis, "utb-genesis-id", "", "pinned genesis UTB entry ID")
	cmd.Flags().StringVar(&config, "config-id", "", "pinned protocol configuration ID")
	cmd.Flags().StringVar(&successor, "entry-id", "", "successor UTB entry ID")
	cmd.Flags().StringArrayVar(&inputs, "file", nil, "role=relative/path (sidecar, activation, history, historical-evidence, record-page, duty-input)")
	for _, flag := range []string{"dir", "network", "utb-genesis-id", "config-id", "entry-id", "file"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}
