package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-core/core/rootevidence"
)

// bbolt's integrity checker can panic in its own goroutine. Run it in a
// separate process so a damaged journal cannot terminate the validator.
func checkEvidenceJournalCmd() *cobra.Command {
	return &cobra.Command{
		Use: "check-journal FILE", Hidden: true, Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			damaged, err := rootevidence.CheckJournalFile(args[0])
			if damaged {
				_, err = fmt.Fprint(cmd.OutOrStdout(), "damaged")
			}
			return err
		},
	}
}

func checkEvidenceJournal(ctx context.Context, path string) (bool, error) {
	exe, err := os.Executable()
	if err != nil {
		return false, err
	}
	return checkEvidenceJournalWith(ctx, exe, path)
}

func checkEvidenceJournalWith(ctx context.Context, exe, path string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "evidence", "check-journal", "--", path) // #nosec G204 -- this executable, with a single journal path
	out, err := cmd.Output()
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.ExitCode() == 2 {
		// The Go runtime exits with 2 for an unrecovered panic.
		return true, fmt.Errorf("evidence journal checker crashed: %w", err)
	}
	if err != nil {
		return false, fmt.Errorf("checking evidence journal: %w", err)
	}
	switch string(out) {
	case "":
		return false, nil
	case "damaged":
		return true, errors.New("evidence journal integrity check failed")
	default:
		return false, errors.New("unexpected evidence journal check result")
	}
}
