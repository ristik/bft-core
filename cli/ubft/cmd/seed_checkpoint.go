package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/evm/archive/seed"
)

func checkpointOptions(pins seed.Pins, trustBase string, limit int64) (seed.CheckpointOptions, error) {
	if pins.ShardConf == nil || trustBase == "" {
		return seed.CheckpointOptions{}, errors.New("checkpoints require a local --trust-base and --full-shard-conf")
	}
	genesis, err := util.ReadJsonFile(trustBase, &types.RootTrustBaseV1{})
	if err != nil {
		return seed.CheckpointOptions{}, fmt.Errorf("reading --trust-base: %w", err)
	}
	return seed.CheckpointOptions{Pins: pins, Genesis: genesis, MaxBytes: limit}, nil
}

func checkpointDownloadProgress(w io.Writer) func(int64, int64) {
	started := time.Now()
	var last time.Time
	return func(received, total int64) {
		now := time.Now()
		if received != total && now.Sub(last) < time.Second {
			return
		}
		elapsed := now.Sub(started)
		eta := "waiting for first file"
		if received > 0 {
			remaining := float64(elapsed) * float64(total-received) / float64(received)
			eta = (time.Duration(remaining)).Round(time.Second).String()
		}
		fmt.Fprintf(w, "checkpoint state %d/%d bytes, elapsed %s, ETA %s\n", received, total, elapsed.Round(time.Second), eta)
		last = now
	}
}

func seedPublishCmd() *cobra.Command {
	var pf seedPinFlags
	var trustBase, bundleURL, bundleFile, archiveDir, ethRPC, chain, datadir, ureth, out string
	var lag uint64
	var keep int
	var maxBytes int64
	var watch bool
	var interval, timeout time.Duration
	cmd := &cobra.Command{
		Use:   "publish",
		Short: "Publish a certified checkpoint to a static HTTP directory from a dedicated following replica",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			pins, err := pf.pins()
			if err != nil {
				return err
			}
			opt, err := checkpointOptions(pins, trustBase, maxBytes)
			if err != nil {
				return err
			}
			if (bundleURL == "") == (bundleFile == "") {
				return errors.New("give exactly one of --bundle-url and --utb-bundle")
			}
			if timeout <= 0 || interval <= 0 {
				return errors.New("--timeout and --interval must be positive")
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			once := func(ctx context.Context) error {
				in := seed.ExportInput{GenesisID: pins.GenesisID, ArchiveDir: archiveDir, Now: time.Now()}
				if bundleFile != "" {
					in.UTBBundle, err = seed.ReadFileBounded(bundleFile, seed.MaxUTBBytes)
				} else {
					in.UTBBundle, err = httpGetBounded(ctx, strings.TrimRight(bundleURL, "/")+"/api/v1/utb/bundle", seed.MaxUTBBytes)
				}
				if err != nil {
					return fmt.Errorf("reading signed trust-base history: %w", err)
				}
				in.Ureth = func(height uint64, hash string) (*seed.UrethRef, error) { return urethRef(ctx, ethRPC, height, hash) }
				height, err := finalizedHeight(ctx, ethRPC, lag)
				if err != nil {
					return err
				}
				got, err := seed.PublishCheckpoint(ctx, in, opt, height, out, keep, func(ctx context.Context, height uint64, path string) error {
					exporter := exec.CommandContext(ctx, ureth, "checkpoint-export", "--chain", chain, "--datadir", datadir,
						"--block", strconv.FormatUint(height, 10), "--output", path)
					exporter.Stdout, exporter.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
					if err := exporter.Run(); err != nil {
						return fmt.Errorf("execution checkpoint export at block %d: %w", height, err)
					}
					return nil
				})
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "published checkpoint block %d as %s in %s\n",
					got.Manifest.ExecutionCheckpoint.Height, got.ManifestDigest, out)
				return nil
			}
			for {
				attempt, cancel := context.WithTimeout(ctx, timeout)
				err := once(attempt)
				cancel()
				if !watch {
					return err
				}
				if err != nil && ctx.Err() == nil {
					fmt.Fprintf(cmd.ErrOrStderr(), "checkpoint publication failed: %v\n", err)
				}
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(interval):
				}
			}
		},
	}
	pf.add(cmd)
	f := cmd.Flags()
	f.StringVar(&trustBase, "trust-base", "", "local genesis trust base")
	f.StringVar(&bundleURL, "bundle-url", "", "root's read-only UTB bundle listener")
	f.StringVar(&bundleFile, "utb-bundle", "", "locally maintained signed UTB bundle file in place of --bundle-url")
	f.StringVar(&archiveDir, "archive", "", "full-history shard replica's archive directory")
	f.StringVar(&ethRPC, "eth-rpc", "", "replica execution client's RPC URL")
	f.StringVar(&chain, "chain", "", "replica execution chain configuration")
	f.StringVar(&datadir, "datadir", "", "replica execution datadir")
	f.StringVar(&ureth, "ureth", "unicity-reth", "execution client binary with checkpoint-export")
	f.StringVar(&out, "out", "", "dedicated directory served by a static HTTP server")
	f.Uint64Var(&lag, "lag-blocks", 128, "stay this many blocks behind reported finality to allow the replica to persist its state")
	f.IntVar(&keep, "keep", 3, "number of complete generations to retain (1 through 8)")
	f.Int64Var(&maxBytes, "max-checkpoint-bytes", 0, "maximum published checkpoint bytes (default 64 GiB)")
	f.BoolVar(&watch, "watch", false, "publish immediately and then repeat after each interval")
	f.DurationVar(&interval, "interval", 6*time.Hour, "interval between attempts with --watch")
	f.DurationVar(&timeout, "timeout", 30*time.Minute, "time limit for each publication")
	for _, name := range []string{"trust-base", "full-shard-conf", "archive", "eth-rpc", "chain", "datadir", "out"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

func finalizedHeight(ctx context.Context, endpoint string, lag uint64) (uint64, error) {
	ctx, cancel := context.WithTimeout(ctx, seedHTTPTimeout)
	defer cancel()
	c, err := rpc.DialContext(ctx, endpoint)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	var finalized *struct {
		Number hexutil.Uint64 `json:"number"`
	}
	if err := c.CallContext(ctx, &finalized, "eth_getBlockByNumber", "finalized", false); err != nil {
		return 0, err
	}
	if finalized == nil || uint64(finalized.Number) < lag || uint64(finalized.Number)-lag < 2 {
		return 0, fmt.Errorf("the replica has no finalized checkpoint height with a lag of %d blocks", lag)
	}
	return uint64(finalized.Number) - lag, nil
}
