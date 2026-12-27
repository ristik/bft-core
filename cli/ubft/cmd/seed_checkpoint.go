package cmd

import (
	"context"
	"encoding/json"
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

// checkpointProtocolPinUsage is the usage of --utb-protocol-config-id on the commands that verify a checkpoint.
const checkpointProtocolPinUsage = utbProtocolPinUsage

// Resolve the local pin before opening the checkpoint.
func checkpointOptions(pins seed.Pins, trustBase string, limit int64, configID string) (seed.CheckpointOptions, error) {
	if pins.ShardConf == nil || trustBase == "" {
		return seed.CheckpointOptions{}, errors.New("checkpoints require a local --trust-base and --full-shard-conf")
	}
	genesis, err := util.ReadJsonFile(trustBase, &types.RootTrustBaseV1{})
	if err != nil {
		return seed.CheckpointOptions{}, fmt.Errorf("reading --trust-base: %w", err)
	}
	opt := seed.CheckpointOptions{Pins: pins, Genesis: genesis, MaxBytes: limit}
	if opt.Protocol, err = pinnedProtocol(genesis, true, true, configID); err != nil {
		return seed.CheckpointOptions{}, err
	}
	return opt, nil
}

func checkpointDownloadProgress(w io.Writer) func(int64, int64, int64) {
	var started, last time.Time
	return func(cached, transferred, total int64) {
		now := time.Now()
		if transferred == 0 {
			started = now
		}
		received := cached + transferred
		if received != total && now.Sub(last) < time.Second {
			return
		}
		elapsed := now.Sub(started)
		eta := "waiting for first file"
		if received == total {
			eta = "complete"
		} else if transferred > 0 {
			remaining := elapsed.Seconds() * float64(total-received) / float64(transferred)
			eta = fmt.Sprintf("%.0f s", remaining)
		}
		fmt.Fprintf(w, "checkpoint state %d/%d bytes (%d cached, %d transferred), elapsed %s, ETA %s\n", received, total, cached, transferred, elapsed.Round(time.Second), eta)
		last = now
	}
}

type checkpointFetchPolicy struct {
	confirmation, headRPC     string
	maxPinAge, maxSnapshotAge time.Duration
}

func (p *checkpointFetchPolicy) addPinFlags(cmd *cobra.Command) {
	f := cmd.Flags()
	f.StringVar(&p.confirmation, "pin-confirmation", "", "local timestamped confirmation written by trust-base utb-compare --confirmation-out (checkpoint only)")
	f.DurationVar(&p.maxPinAge, "max-pin-age", 0, "require independent confirmation within this duration (checkpoint only)")
}

func (p *checkpointFetchPolicy) add(cmd *cobra.Command) {
	p.addPinFlags(cmd)
	f := cmd.Flags()
	f.StringVar(&p.headRPC, "checkpoint-head-rpc", "", "execution RPC used to report the finalized blocks remaining")
	f.DurationVar(&p.maxSnapshotAge, "max-snapshot-age", 0, "refuse a snapshot older than this duration (checkpoint only)")
}

func (p checkpointFetchPolicy) check(ctx context.Context, w io.Writer, v *seed.VerifiedCheckpoint, previousHeight uint64, now time.Time) error {
	if p.maxPinAge < 0 || p.maxSnapshotAge < 0 {
		return errors.New("checkpoint age limits must be positive durations")
	}
	stamp := v.UC.InputRecord.Timestamp
	height := v.Manifest.ExecutionCheckpoint.Height
	if height < previousHeight {
		fmt.Fprintf(w, "warning: replacing checkpoint block %d with older block %d\n", previousHeight, height)
	}
	if stamp == 0 || stamp > uint64(now.Unix()) {
		if p.maxSnapshotAge > 0 {
			return errors.New("cannot establish snapshot age under --max-snapshot-age")
		}
		fmt.Fprintf(w, "warning: certified snapshot block %d has unknown age\n", height)
	} else {
		age := now.Sub(time.Unix(int64(stamp), 0))
		fmt.Fprintf(w, "certified snapshot block %d, age %s\n", height, age.Round(time.Second))
		if p.maxSnapshotAge > 0 && age > p.maxSnapshotAge {
			return fmt.Errorf("snapshot age %s exceeds --max-snapshot-age %s; use --new-checkpoint to choose again", age.Round(time.Second), p.maxSnapshotAge)
		}
		if age > 24*time.Hour {
			fmt.Fprintln(w, "warning: the certified snapshot is older than one day")
		}
	}
	if err := p.checkSeedPinConfirmation(w, v, now); err != nil {
		return err
	}
	if p.headRPC != "" {
		if head, err := finalizedHeight(ctx, p.headRPC, 0); err == nil {
			fmt.Fprintf(w, "%d finalized blocks remaining at the reference RPC\n", head-min(head, height))
		} else {
			fmt.Fprintln(w, "remaining finalized blocks unavailable from the reference RPC")
		}
	}
	return nil
}

func (p checkpointFetchPolicy) checkSeedPinConfirmation(w io.Writer, v *seed.VerifiedCheckpoint, now time.Time) error {
	return p.checkPinConfirmation(v.Bundle.Entries[v.Pin.RootEpoch-1], now, func(message string) {
		fmt.Fprintln(w, "warning:", message)
	})
}

func (p checkpointFetchPolicy) checkPinConfirmation(entry *types.RootTrustBaseV2, now time.Time, warn func(string)) error {
	if p.maxPinAge < 0 {
		return errors.New("--max-pin-age must be a positive duration")
	}
	const unconfirmed = "checkpoint pin has no recent independent confirmation"
	if entry == nil {
		message := unconfirmed + "; no verified UTB EntryID is available for this checkpoint"
		if p.maxPinAge > 0 {
			return errors.New(message)
		}
		warn(message)
		return nil
	}
	id, err := entry.EntryID()
	if err != nil {
		return err
	}
	entryID := fmt.Sprintf("0x%x", id)
	var record struct {
		Network     types.NetworkID `json:"network"`
		Epoch       uint64          `json:"epoch"`
		EntryID     string          `json:"entryId"`
		ConfirmedAt int64           `json:"confirmedAt"`
	}
	valid := false
	if p.confirmation != "" {
		raw, err := seed.ReadFileBounded(p.confirmation, 4096)
		valid = err == nil && json.Unmarshal(raw, &record) == nil && record.Network == entry.NetworkID &&
			record.Epoch == entry.Epoch && record.EntryID == entryID && record.ConfirmedAt > 0 && record.ConfirmedAt <= now.Unix()
	}
	age := now.Sub(time.Unix(record.ConfirmedAt, 0))
	if valid && age <= 7*24*time.Hour && (p.maxPinAge == 0 || age <= p.maxPinAge) {
		return nil
	}
	message := fmt.Sprintf("%s; compare the EntryID with independent sources using: ubft trust-base utb-compare --epoch %d --network %d --expect-id %s --source <independent-mirror-1> --source <independent-mirror-2> --confirmation-out <confirmation-file>", unconfirmed, entry.Epoch, entry.NetworkID, entryID)
	if p.maxPinAge > 0 && (!valid || age > p.maxPinAge) {
		return errors.New(message)
	}
	warn(message)
	return nil
}

func seedPublishCmd() *cobra.Command {
	var pf seedPinFlags
	var trustBase, bundleURL, bundleFile, archiveDir, activationDir, ethRPC, chain, datadir, ureth, out, configID string
	var activationRPC string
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
			opt, err := checkpointOptions(pins, trustBase, maxBytes, configID)
			if err != nil {
				return err
			}
			if watch {
				opt = seed.NewPublisher(opt)
			}
			if (bundleURL == "") == (bundleFile == "") {
				return errors.New("give exactly one of --bundle-url and --utb-bundle")
			}
			if timeout <= 0 || interval <= 0 {
				return errors.New("--timeout and --interval must be positive")
			}
			var fetchActivation func(context.Context, uint64) ([]byte, error)
			if activationRPC != "" {
				if err := validatePairedActivationOrigin(activationRPC); err != nil {
					return err
				}
				client := pairedActivationHTTP(15 * time.Second)
				defer client.CloseIdleConnections()
				fetchActivation = func(ctx context.Context, epoch uint64) ([]byte, error) {
					return fetchPairedActivationBundle(ctx, client, activationRPC, epoch, seed.MaxActivationBytes)
				}
			}
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			once := func(ctx context.Context, startup bool) error {
				in := seed.ExportInput{GenesisID: pins.GenesisID, ArchiveDir: archiveDir, ActivationDir: activationDir,
					FetchActivation: fetchActivation, Now: time.Now()}
				var height uint64
				read := func(ctx context.Context) error {
					var err error
					if bundleFile != "" {
						in.UTBBundle, err = seed.ReadFileBounded(bundleFile, seed.MaxUTBBytes)
					} else {
						in.UTBBundle, err = httpGetBounded(ctx, strings.TrimRight(bundleURL, "/")+"/api/v1/utb/bundle", seed.MaxUTBBytes)
					}
					if err != nil {
						return fmt.Errorf("reading signed trust-base history: %w", err)
					}
					height, err = finalizedHeight(ctx, ethRPC, lag)
					return err
				}
				if err := waitForCheckpointReplica(ctx, startup, read); err != nil {
					return err
				}
				in.Ureth = func(height uint64, hash string) (*seed.UrethRef, error) { return urethRef(ctx, ethRPC, height, hash) }
				got, err := seed.PublishCheckpoint(ctx, in, opt, height, out, keep, func(ctx context.Context, height uint64, path string, lock *os.File) error {
					exporter := exec.CommandContext(ctx, ureth, "checkpoint-export", "--chain", chain, "--datadir", datadir,
						"--block", strconv.FormatUint(height, 10), "--output", path)
					exporter.Stdout, exporter.Stderr = cmd.OutOrStdout(), cmd.ErrOrStderr()
					exporter.ExtraFiles = []*os.File{lock}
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
			return runCheckpointPublisher(ctx, cmd.ErrOrStderr(), watch, timeout, interval, once)
		},
	}
	pf.add(cmd)
	f := cmd.Flags()
	f.StringVar(&trustBase, "trust-base", "", "local genesis trust base")
	f.StringVar(&configID, "utb-protocol-config-id", "", checkpointProtocolPinUsage)
	f.StringVar(&bundleURL, "bundle-url", "", "root's read-only UTB bundle listener")
	f.StringVar(&bundleFile, "utb-bundle", "", "locally maintained signed UTB bundle file in place of --bundle-url")
	f.StringVar(&archiveDir, "archive", "", "full-history shard replica's archive directory")
	f.StringVar(&activationDir, "activation-dir", "", "directory of Q3 journal exports named activation-N.cbor (default: read bundles from the shard archive)")
	f.StringVar(&activationRPC, "activation-rpc", "", "loopback root operator RPC for missing Q3 activation bundles, e.g. http://127.0.0.1:8002")
	cmd.MarkFlagsMutuallyExclusive("activation-dir", "activation-rpc")
	f.StringVar(&ethRPC, "eth-rpc", "", "replica execution client's RPC URL")
	f.StringVar(&chain, "chain", "", "replica execution chain configuration")
	f.StringVar(&datadir, "datadir", "", "replica execution datadir")
	f.StringVar(&ureth, "ureth", "unicity-reth", "execution client binary with checkpoint-export")
	f.StringVar(&out, "out", "", "dedicated directory served by a static HTTP server")
	f.Uint64Var(&lag, "lag-blocks", 128, "stay this many blocks behind reported finality to allow the replica to persist its state")
	f.IntVar(&keep, "keep", 3, "number of complete generations to retain (1 through 8)")
	f.Int64Var(&maxBytes, "max-checkpoint-bytes", 0, "maximum published checkpoint bytes (default 64 GiB)")
	f.BoolVar(&watch, "watch", false, "wait for the replica, publish, and retry failures sooner than the normal interval")
	f.DurationVar(&interval, "interval", 6*time.Hour, "interval after a successful publication with --watch")
	f.DurationVar(&timeout, "timeout", 30*time.Minute, "time limit for each publication")
	for _, name := range []string{"trust-base", "full-shard-conf", "archive", "eth-rpc", "chain", "datadir", "out"} {
		_ = cmd.MarkFlagRequired(name)
	}
	return cmd
}

// The replica starts alongside the publisher. Reuse the successful reads for
// the first export, without waiting for a full publication interval on startup.
func waitForCheckpointReplica(ctx context.Context, startup bool, read func(context.Context) error) error {
	if !startup {
		return read(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for {
		err := read(ctx)
		if err == nil {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("waiting for checkpoint replica: %w", err)
		case <-time.After(2 * time.Second):
		}
	}
}

func runCheckpointPublisher(ctx context.Context, log io.Writer, watch bool, timeout, interval time.Duration, publish func(context.Context, bool) error) error {
	retries := [...]time.Duration{time.Minute, 2 * time.Minute, 5 * time.Minute}
	failures := 0
	startup := watch
	for {
		attempt, cancel := context.WithTimeout(ctx, timeout)
		err := publish(attempt, startup)
		cancel()
		if !watch {
			return err
		}
		startup = false
		if ctx.Err() != nil {
			return nil
		}
		delay := interval
		if err == nil {
			failures = 0
		} else {
			delay = min(interval, retries[failures])
			failures = min(failures+1, len(retries)-1)
			fmt.Fprintf(log, "checkpoint publication failed: %v (retry in %s)\n", err, delay)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(delay):
		}
	}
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
