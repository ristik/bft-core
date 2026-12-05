package cmd

// `ubft seed`: the public sync seed (VT-11, bft-core#1151). A synced validator exports a seed (the trust-base history, the certified checkpoint,
// the archive frontier, the execution head), serves it read-only or hands the directory to any web server; a new validator fetches it from one or
// more sources, verifies it against the pinned genesis EntryID alone, and imports it. Nothing in a seed is trusted: see package seed.
//
//	export  read the node's own state (root RPC, archive directory, shard status, execution client) and write a verified seed directory
//	serve   read-only HTTP over a seed directory (loopback by default)
//	fetch   take a seed from several sources, refuse on disagreement, verify, write the verified directory
//	import  verify a seed directory and place it in a validator home (and load its trust-base history into the entry stores)

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rpc"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/evm/archive/seed"
)

const seedHTTPTimeout = 30 * time.Second

func newSeedCmd(base *baseFlags) *cobra.Command {
	cmd := &cobra.Command{Use: "seed", Short: "Export, serve, fetch and import the public sync seed of a validator network"}
	cmd.AddCommand(seedExportCmd(), seedServeCmd(), seedFetchCmd(), seedImportCmd(base), seedRestorePinCmd(), seedPublishCmd())
	return cmd
}

func httpGetBounded(ctx context.Context, rawURL string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: seedHTTPTimeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", rawURL, resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: more than %d bytes", rawURL, max)
	}
	return b, nil
}

func seedExportCmd() *cobra.Command {
	var bundleURL, utbFile, genesisID, archiveDir, shardStatus, ethRPC, out, baseEvidence string
	var replace bool
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Write a verified seed from this validator's own state (run on a synced validator)",
		Long: "Reads the signed trust-base history (from the root's isolated bundle listener, --utb-bundle-address, or from --utb-bundle), the newest certified record of the shard node's archive " +
			"directory (immutable files, readable while the node runs), optionally the shard node's frontier pins and the execution client's head, and writes " +
			"manifest.json and the payload files to --out. The seed is verified from the same bytes before anything is written.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			pin, err := seed.ParseGenesisID(genesisID)
			if err != nil {
				return err
			}
			if (bundleURL == "") == (utbFile == "") {
				return errors.New("give exactly one of --bundle-url and --utb-bundle")
			}
			in := seed.ExportInput{GenesisID: pin, ArchiveDir: archiveDir, Now: time.Now(), BaseEvidence: baseEvidence}
			if utbFile != "" {
				if in.UTBBundle, err = seed.ReadFileBounded(utbFile, seed.MaxUTBBytes); err != nil {
					return err
				}
			} else if in.UTBBundle, err = httpGetBounded(ctx, strings.TrimRight(bundleURL, "/")+"/api/v1/utb/bundle", seed.MaxUTBBytes); err != nil {
				return fmt.Errorf("reading the trust-base history from the root's bundle listener (is --utb-bundle-address set on the root?): %w", err)
			}
			if shardStatus != "" {
				if in.StatusJSON, err = httpGetBounded(ctx, strings.TrimRight(shardStatus, "/")+"/api/v1/operator/status", 1<<20); err != nil {
					return err
				}
			}
			if ethRPC != "" {
				in.Ureth = func(height uint64, hash string) (*seed.UrethRef, error) { return urethRef(ctx, ethRPC, height, hash) }
			}
			v, err := seed.Export(in, out, replace)
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), v.Summary())
			fmt.Fprintf(cmd.OutOrStdout(), "written to %s (serve it with `ubft seed serve --dir %s`, or give the directory to any web server)\n", out, out)
			return nil
		}}
	cmd.Flags().StringVar(&bundleURL, "bundle-url", "", "base URL of the root's isolated read-only bundle listener (the root's --utb-bundle-address), not its operator RPC")
	cmd.Flags().BoolVar(&replace, "replace", false, "replace an existing --out directory (an atomic exchange on Linux; elsewhere the replacement is refused and nothing is changed: remove the directory first)")
	cmd.Flags().StringVar(&utbFile, "utb-bundle", "", "a trust-base history bundle file instead of --bundle-url (`ubft trust-base utb-export`)")
	cmd.Flags().StringVar(&genesisID, "utb-genesis-id", "", "the pinned EntryID of the UTB genesis entry (0x-prefixed): the export is checked against it")
	cmd.Flags().StringVar(&archiveDir, "archive", "", "the shard node's archive directory")
	cmd.Flags().StringVar(&shardStatus, "shard-status", "", "the shard node's status server base URL (adds the archive frontier pins)")
	cmd.Flags().StringVar(&ethRPC, "eth-rpc", "", "the execution client's RPC (records its head, and refuses an export when it lacks the archive tip's block)")
	cmd.Flags().StringVar(&out, "out", "seed", "the seed directory to write")
	cmd.Flags().StringVar(&baseEvidence, "base-evidence", "", "also write the evidence of the seed's block to this new file, for a start at that block (`seed restore-pin --base-evidence`)")
	_ = cmd.MarkFlagRequired("utb-genesis-id")
	_ = cmd.MarkFlagRequired("archive")
	return cmd
}

// urethRef asks the execution client for the archive tip's block (by number, then compares its hash) and for its head.
func urethRef(ctx context.Context, endpoint string, height uint64, hash string) (*seed.UrethRef, error) {
	c, err := rpc.DialContext(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	var at struct {
		Hash string `json:"hash"`
	}
	if err := c.CallContext(ctx, &at, "eth_getBlockByNumber", hexutil.EncodeUint64(height), false); err != nil {
		return nil, err
	}
	if !strings.EqualFold(at.Hash, hash) {
		return nil, fmt.Errorf("block %d is %s, the certified archive tip says %s", height, at.Hash, hash)
	}
	var head struct {
		Number hexutil.Uint64 `json:"number"`
		Hash   string         `json:"hash"`
	}
	if err := c.CallContext(ctx, &head, "eth_getBlockByNumber", "latest", false); err != nil {
		return nil, err
	}
	return &seed.UrethRef{HeadNumber: uint64(head.Number), HeadHash: head.Hash, Mode: "engine-resync"}, nil
}

func seedServeCmd() *cobra.Command {
	var dir, listen, genesisID string
	var allowNonLoopback bool
	cmd := &cobra.Command{
		Use:   "serve",
		Short: "Serve a seed directory read-only over HTTP (off unless run; loopback unless --listen says otherwise)",
		Long: "GET and HEAD of manifest.json and the three payload files, nothing else. The seed is public data that every importer verifies, so the server holds no " +
			"secret; bind a non-loopback address only deliberately (--allow-non-loopback), or give the directory to a web server of your choice.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			host, _, err := net.SplitHostPort(listen)
			if err != nil {
				return fmt.Errorf("--listen: %w", err)
			}
			if ip := net.ParseIP(host); (ip == nil || !ip.IsLoopback()) && host != "localhost" && !allowNonLoopback {
				return fmt.Errorf("--listen %s is not loopback: pass --allow-non-loopback to serve the seed on that address", listen)
			}
			if genesisID != "" { // verify what is about to be served
				pin, err := seed.ParseGenesisID(genesisID)
				if err != nil {
					return err
				}
				v, err := seed.VerifyDir(dir, seed.Pins{GenesisID: pin})
				if err != nil {
					return fmt.Errorf("refusing to serve a seed that does not verify: %w", err)
				}
				fmt.Fprintln(cmd.ErrOrStderr(), "verified:", v.Summary())
			} else if _, err := seed.DecodeManifestFile(dir); err != nil {
				return err
			}
			srv := &http.Server{Addr: listen, Handler: seed.Handler(dir), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
				WriteTimeout: 10 * time.Minute, IdleTimeout: 30 * time.Second}
			ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt)
			defer stop()
			go func() {
				<-ctx.Done()
				sctx, c := context.WithTimeout(context.Background(), 5*time.Second)
				defer c()
				_ = srv.Shutdown(sctx)
			}()
			fmt.Fprintf(cmd.ErrOrStderr(), "serving %s read-only on http://%s\n", dir, listen)
			if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				return err
			}
			return nil
		}}
	cmd.Flags().StringVar(&dir, "dir", "seed", "the seed directory (from `seed export` or `seed fetch`)")
	cmd.Flags().StringVar(&listen, "listen", "127.0.0.1:8480", "the address to serve on")
	cmd.Flags().BoolVar(&allowNonLoopback, "allow-non-loopback", false, "allow a non-loopback --listen address")
	cmd.Flags().StringVar(&genesisID, "utb-genesis-id", "", "verify the directory against this pinned genesis EntryID before serving")
	return cmd
}

type seedPinFlags struct {
	genesisID, shardConf string
	minEpoch             uint64
}

func (f *seedPinFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.genesisID, "utb-genesis-id", "", "the pinned EntryID of the UTB genesis entry (0x-prefixed): the only trust anchor of the seed")
	cmd.Flags().StringVar(&f.shardConf, "full-shard-conf", "", "this node's own shard configuration: the checkpoint must be of its partition and shard")
	cmd.Flags().Uint64Var(&f.minEpoch, "min-epoch", 0, "refuse a seed whose trust-base history ends before this epoch")
	_ = cmd.MarkFlagRequired("utb-genesis-id")
}

func (f *seedPinFlags) pins() (seed.Pins, error) {
	pin, err := seed.ParseGenesisID(f.genesisID)
	if err != nil {
		return seed.Pins{}, err
	}
	p := seed.Pins{GenesisID: pin, MinTipEpoch: f.minEpoch}
	if f.shardConf != "" {
		pdr, err := util.ReadJsonFile(f.shardConf, &types.PartitionDescriptionRecord{})
		if err != nil {
			return seed.Pins{}, fmt.Errorf("reading --full-shard-conf: %w", err)
		}
		p.Partition, p.Shard, p.ShardConf = &pdr.PartitionID, &pdr.ShardID, pdr
	}
	return p, nil
}

func seedFetchCmd() *cobra.Command {
	var from []string
	var out, trustBase, configID string
	var minSources int
	var maxCheckpointBytes int64
	var excluded []string
	var policy checkpointFetchPolicy
	var fetchReplace, checkpoint, newCheckpoint bool
	var pf seedPinFlags
	cmd := &cobra.Command{
		Use:   "fetch",
		Short: "Fetch a seed from one or more sources, refuse on disagreement, verify it, write the verified directory",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pins, err := pf.pins()
			if err != nil {
				return err
			}
			if len(from) == 0 {
				return errors.New("--from is required")
			}
			if newCheckpoint && !checkpoint {
				return errors.New("--new-checkpoint requires --checkpoint")
			}
			if checkpoint {
				if len(from) != 1 || minSources != 1 || fetchReplace {
					return errors.New("--checkpoint needs one catalog URL and a stable destination without --replace")
				}
				opt, err := checkpointOptions(pins, trustBase, maxCheckpointBytes, configID)
				if err != nil {
					return err
				}
				opt.Progress = checkpointDownloadProgress(cmd.ErrOrStderr())
				opt.NewCheckpoint = newCheckpoint
				opt.Exclude = excluded
				ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt)
				defer cancel()
				opt.CheckSelection = func(v *seed.VerifiedCheckpoint, previousHeight uint64) error {
					return policy.check(ctx, cmd.ErrOrStderr(), v, previousHeight, time.Now())
				}
				got, err := seed.FetchCheckpoint(ctx, from[0], out, opt)
				if err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), got.Summary())
				fmt.Fprintf(cmd.OutOrStdout(), "verified checkpoint block %d in %s\n", got.Manifest.ExecutionCheckpoint.Height, out)
				return nil
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), 30*time.Minute)
			defer cancel()
			got, err := seed.Fetch(ctx, from, seed.FetchOptions{Pins: pins, MinSources: minSources})
			if err != nil {
				return err
			}
			if err := seed.WriteDir(out, got.Files, got.ManifestRaw, fetchReplace); err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), got.Summary())
			fmt.Fprintf(cmd.OutOrStdout(), "agreeing sources: %s\n", strings.Join(got.Sources, ", "))
			for _, u := range got.Unreachable {
				fmt.Fprintf(cmd.ErrOrStderr(), "unreachable: %s\n", u)
			}
			fmt.Fprintf(cmd.OutOrStdout(), "written to %s; import it with `ubft seed import --dir %s`\n", out, out)
			return nil
		}}
	cmd.Flags().StringArrayVar(&from, "from", nil, "a seed source base URL (repeat for several: they are compared, and any disagreement refuses)")
	cmd.Flags().StringVar(&out, "out", "seed", "the directory to write the verified seed to")
	cmd.Flags().IntVar(&minSources, "min-sources", 1, "how many sources must answer with the same manifest (equivalent URL spellings count once; choose mirrors that are independent of each other: two names of one machine are not two sources)")
	cmd.Flags().BoolVar(&fetchReplace, "replace", false, "replace an existing --out directory (an atomic exchange on Linux; elsewhere the replacement is refused and nothing is changed: remove the directory first)")
	cmd.Flags().BoolVar(&checkpoint, "checkpoint", false, "select a certified execution checkpoint from a static catalog and resume verified files")
	cmd.Flags().StringVar(&trustBase, "trust-base", "", "local genesis trust base (required with --checkpoint)")
	cmd.Flags().StringVar(&configID, "utb-protocol-config-id", "", "with --checkpoint: "+checkpointProtocolPinUsage)
	cmd.Flags().Int64Var(&maxCheckpointBytes, "max-checkpoint-bytes", 0, "maximum checkpoint download bytes (default 64 GiB)")
	cmd.Flags().BoolVar(&newCheckpoint, "new-checkpoint", false, "discard the seed at --out and its partial download, then choose the newest verified checkpoint")
	cmd.Flags().StringArrayVar(&excluded, "exclude-checkpoint", nil, "skip a refused checkpoint manifest digest when selecting from the catalog (repeat for more)")
	policy.add(cmd)
	pf.add(cmd)
	return cmd
}

func seedImportCmd(base *baseFlags) *cobra.Command {
	var dir, home, genesisFile, rootDB, shardDB string
	var sources []string
	var replace bool
	var pf seedPinFlags
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Verify a seed directory and place it in a validator home (the node then starts as a follower and catches up from its peers)",
		Long: "Verifies the directory exactly as `seed fetch` does (the directory is never trusted), writes <home>/seed/{manifest.json, payload, import.json}, and, when " +
			"--utb-genesis and --root-utb-db/--shard-utb-db are given, loads the verified trust-base history into those entry stores through the store's own authenticated " +
			"append. Archive records and the execution state are not in the seed: the follower fetches and replays them from its peers, authenticating each step.",
		RunE: func(cmd *cobra.Command, _ []string) error {
			pins, err := pf.pins()
			if err != nil {
				return err
			}
			v, err := seed.VerifyDir(dir, pins)
			if err != nil {
				return err
			}
			if genesisFile == "" && (rootDB != "" || shardDB != "") {
				return errors.New("--root-utb-db and --shard-utb-db need --utb-genesis")
			}
			// 0. the destination first: a refused replacement must change nothing, so it is decided before any store is touched
			// (and the destination lock is held until the record is published, so two imports of this home cannot interleave)
			txn, err := seed.BeginImport(home, v, replace)
			if err != nil {
				return err
			}
			defer txn.Close()
			// 1. open every requested store (this validates the genesis file and the pin), 2. install the history into each (the store's own authenticated
			// appends, idempotent: a retry resumes), 3. only then publish the import record. A failure before step 3 leaves no record, and the same seed
			// can be imported again without --replace.
			type opened struct {
				path  string
				store *utbstore.Store
				close func()
			}
			var stores []opened
			defer func() {
				for _, o := range stores {
					o.close()
				}
			}()
			for _, db := range []struct{ path, def string }{{rootDB, rootUTBEntriesDBFileName}, {shardDB, shardUTBEntriesDBFileName}} {
				if db.path == "" {
					continue
				}
				store, closeStore, err := openUTBEntryStore(base, genesisFile, pf.genesisID, db.path, db.def, nil)
				if err != nil {
					return err
				}
				stores = append(stores, opened{db.path, store, closeStore})
			}
			for _, o := range stores {
				added, err := gettrustbase.InstallBundle(o.store, v.Bundle)
				if err != nil {
					return fmt.Errorf("%s: %w (nothing is published; run the same import again to resume)", o.path, err)
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s: added %d trust-base entries; tip epoch %d\n", o.path, added, o.store.Tip().Epoch)
			}
			rec, err := txn.Commit(sources, time.Now())
			if err != nil {
				return err
			}
			fmt.Fprintln(cmd.OutOrStdout(), v.Summary())
			fmt.Fprintf(cmd.OutOrStdout(), "imported into %s/seed (seed %s)\n", home, rec.ManifestDigest)
			fmt.Fprintf(cmd.OutOrStdout(), "next: start the root with --utb-genesis and the shard node with --follow-source; `ubft validator status` shows the catch-up\n")
			return nil
		}}
	cmd.Flags().StringVar(&dir, "dir", "seed", "the seed directory (from `seed fetch` or `seed export`)")
	cmd.Flags().StringVar(&home, "home", "", "the validator home to import into")
	cmd.Flags().StringArrayVar(&sources, "source", nil, "where the seed came from (recorded for `validator status`)")
	cmd.Flags().BoolVar(&replace, "replace", false, "replace an earlier import")
	cmd.Flags().StringVar(&genesisFile, "utb-genesis", "", "the canonical UTB genesis entry file (to load the history into entry stores)")
	cmd.Flags().StringVar(&rootDB, "root-utb-db", "", "the root's UTB entries database to load the history into")
	cmd.Flags().StringVar(&shardDB, "shard-utb-db", "", "the shard node's UTB entries database to load the history into")
	_ = cmd.MarkFlagRequired("home")
	pf.add(cmd)
	return cmd
}

// seedRestorePinCmd is the preflight of a restore from a seed: it verifies the seed, derives the BodyID of the checkpoint's epoch from authenticated
// history, stages the exact UC and TR files the restore will read, and loads them back with the restore's own loader. It touches no validator state: a
// script runs it BEFORE stopping or clearing anything, and restores only if it succeeds.
func seedRestorePinCmd() *cobra.Command {
	var dir, trustBase, outPrefix string
	var bundles []string
	var noUTB, checkpoint, asJSON bool
	var configID string
	var pf seedPinFlags
	var af baseAdmissionFlags
	var pinPolicy checkpointFetchPolicy
	cmd := &cobra.Command{Use: "restore-pin", Short: "Verify a seed against this node's shard configuration and stage the restore pin (tip UC, TR and trust BodyID) without touching any validator state",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if pf.shardConf == "" {
				return errors.New("--full-shard-conf is required: the checkpoint must be verified to be of this node's shard before anything is stopped or erased")
			}
			pins, err := pf.pins()
			if err != nil {
				return err
			}
			var rp *seed.RestorePin
			var v *seed.Verified
			var genesis *types.RootTrustBaseV1
			var raws [][]byte
			var verified *seed.VerifiedCheckpoint
			if asJSON && !checkpoint {
				return errors.New("--json is supported with --checkpoint")
			}
			if checkpoint {
				if noUTB || len(bundles) != 0 {
					return errors.New("--checkpoint uses the seed's own verified activation bundles and requires UTB")
				}
				opt, err := checkpointOptions(pins, trustBase, 0, configID)
				if err != nil {
					return err
				}
				verified, err = seed.ReadCheckpointPin(dir, opt)
				if err != nil {
					return err
				}
				if err := pinPolicy.checkSeedPinConfirmation(cmd.ErrOrStderr(), verified, time.Now()); err != nil {
					return err
				}
				rp = verified.Pin
				v, genesis, raws = verified.Verified, opt.Genesis, verified.ActivationBundles()
			} else {
				v, err = seed.VerifyDir(dir, pins)
				if err != nil {
					return err
				}
				genesis, err = util.ReadJsonFile(trustBase, &types.RootTrustBaseV1{})
				if err != nil {
					return fmt.Errorf("reading --trust-base: %w", err)
				}
				for _, b := range bundles {
					raw, err := seed.ReadFileBounded(b, 4<<20)
					if err != nil {
						return err
					}
					raws = append(raws, raw)
				}
				var protocol q3format.ProtocolConfig // a UTB deployment without a pin: the activation bundles name the tuple
				if noUTB || configID != "" {
					if protocol, err = pinnedProtocol(genesis, !noUTB, true, configID); err != nil {
						return err
					}
				}
				rp, err = seed.ResolveRestorePin(v, genesis, protocol, raws, pins.ShardConf)
				if err != nil {
					return err
				}
			}
			ucPath, trPath := outPrefix+".uc.cbor", outPrefix+".tr.cbor"
			staged := map[string][]byte{ucPath: rp.UC, trPath: rp.TR}
			if af.evidence != "" { // checked before any file is written
				if staged[outPrefix+".admission.json"], err = af.admission(cmd.Context(), rp, v.UC, genesis, raws, pins.ShardConf); err != nil {
					return err
				}
			}
			for path, data := range staged {
				f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
				if err != nil {
					return err
				}
				if _, err := f.Write(data); err != nil {
					f.Close()
					return err
				}
				if err := f.Close(); err != nil {
					return err
				}
			}
			// the restore's own loader reads the staged bytes back: what is checked is what will be consumed
			uc, _, err := loadRestorePin(ucPath, trPath)
			if err != nil {
				return fmt.Errorf("the staged pin is not accepted by the restore loader: %w", err)
			}
			if uc.GetRootEpoch() != rp.RootEpoch {
				return errors.New("the staged pin is of another epoch than the verified checkpoint")
			}
			if asJSON {
				for _, entry := range verified.Bundle.Entries {
					if entry.Epoch == rp.RootEpoch {
						id, err := entry.EntryID()
						if err != nil {
							return err
						}
						return json.NewEncoder(cmd.OutOrStdout()).Encode(struct {
							Network     types.NetworkID `json:"network"`
							Epoch       uint64          `json:"epoch"`
							EntryID     string          `json:"entryId"`
							Height      uint64          `json:"height"`
							CertifiedAt uint64          `json:"certifiedAt"`
							BlockHash   string          `json:"blockHash"`
							StateRoot   string          `json:"stateRoot"`
							BodyID      string          `json:"bodyId"`
						}{entry.NetworkID, rp.RootEpoch, fmt.Sprintf("0x%x", id), verified.Manifest.ExecutionCheckpoint.Height, uc.InputRecord.Timestamp,
							fmt.Sprintf("0x%x", uc.InputRecord.BlockHash), fmt.Sprintf("0x%x", uc.InputRecord.Hash), fmt.Sprintf("0x%x", rp.BodyID)})
					}
				}
				return errors.New("the verified history is missing the checkpoint's epoch")
			}
			fmt.Fprintf(cmd.OutOrStdout(), "epoch=%d blockHash=0x%x bodyID=0x%x\n", rp.RootEpoch, uc.InputRecord.BlockHash, rp.BodyID) // bodyID last: documented commands take the rest of the line
			return nil
		}}
	cmd.Flags().StringVar(&dir, "dir", "seed", "the seed directory")
	pf.add(cmd)
	af.add(cmd)
	pinPolicy.addPinFlags(cmd)
	cmd.Flags().StringVar(&trustBase, "trust-base", "", "the genesis (epoch 1) trust base file")
	cmd.Flags().StringArrayVar(&bundles, "bundle", nil, "a root activation bundle file (q3/bundle encoding), repeated in epoch order: epochs 2 through the checkpoint's")
	cmd.Flags().StringVar(&outPrefix, "out", "", "prefix of the staged files: <out>.uc.cbor and <out>.tr.cbor, and <out>.admission.json with --base-evidence (created exclusively)")
	cmd.Flags().BoolVar(&noUTB, "no-utb", false, "the deployment is not a UTB one")
	cmd.Flags().StringVar(&configID, "utb-protocol-config-id", "", utbProtocolPinUsage)
	cmd.Flags().BoolVar(&checkpoint, "checkpoint", false, "verify the format 2 pin and activation bundles from the checkpoint seed")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the verified format 2 pin as JSON")
	_ = cmd.MarkFlagRequired("trust-base")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}
