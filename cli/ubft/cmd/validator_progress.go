package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"net/http"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/spf13/cobra"
	"github.com/unicitynetwork/bft-go-base/types"
)

const progressCaveat = "A lost turn proves no fault of a single validator."

// A nil count means the source supplies no usable coverage. Coverage is kept
// separate from completeness so a missing archive entry cannot turn into a miss.
type progressCount struct {
	Lost       uint64            `json:"lost"`
	Rounds     uint64            `json:"rounds"`
	ByLeader   map[string]uint64 `json:"byLeader,omitempty"`
	Unassigned uint64            `json:"unknownLeader,omitempty"`
}

type progressEpoch struct {
	Epoch            uint64         `json:"epoch"`
	Start            uint64         `json:"rootEpochStart"`
	Root             *progressCount `json:"ordinaryRoot"`
	RootBootstrap    *progressCount `json:"rootBootstrap"`
	RootHandoff      *progressCount `json:"rootHandoff"`
	RootRecovery     *progressCount `json:"rootRecovery"`
	RootComplete     bool           `json:"rootComplete"`
	EVM              *progressCount `json:"evm"`
	EVMFirstHeight   uint64         `json:"evmFromHeight,omitempty"`
	EVMLastHeight    uint64         `json:"evmThroughHeight,omitempty"`
	EVMEdgeExcluded  bool           `json:"evmHandoffExcluded,omitempty"`
	EVMSourceLimited bool           `json:"evmSourceLimited,omitempty"`
}

type validatorProgressReport struct {
	Caveat              string          `json:"caveat"`
	ObservedAt          time.Time       `json:"observedAt"`
	ExecutionFinalized  uint64          `json:"executionFinalizedHeight"`
	ExecutionHash       common.Hash     `json:"executionFinalizedHash"`
	RootProgressSeconds *uint64         `json:"secondsSinceLastOrdinaryRootCommit"`
	EVMProgressSeconds  *uint64         `json:"secondsSinceLastCertifiedExecutionProgress"`
	Epochs              []progressEpoch `json:"epochs"`
}

func validatorProgressCmd() *cobra.Command {
	var execution, history, genesis, executionGenesis, rootDB, rootGenesis, format string
	var confs []string
	var epochs, partition uint32
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "progress",
		Short: "Report lost root and EVM turns from finalized history",
		Long: "Reports measured coverage by root epoch from public execution companions and signed trust history. " +
			"For root gaps, supply an offline copy of a root database and its root genesis identity. " +
			"Optional EVM shard configurations allow attribution to the scheduled EVM leader. " + progressCaveat,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if epochs == 0 || epochs > 100 || partition == 0 || timeout <= 0 {
				return fmt.Errorf("require 1 to 100 epochs, a positive partition and a positive timeout")
			}
			if format != "text" && format != "json" && format != "prometheus" {
				return fmt.Errorf("--format must be text, json or prometheus")
			}
			pin, err := parsePin32("utb-genesis", genesis)
			if err != nil {
				return err
			}
			var rootID [32]byte
			if rootDB != "" {
				id, err := parsePin32("root-genesis-id", rootGenesis)
				if err != nil {
					return err
				}
				rootID = [32]byte(id)
			}
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			raw, err := fetchUTBHistory(ctx, history, "", 1)
			if err != nil {
				return err
			}
			bundle, err := types.DecodeTrustBaseBundle(raw, types.TrustBaseLimits{MaxBytes: len(raw), MaxEntries: len(raw)/16 + 1})
			if err != nil {
				return err
			}
			if err := types.VerifyTrustBaseBundle(bundle, [32]byte(pin)); err != nil {
				return err
			}
			pdrs, err := progressShardConfigs(confs, types.PartitionID(partition))
			if err != nil {
				return err
			}
			rpc := ethExecution{url: execution, client: &http.Client{Timeout: 10 * time.Second}}
			if executionGenesis != "" {
				pin, err := parsePin32("execution-genesis", executionGenesis)
				if err != nil {
					return err
				}
				var block signedUCBlock
				if err := rpc.call(ctx, "eth_getBlockByNumber", []any{"0x0", false}, &block); err != nil || block.Hash != common.Hash(pin) {
					return fmt.Errorf("execution RPC did not return the pinned genesis: %v", err)
				}
			}
			start := len(bundle.Entries) - min(len(bundle.Entries), int(epochs))
			report := validatorProgressReport{Caveat: progressCaveat, Epochs: make([]progressEpoch, 0, len(bundle.Entries)-start)}
			for _, e := range bundle.Entries[start:] {
				report.Epochs = append(report.Epochs, progressEpoch{Epoch: e.Epoch, Start: e.EpochStart})
			}
			if err := report.readExecution(ctx, rpc, bundle.Entries, types.PartitionID(partition), pdrs); err != nil {
				return err
			}
			if rootDB != "" {
				if err := report.readRoot(ctx, rootDB, rootID, bundle.Entries); err != nil {
					return err
				}
			}
			return report.write(cmd.OutOrStdout(), format)
		},
	}
	cmd.Flags().StringVar(&execution, "execution", "", "execution JSON-RPC endpoint")
	cmd.Flags().StringVar(&history, "history", "", "base URL of the published signed trust history")
	cmd.Flags().StringVar(&genesis, "utb-genesis", "", "independently pinned genesis trust-base EntryID")
	cmd.Flags().StringVar(&executionGenesis, "execution-genesis", "", "expected hash of execution block zero")
	cmd.Flags().StringVar(&rootDB, "root-db", "", "offline snapshot of the root database, opened read-only")
	cmd.Flags().StringVar(&rootGenesis, "root-genesis-id", "", "root signing domain genesis identity for --root-db")
	cmd.Flags().StringSliceVar(&confs, "shard-conf", nil, "EVM shard configuration JSON files, checked against certified hashes")
	cmd.Flags().Uint32Var(&epochs, "epochs", 20, "number of latest root epochs to report")
	cmd.Flags().Uint32Var(&partition, "partition", 8, "EVM partition ID for the unsharded execution RPC")
	cmd.Flags().StringVar(&format, "format", "text", "text, json or prometheus")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "overall scan time budget")
	for _, flag := range []string{"execution", "history", "utb-genesis"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func progressAge(observed time.Time, stamp uint64) *uint64 {
	if stamp > math.MaxInt64 || stamp == 0 || observed.Unix() < 0 {
		return nil
	}
	age := uint64(observed.Unix()) - min(uint64(observed.Unix()), stamp)
	return &age
}

func (c *progressCount) miss(leader string, count uint64) {
	c.Lost += count
	if leader == "" {
		c.Unassigned += count
		return
	}
	if c.ByLeader == nil {
		c.ByLeader = make(map[string]uint64)
	}
	c.ByLeader[leader] += count
}

func progressRatio(c *progressCount) string {
	if c == nil || c.Rounds == 0 {
		return "unknown"
	}
	return fmt.Sprintf("%d/%d", c.Lost, c.Rounds)
}

func progressTime(seconds *uint64) string {
	if seconds == nil {
		return "unknown"
	}
	return fmt.Sprintf("%ds", *seconds)
}

func (e progressEpoch) counts() []struct {
	kind string
	data *progressCount
} {
	return []struct {
		kind string
		data *progressCount
	}{{"root_ordinary", e.Root}, {"root_bootstrap", e.RootBootstrap}, {"root_handoff", e.RootHandoff}, {"root_recovery", e.RootRecovery}, {"evm", e.EVM}}
}

func (r validatorProgressReport) write(w io.Writer, format string) error {
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	}
	if format == "prometheus" {
		return r.writeMetrics(w)
	}
	out := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(out, "%s\nRoot progress age %s, EVM progress age %s\n", r.Caveat, progressTime(r.RootProgressSeconds), progressTime(r.EVMProgressSeconds))
	fmt.Fprintln(out, "EVM ratios cover the shown heights. Handoff recertifications are excluded at epoch boundaries.")
	fmt.Fprintln(out, "EPOCH\tORDINARY ROOT\tBOOTSTRAP\tHANDOFF\tRECOVERY\tEVM REPEATS\tEVM HEIGHTS")
	for _, e := range r.Epochs {
		heights := "unknown"
		if e.EVM != nil {
			heights = fmt.Sprintf("%d–%d", e.EVMFirstHeight, e.EVMLastHeight)
		}
		root := progressRatio(e.Root)
		if e.Root != nil && e.Root.Rounds != 0 && !e.RootComplete {
			root += " (partial)"
		}
		fmt.Fprintf(out, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", e.Epoch, root,
			progressRatio(e.RootBootstrap), progressRatio(e.RootHandoff), progressRatio(e.RootRecovery), progressRatio(e.EVM), heights)
		for _, kind := range e.counts() {
			if kind.data == nil || kind.data.Lost == 0 {
				continue
			}
			var ids []string
			for id := range kind.data.ByLeader {
				ids = append(ids, id)
			}
			slices.Sort(ids)
			for _, id := range ids {
				fmt.Fprintf(out, "  %s leader %s: %d\n", kind.kind, id, kind.data.ByLeader[id])
			}
			if kind.data.Unassigned > 0 {
				fmt.Fprintf(out, "  %s leader unknown: %d\n", kind.kind, kind.data.Unassigned)
			}
		}
	}
	return out.Flush()
}

func (r validatorProgressReport) writeMetrics(w io.Writer) error {
	fmt.Fprintf(w, "# %s\n", r.Caveat)
	fmt.Fprintln(w, "# TYPE unicity_validator_progress_lost_rounds gauge\n# TYPE unicity_validator_progress_covered_rounds gauge\n# TYPE unicity_validator_progress_unknown_leader_rounds gauge\n# TYPE unicity_validator_progress_scheduled_leader_lost_rounds gauge\n# TYPE unicity_validator_progress_source_limited gauge\n# TYPE unicity_validator_progress_age_seconds gauge")
	for _, e := range r.Epochs {
		for _, kind := range e.counts() {
			limited := kind.data == nil || kind.data.Rounds == 0 || (kind.kind != "evm" && !e.RootComplete) || (kind.kind == "evm" && e.EVMSourceLimited)
			labels := fmt.Sprintf("{epoch=%q,kind=%q}", fmt.Sprint(e.Epoch), kind.kind)
			value := 0
			if limited {
				value = 1
			}
			fmt.Fprintf(w, "unicity_validator_progress_source_limited%s %d\n", labels, value)
			if kind.data == nil {
				continue
			}
			fmt.Fprintf(w, "unicity_validator_progress_lost_rounds%s %d\nunicity_validator_progress_covered_rounds%s %d\nunicity_validator_progress_unknown_leader_rounds%s %d\n",
				labels, kind.data.Lost, labels, kind.data.Rounds, labels, kind.data.Unassigned)
			for _, id := range slices.Sorted(maps.Keys(kind.data.ByLeader)) {
				fmt.Fprintf(w, "unicity_validator_progress_scheduled_leader_lost_rounds{epoch=%q,kind=%q,leader=%q} %d\n",
					fmt.Sprint(e.Epoch), kind.kind, id, kind.data.ByLeader[id])
			}
		}
	}
	for _, age := range []struct {
		kind string
		data *uint64
	}{{"root", r.RootProgressSeconds}, {"evm", r.EVMProgressSeconds}} {
		if age.data != nil {
			fmt.Fprintf(w, "unicity_validator_progress_age_seconds{kind=%q} %d\n", age.kind, *age.data)
		}
	}
	return nil
}
