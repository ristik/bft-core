package cmd

import (
	"context"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/registry/client"
	"github.com/unicitynetwork/bft-go-base/types"
)

// timingFields are the values of a timing record in the order of certification.Pace.Millis, with the candidates that permittedAlone tries.
var timingFields = []struct {
	name, flag, usage string
	first, last, unit uint64 // milliseconds
}{
	{"root round", "root-round", "length of a root round", 1, 1_500, 1},
	{"early end", "early-end", "least duration of a root round in which a shard request waits", 1, 1_500, 1},
	{"EVM block interval", "block-interval", "least time between two EVM blocks, whole seconds", 1_000, 60_000, 1_000},
	{"T2 of the EVM", "t2", "timeout of the EVM shard", 1_000, 120_000, 1},
}

// govParametersCmd builds kind 11, SetParameters: the timing values of the running network.
func govParametersCmd() *cobra.Command {
	f := &proposeFlags{}
	values := make([]time.Duration, len(timingFields))
	var shardConfs []string
	cmd := &cobra.Command{Use: "parameters", Short: "Change the timing values: root round, early end, EVM block interval, T2 of the EVM",
		Long: `Builds SetParameters (kind 11) with all four values. A value without a flag stays as it is. The command shows the values in force, the
proposed ones and what each of them could become alone, and makes the checks of the roots: the relations between the values, the step
from the values in force, and with --shard-conf also the configurations of the other shards. A change that is too large for one step
needs several. The values apply after the delays of governance and the next epoch boundary of their own.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			gc, err := f.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer gc.close()
			current, err := timingInForce(cmd.Context(), gc)
			if err != nil {
				return err
			}
			next := current.Millis()
			for i, field := range timingFields {
				if !cmd.Flags().Changed(field.flag) {
					continue
				}
				if values[i] <= 0 || values[i]%time.Millisecond != 0 {
					return fmt.Errorf("%w: --%s %s is not a positive number of whole milliseconds", ErrGovernance, field.flag, values[i])
				}
				next[i] = uint64(values[i] / time.Millisecond) // #nosec G115 -- positive
			}
			proposed, err := certification.PaceOfMillis(next[0], next[1], next[2], next[3])
			if err != nil {
				return fmt.Errorf("%w: %w", ErrGovernance, err)
			}
			if err := printTiming(cmd.ErrOrStderr(), current, proposed); err != nil {
				return err
			}
			if proposed == current {
				return fmt.Errorf("%w: these are the values in force", ErrGovernance)
			}
			in := rootregistry.FoldInput{Timing: rootregistry.Timing{Current: current, Preceding: current},
				Installed: map[rootregistry.ShardKey]*types.PartitionDescriptionRecord{}}
			for _, path := range shardConfs {
				conf, err := readShardConf(path)
				if err != nil {
					return err
				}
				in.Installed[rootregistry.ShardKey{Partition: uint32(conf.PartitionID), Shard: string(conf.ShardID.Bytes())}] = conf
			}
			if err := in.CheckTiming(proposed); err != nil {
				return fmt.Errorf("%w: the roots would refuse the change: %w", ErrGovernance, err)
			}
			if len(shardConfs) == 0 && proposed.EarlyEnd > current.EarlyEnd {
				fmt.Fprintln(cmd.ErrOrStderr(), "not checked: the other shards. A longer early end needs a longer T2 in each of them that sets a block interval; pass their --shard-conf")
			}
			payload, err := vrclient.SetParametersPayload(proposed)
			if err != nil {
				return err
			}
			data, err := vrclient.QueueCalldata(vrclient.KindSetParameters, payload)
			if err != nil {
				return err
			}
			return propose(cmd, f, gc, gc.vr.Registry, data)
		}}
	f.add(cmd)
	for i, field := range timingFields {
		cmd.Flags().DurationVar(&values[i], field.flag, 0, field.usage+" (default: as it is)")
	}
	cmd.Flags().StringArrayVar(&shardConfs, "shard-conf", nil, "configuration of another installed shard to check (repeat for each)")
	return cmd
}

func timingInForce(ctx context.Context, gc *govChain) (certification.Pace, error) {
	v, err := gc.vr.Parameters(ctx)
	if err != nil {
		return certification.Pace{}, fmt.Errorf("%w: reading the timing values (does this registry have them?): %w", ErrGovernance, err)
	}
	if v.Version != rootregistry.ParametersVersion {
		return certification.Pace{}, fmt.Errorf("%w: the registry has a timing record of version %d, want %d (0: its genesis has none and it accepts no change)",
			ErrGovernance, v.Version, rootregistry.ParametersVersion)
	}
	pace, err := v.Timing.Pace()
	if err == nil {
		err = pace.Check()
	}
	return pace, err
}

func printTiming(w io.Writer, current, proposed certification.Pace) error {
	now, next := current.Millis(), proposed.Millis()
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "milliseconds\tin force\tproposed\tcould become alone")
	for i, field := range timingFields {
		mark := ""
		if now[i] != next[i] {
			mark = " *"
		}
		least, most := permittedAlone(current, i)
		fmt.Fprintf(t, "%s\t%d\t%d%s\t%d to %d\n", field.name, now[i], next[i], mark, least, most)
	}
	return t.Flush()
}

// permittedAlone is the range in which the roots accept value i while the other three stay as they are.
func permittedAlone(current certification.Pace, i int) (least, most uint64) {
	in := rootregistry.FoldInput{Timing: rootregistry.Timing{Current: current, Preceding: current}}
	field := timingFields[i]
	for v := field.first; v <= field.last; v += field.unit {
		m := current.Millis()
		m[i] = v
		p, err := certification.PaceOfMillis(m[0], m[1], m[2], m[3])
		if err != nil || in.CheckTiming(p) != nil {
			continue
		}
		if least == 0 {
			least = v
		}
		most = v
	}
	return least, most
}
