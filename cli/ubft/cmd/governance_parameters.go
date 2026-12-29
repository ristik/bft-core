package cmd

import (
	"context"
	"fmt"
	"io"
	"sort"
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
	var after uint64
	cmd := &cobra.Command{Use: "parameters", Short: "Change the timing values: root round, early end, EVM block interval, T2 of the EVM",
		Long: `Builds SetParameters (kind 11) with all four values. A value without a flag stays as it is. The command shows the values in force, the
proposed ones and what each of them could become alone, and makes the checks of the roots: the relations between the values, the step
from the values in force, and with --shard-conf also the configurations of the other shards. For a change that is too large for one
step it prints the steps. With --after the values are judged as they will be when a change that still waits is in force, so that the
next step or the way back can wait at the same time; execute it only when the first one is active. The values apply after the delays of governance and the next epoch boundary of their own.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			gc, err := f.dial(cmd.Context())
			if err != nil {
				return err
			}
			defer gc.close()
			w := cmd.ErrOrStderr()
			in, history, err := timingInput(cmd.Context(), w, gc, shardConfs)
			if err != nil {
				return err
			}
			if cmd.Flags().Changed("after") {
				first, err := waitingTiming(cmd.Context(), gc, after)
				if err != nil {
					return err
				}
				if err := in.CheckTiming(first); err != nil {
					return fmt.Errorf("%w: the roots would refuse change %d itself: %w", ErrGovernance, after, err)
				}
				in.Timing, history = rootregistry.Timing{Current: first, Preceding: in.Timing.Current}, nil
				fmt.Fprintf(w, "judged as if change %d were in force\n", after)
			}
			current := in.Timing.Current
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
			if err := printTiming(w, in, proposed); err != nil {
				return err
			}
			if proposed == current {
				return fmt.Errorf("%w: these are the values in force", ErrGovernance)
			}
			if err := in.CheckTiming(proposed); err != nil {
				if history != nil {
					back := in
					back.Timing.Preceding = proposed
					if back.CheckTiming(proposed) == nil {
						return fmt.Errorf("%w: not known whether the roots would accept the change. %w. They accept it only as the return to the values before those in force, "+
							"which this node does not have (%w). Try a node with older states", ErrGovernance, err, history)
					}
				}
				if proposed.Check() == nil {
					printSteps(w, timingSteps(in, proposed))
				}
				return fmt.Errorf("%w: the roots would refuse the change: %w", ErrGovernance, err)
			}
			if len(shardConfs) == 0 && proposed.EarlyEnd > current.EarlyEnd {
				fmt.Fprintln(w, "not checked: the other shards. A longer early end needs a longer T2 in each of them that sets a block interval; pass their --shard-conf")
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
	cmd.Flags().Uint64Var(&after, "after", 0, "judge the values as they will be after this timing change, which still waits")
	cmd.Flags().StringArrayVar(&shardConfs, "shard-conf", nil, "configuration of another installed shard to check (repeat for each)")
	return cmd
}

// waitingTiming is the pace of a timing change that has not taken effect.
func waitingTiming(ctx context.Context, gc *govChain, id uint64) (certification.Pace, error) {
	ch, err := gc.vr.Change(ctx, id)
	if err != nil {
		return certification.Pace{}, err
	}
	if ch.Kind != vrclient.KindSetParameters || (ch.State != vrclient.ChangeQueued && ch.State != vrclient.ChangeScheduled && ch.State != vrclient.ChangeBound) {
		return certification.Pace{}, fmt.Errorf("%w: change %d is not a timing change that waits", ErrGovernance, id)
	}
	return vrclient.PaceOfPayload(ch.Payload)
}

// timingInput is what the roots judge a timing record by: the record in force, the one before it, and the other installed shards. history is why
// the one before it is not known, else nil. The record in force then stands in for it.
func timingInput(ctx context.Context, w io.Writer, gc *govChain, shardConfs []string) (in rootregistry.FoldInput, history, err error) {
	in = rootregistry.FoldInput{Installed: map[rootregistry.ShardKey]*types.PartitionDescriptionRecord{}}
	v, err := gc.vr.Parameters(ctx)
	if err != nil {
		return in, nil, fmt.Errorf("%w: reading the timing values (does this registry have them?): %w", ErrGovernance, err)
	}
	if v.Version != rootregistry.ParametersVersion {
		return in, nil, fmt.Errorf("%w: the registry has a timing record of version %d, want %d (0: its genesis has none and it accepts no change)",
			ErrGovernance, v.Version, rootregistry.ParametersVersion)
	}
	if in.Timing.Current, err = v.Timing.Pace(); err != nil {
		return in, nil, err
	}
	if err := in.Timing.Current.Check(); err != nil {
		return in, nil, err
	}
	old, history := gc.vr.PrecedingParameters(ctx, v)
	if history == nil {
		in.Timing.Preceding, history = old.Timing.Pace()
	}
	if history != nil { // only a return to a preceding T2 above the limit depends on it
		in.Timing.Preceding = in.Timing.Current
		fmt.Fprintf(w, "the values before those in force are not known: %v\n", history)
	}
	for _, path := range shardConfs {
		conf, err := readShardConf(path)
		if err != nil {
			return in, nil, err
		}
		in.Installed[rootregistry.ShardKey{Partition: uint32(conf.PartitionID), Shard: string(conf.ShardID.Bytes())}] = conf
	}
	return in, history, nil
}

func printTiming(w io.Writer, in rootregistry.FoldInput, proposed certification.Pace) error {
	now, next := in.Timing.Current.Millis(), proposed.Millis()
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, "milliseconds\tin force\tproposed\tcould become alone")
	for i, field := range timingFields {
		mark := ""
		if now[i] != next[i] {
			mark = " *"
		}
		fmt.Fprintf(t, "%s\t%d\t%d%s\t%s\n", field.name, now[i], next[i], mark, permittedAlone(in, i))
	}
	return t.Flush()
}

// permittedAlone is the range in which the roots accept value i while the other three stay as they are. The preceding value can lie above it.
func permittedAlone(in rootregistry.FoldInput, i int) string {
	field := timingFields[i]
	var least, most uint64
	for v := field.first; v <= field.last; v += field.unit {
		if _, ok := withValue(in, in.Timing.Current, i, v); !ok {
			continue
		}
		if least == 0 {
			least = v
		}
		most = v
	}
	alone := "nothing else"
	if least != 0 {
		alone = fmt.Sprintf("%d to %d", least, most)
	}
	if old := in.Timing.Preceding.Millis()[i]; old > field.last {
		if _, ok := withValue(in, in.Timing.Current, i, old); ok {
			alone += fmt.Sprintf(" or %d", old)
		}
	}
	return alone
}

// withValue is the pace p with v as its value i, and whether the roots accept it.
func withValue(in rootregistry.FoldInput, p certification.Pace, i int, v uint64) (certification.Pace, bool) {
	m := p.Millis()
	m[i] = v
	p, err := certification.PaceOfMillis(m[0], m[1], m[2], m[3])
	return p, err == nil && in.CheckTiming(p) == nil
}

// maxTimingSteps bounds the search for a sequence of changes. The longest useful one is shorter by far.
const maxTimingSteps = 20

// timingSteps are the changes that lead to target, or nil if none are found. Each takes every value as far as the roots accept it. T2 goes first
// if it becomes longer, because the others need its room, and otherwise last.
func timingSteps(in rootregistry.FoldInput, target certification.Pace) []certification.Pace {
	order := []int{0, 1, 2, 3}
	if target.T2 > in.Timing.Current.T2 {
		order = []int{3, 0, 1, 2}
	}
	var steps []certification.Pace
	for len(steps) < maxTimingSteps {
		next := in.Timing.Current
		for moved := true; moved; {
			moved = false
			for _, i := range order {
				p := towards(in, next, target, i)
				moved = moved || p != next
				next = p
			}
		}
		if next == in.Timing.Current {
			return nil
		}
		steps = append(steps, next)
		if next == target {
			return steps
		}
		in.Timing = rootregistry.Timing{Current: next, Preceding: in.Timing.Current}
	}
	return nil
}

// towards moves value i of p as far to that of target as the roots accept. Every relation is monotone in each value, so a bisection finds it.
func towards(in rootregistry.FoldInput, p, target certification.Pace, i int) certification.Pace {
	from, to, unit := p.Millis()[i], target.Millis()[i], timingFields[i].unit
	at := func(n uint64) uint64 {
		if to < from {
			return from - n*unit
		}
		return from + n*unit
	}
	distance := (max(from, to) - min(from, to)) / unit
	n := sort.Search(int(distance), func(n int) bool { // #nosec G115 -- below 2^31
		_, ok := withValue(in, p, i, at(uint64(n)+1)) // #nosec G115 -- never negative
		return !ok
	})
	if moved, ok := withValue(in, p, i, at(uint64(n))); ok { // #nosec G115 -- never negative
		return moved
	}
	return p
}

func printSteps(w io.Writer, steps []certification.Pace) {
	if len(steps) == 0 {
		fmt.Fprintln(w, "no sequence of steps found: try it over a shorter block interval")
		return
	}
	fmt.Fprintf(w, "%d steps lead there. Propose each when the one before it is in force:\n", len(steps))
	for i, p := range steps {
		m := p.Millis()
		fmt.Fprintf(w, "  %d: --root-round %dms --early-end %dms --block-interval %dms --t2 %dms\n", i+1, m[0], m[1], m[2], m[3])
	}
}
