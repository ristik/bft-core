package consensus

import (
	"context"
	"fmt"
	"strconv"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/bridge/receipts"
	"github.com/unicitynetwork/bft-core/evm/registry/admit"
	"github.com/unicitynetwork/bft-core/evm/registry/rules"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// The activation schedule's fences and warnings on a root (design section 7.4, VT-07a): a root that lacks a rule the committed schedule
// makes effective refuses to install or run an epoch >= E, with UpgradeRequired, and warns from the moment the schedule holds the entry.

// upgradeWatch is the warning state: the entries this binary lacks, as last seen in the committed schedule.
type upgradeWatch struct {
	mu      sync.Mutex
	pending []vrschema.Activation // unsupported entries of the committed (effective) schedule
	queued  []vrschema.Activation // unsupported ScheduleActivation changes bound into the open output, not yet committed (warning only)
	logged  map[string]bool
}

// supportedRules is the rule set of this binary (overridable by tests).
func (x *ConsensusManager) supportedRules() vrrules.Set {
	if x.rules != nil {
		return x.rules
	}
	return vrrules.Known()
}

// noteSchedule records the committed schedule's unsupported entries: a warning log once per entry and the gauge.
func (x *ConsensusManager) noteSchedule(schedule []vrschema.Activation, epoch uint64) {
	pend := vrrules.Pending(schedule, x.supportedRules())
	w := &x.upgrades
	w.mu.Lock()
	defer w.mu.Unlock()
	w.pending = pend
	if w.logged == nil {
		w.logged = map[string]bool{}
	}
	// the stable lifecycle events of the committed schedule (VT-12's catalogue): the latch at the commit into E, and the rule in force
	// from root epoch E, once per entry per process
	for _, a := range vrschema.Effective(schedule) {
		rule, rel := fmt.Sprintf("%x", a.RuleID[:]), fmt.Sprintf("%x", a.ReleaseDigest[:])
		if a.State == vrschema.ActLatched {
			if k := fmt.Sprintf("latched/%s/%d", rule, a.RootEpoch); !w.logged[k] {
				w.logged[k] = true
				x.log.Info("activation latched", "event", "activation.latched", "rule", rule, "epoch", a.RootEpoch, "digest", rel, "currentEpoch", epoch)
			}
		}
		if a.RootEpoch <= epoch {
			if k := fmt.Sprintf("active/%s/%d", rule, a.RootEpoch); !w.logged[k] {
				w.logged[k] = true
				x.log.Info("activation in force", "event", "activation.active", "rule", rule, "epoch", a.RootEpoch, "digest", rel, "currentEpoch", epoch)
			}
		}
	}
	for _, a := range pend {
		k := fmt.Sprintf("%x/%x/%d", a.RuleID[:], a.ReleaseDigest[:], a.RootEpoch)
		if w.logged[k] {
			continue
		}
		w.logged[k] = true
		x.log.Warn("UPGRADE REQUIRED: the committed activation schedule holds a rule this binary does not support",
			"event", "upgrade.required", "rule", fmt.Sprintf("%x", a.RuleID[:]), "release", fmt.Sprintf("%x", a.ReleaseDigest[:]),
			"activationEpoch", a.RootEpoch, "currentEpoch", epoch, "notBeforeUcTime", a.NotBeforeUcTime)
	}
}

// notePending records the unsupported ScheduleActivation changes of the open VR output (warning and gauge only; enforcement stays on the
// committed schedule).
func (x *ConsensusManager) notePending(entries []vrschema.Activation, epoch uint64) {
	var unsupported []vrschema.Activation
	set := x.supportedRules()
	for _, a := range entries {
		if !set.Has(a.RuleID) {
			unsupported = append(unsupported, a)
		}
	}
	w := &x.upgrades
	w.mu.Lock()
	defer w.mu.Unlock()
	w.queued = unsupported
	if w.logged == nil {
		w.logged = map[string]bool{}
	}
	for _, a := range unsupported {
		k := fmt.Sprintf("q/%x/%x/%d", a.RuleID[:], a.ReleaseDigest[:], a.RootEpoch)
		if w.logged[k] {
			continue
		}
		w.logged[k] = true
		x.log.Warn("UPGRADE REQUIRED SOON: a scheduled activation of a rule this binary does not support is queued in the open VR output",
			"event", "upgrade.required", "state", "pending", "rule", fmt.Sprintf("%x", a.RuleID[:]), "release", fmt.Sprintf("%x", a.ReleaseDigest[:]),
			"activationEpoch", a.RootEpoch, "currentEpoch", epoch)
	}
}

// upgradeFence refuses an epoch >= E of an effective rule this binary lacks, over the committed schedule.
func (x *ConsensusManager) upgradeFence(epoch uint64) error {
	sched, cur, ok, err := x.blockStore().CommittedSchedule()
	if err != nil {
		return fmt.Errorf("reading the committed activation schedule: %w", err)
	}
	pins, err := x.bridgePins()
	if err != nil {
		return err
	}
	if !ok {
		// no committed schedule: nothing to fence, unless the generation pins the bridge-receipt rule, whose latched entry every
		// root history of the generation carries from genesis; a missing schedule is then missing evidence, refused
		if pins != nil {
			x.log.Error("refusing to run an epoch without a committed schedule in a generation that pins the bridge-receipt rule",
				"event", "upgrade.refused", "epoch", epoch)
			return fmt.Errorf("%w: no committed activation schedule, but the generation pins the bridge-receipt activation", bridgereceipts.ErrProfile)
		}
		return nil
	}
	x.noteSchedule(sched, cur)
	// an in-process switch into epoch installs the committed schedule: it must still start with the generation's latched bridge entry
	if pins != nil {
		if err := pins.CheckSchedule(sched); err != nil {
			x.log.Error("refusing to run an epoch whose schedule lacks the generation's bridge-receipt activation", "event", "upgrade.refused", "epoch", epoch,
				logger.Error(err))
			return err
		}
	}
	if err := vrrules.Fence(sched, x.supportedRules(), epoch); err != nil {
		x.log.Error("refusing to run past an activation this binary lacks", "event", "upgrade.refused", "epoch", epoch, logger.Error(err))
		return err
	}
	return nil
}

// checkBridgeReceiptBinding refuses to run a root whose generation pins the bridge-receipt rule unless this binary supports it and the
// committed schedule starts with exactly the pinned latched genesis entry (bridgereceipts.Pins.CheckSchedule).
func (x *ConsensusManager) bridgePins() (*bridgereceipts.Pins, error) {
	if x.orchestration == nil {
		return nil, nil
	}
	return storage.GenesisBridgeReceipts(x.orchestration)
}

func (x *ConsensusManager) checkBridgeReceiptBinding() error {
	if x.orchestration == nil {
		return nil
	}
	pins, err := storage.GenesisBridgeReceipts(x.orchestration)
	if err != nil || pins == nil {
		return err
	}
	if !x.supportedRules().Has(bridgereceipts.RuleID()) {
		return &vrrules.UpgradeRequired{RuleID: bridgereceipts.RuleID(), ReleaseDigest: pins.ReleaseDigest, RootEpoch: 1, Latched: true}
	}
	sched, _, ok, err := x.blockStore().CommittedSchedule()
	if err != nil {
		return fmt.Errorf("reading the committed activation schedule: %w", err)
	}
	if !ok {
		return fmt.Errorf("%w: the generation pins the bridge-receipt rule but the root history has no VR schedule", bridgereceipts.ErrProfile)
	}
	return pins.CheckSchedule(sched)
}

// ScheduleOfCheckpoint is the activation schedule held by a verified checkpoint's control state (its VR root state, evmroot.ControlState.VR).
// A checkpoint with no VR state (a pre-VR chain) has no schedule. It is pure: it reads nothing durable.
func ScheduleOfCheckpoint(controlVR []byte) ([]vrschema.Activation, error) {
	if len(controlVR) == 0 {
		return nil, nil
	}
	s, err := vradmit.DecodeRootState(controlVR)
	if err != nil {
		return nil, fmt.Errorf("decoding the checkpoint's activation schedule: %w", err)
	}
	return s.Schedule, nil
}

// FenceCheckpoint refuses the install or recovery of root epoch target when the schedule of the verified checkpoint head makes a rule this
// binary lacks effective by then (vrrules.UpgradeRequired). It reads nothing durable and writes nothing: every durable install step
// (trust base, safety anchor, journal, bundle retention) runs after it.
func FenceCheckpoint(rules vrrules.Set, head *abdrc.CommittedBlock, target uint64) error {
	if head == nil || head.Control == nil {
		return nil
	}
	sched, err := ScheduleOfCheckpoint(head.Control.VR)
	if err != nil {
		return err
	}
	if rules == nil {
		rules = vrrules.Known()
	}
	return vrrules.Fence(sched, rules, target)
}

// FenceEpoch is q3active.RootFencer: the fence of a verified checkpoint before epoch target's first durable install step. Beyond the unknown-rule
// fence, a generation that pins the bridge-receipt rule (ristik/bft-core#1355) installs only a checkpoint whose schedule carries the pinned
// latched genesis entry: an empty schedule or a differing tuple for the known rule is refused, though the checkpoint authenticates.
func (x *ConsensusManager) FenceEpoch(target uint64, head *abdrc.CommittedBlock) error {
	if err := FenceCheckpoint(x.supportedRules(), head, target); err != nil {
		x.log.Error("refusing to install an epoch past an activation this binary lacks", "event", "upgrade.refused", "epoch", target, logger.Error(err))
		return fmt.Errorf("epoch %d: %w", target, err)
	}
	if err := x.checkCheckpointBridgeBinding(head); err != nil {
		x.log.Error("refusing to install a checkpoint without the generation's bridge-receipt activation", "event", "upgrade.refused", "epoch", target,
			logger.Error(err))
		return fmt.Errorf("epoch %d: %w", target, err)
	}
	return nil
}

func (x *ConsensusManager) checkCheckpointBridgeBinding(head *abdrc.CommittedBlock) error {
	if x.orchestration == nil {
		return nil
	}
	pins, err := storage.GenesisBridgeReceipts(x.orchestration)
	if err != nil || pins == nil {
		return err
	}
	return CheckpointBridgeBinding(*pins, head)
}

// CheckpointBridgeBinding requires a verified checkpoint's VR schedule to start with the pinned genesis entry.
func CheckpointBridgeBinding(pins bridgereceipts.Pins, head *abdrc.CommittedBlock) error {
	if head == nil || head.Control == nil {
		return fmt.Errorf("%w: the checkpoint carries no VR state", bridgereceipts.ErrProfile)
	}
	sched, err := ScheduleOfCheckpoint(head.Control.VR)
	if err != nil {
		return err
	}
	return pins.CheckSchedule(sched)
}

// registerUpgradeMetric exposes unicity_upgrade_required{rule, epoch}: 1 for every effective schedule entry this binary lacks.
func (x *ConsensusManager) registerUpgradeMetric(m metric.Meter) error {
	_, err := m.Int64ObservableGauge("unicity_upgrade_required",
		metric.WithDescription("1 for each effective activation-schedule rule this binary does not support (labels: rule id hex, activation root epoch)"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			x.upgrades.mu.Lock()
			defer x.upgrades.mu.Unlock()
			for _, a := range x.upgrades.pending {
				o.Observe(1, metric.WithAttributes(attribute.String("rule", fmt.Sprintf("%x", a.RuleID[:])),
					attribute.String("epoch", strconv.FormatUint(a.RootEpoch, 10)), attribute.String("state", "effective")))
			}
			for _, a := range x.upgrades.queued {
				o.Observe(1, metric.WithAttributes(attribute.String("rule", fmt.Sprintf("%x", a.RuleID[:])),
					attribute.String("epoch", strconv.FormatUint(a.RootEpoch, 10)), attribute.String("state", "pending")))
			}
			return nil
		}))
	return err
}
