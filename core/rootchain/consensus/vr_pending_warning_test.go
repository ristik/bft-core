package consensus

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
)

// A ScheduleActivation change bound into the open VR output, with the committed (effective) schedule empty, still produces the root's
// warning and a gauge sample (state pending); a rule the binary supports does not; enforcement is untouched (astra r2 item 6).
func TestRootWarnsOfAQueuedChangeWithAnEmptyEffectiveSchedule(t *testing.T) {
	var logs bytes.Buffer
	x := &ConsensusManager{log: slog.New(slog.NewTextHandler(&logs, nil)), rules: vrrules.Set{vrschema.RuleID("known"): "known"}}
	unknown := rules.Activation{RuleID: vrschema.RuleID("unknown"), ReleaseDigest: vrword.Word{7}, RootEpoch: 12, State: rules.ActActive, ChangeID: 3}
	known := rules.Activation{RuleID: vrschema.RuleID("known"), RootEpoch: 12, State: rules.ActActive, ChangeID: 4}

	x.noteSchedule(nil, 5) // the effective schedule is empty
	x.notePending([]rules.Activation{unknown, known}, 5)
	require.Contains(t, logs.String(), "upgrade.required")
	require.Contains(t, logs.String(), "state=pending")
	x.upgrades.mu.Lock()
	require.Len(t, x.upgrades.queued, 1, "only the unsupported change")
	require.Empty(t, x.upgrades.pending, "nothing effective")
	x.upgrades.mu.Unlock()

	// the output closes: the warning state clears; the committed schedule is what is enforced
	x.notePending(nil, 5)
	x.upgrades.mu.Lock()
	require.Empty(t, x.upgrades.queued)
	x.upgrades.mu.Unlock()
}

// The stable lifecycle events: a latched entry logs activation.latched once, and an entry whose E has been reached logs activation.active
// once, on every call of the committed-schedule note (VT-12's catalogue).
func TestRootLogsTheActivationLifecycleEvents(t *testing.T) {
	var logs bytes.Buffer
	x := &ConsensusManager{log: slog.New(slog.NewTextHandler(&logs, nil)), rules: vrrules.Set{vrschema.RuleID("r"): "r"}}
	a := rules.Activation{RuleID: vrschema.RuleID("r"), ReleaseDigest: vrword.Word{9}, RootEpoch: 6, State: rules.ActActive, ChangeID: 1}
	x.noteSchedule([]rules.Activation{a}, 5)
	require.NotContains(t, logs.String(), "activation.latched")
	require.NotContains(t, logs.String(), "activation.active")
	a.State = rules.ActLatched
	x.noteSchedule([]rules.Activation{a}, 6)
	x.noteSchedule([]rules.Activation{a}, 7)
	require.Equal(t, 1, strings.Count(logs.String(), "event=activation.latched"))
	require.Equal(t, 1, strings.Count(logs.String(), "event=activation.active"))
}
