package steptrace

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func lines(t *testing.T, tr *Trace) []map[string]any {
	t.Helper()
	var buf bytes.Buffer
	tr.Log(context.Background(), slog.New(slog.NewJSONHandler(&buf, nil)), slog.Uint64("round", 7))
	var out []map[string]any
	for dec := json.NewDecoder(&buf); dec.More(); {
		m := map[string]any{}
		require.NoError(t, dec.Decode(&m))
		out = append(out, m)
	}
	return out
}

func TestSlowStepNamesEveryPhase(t *testing.T) {
	tr := Start("proposal", time.Now().Add(-50*time.Millisecond))
	outer := tr.Phase("outer")
	inner := tr.Phase("inner")
	time.Sleep(Threshold + 10*time.Millisecond)
	inner()
	outer()
	tr.Phase("leftOpen") // a return inside a phase: Log closes it
	time.Sleep(5 * time.Millisecond)

	got := lines(t, tr)
	require.Len(t, got, 1)
	l := got[0]
	require.Equal(t, Message, l["msg"])
	require.Equal(t, "proposal", l["step"])
	require.GreaterOrEqual(t, l["innerMs"], float64(200))
	require.Less(t, l["outerMs"], float64(100), "a nested phase is not counted in the outer one")
	require.GreaterOrEqual(t, l["queuedMs"], float64(50))
	require.GreaterOrEqual(t, l["leftOpenMs"], float64(5))
	sum := 0.0
	for _, k := range []string{"queuedMs", "outerMs", "innerMs", "leftOpenMs", "restMs"} {
		sum += l[k].(float64)
	}
	require.Equal(t, l["totalMs"], sum)
}

func TestFastStepIsNotLogged(t *testing.T) {
	tr := Start("proposal", time.Time{})
	tr.Phase("quick")()
	require.Empty(t, lines(t, tr))

	var none *Trace
	none.Phase("x")()
	none.Excuse(time.Second)
	require.Empty(t, lines(t, none))
}

func TestIntendedWaitDoesNotMakeAStepSlow(t *testing.T) {
	tr := Start("certificate", time.Time{})
	end := tr.Phase("pacing")
	time.Sleep(Threshold + 10*time.Millisecond)
	end()
	tr.Excuse(Threshold)
	require.Empty(t, lines(t, tr))
}
