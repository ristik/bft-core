package signerjournal

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCustodyDecisionProcess(t *testing.T) {
	dir := os.Getenv("BFT_CUSTODY_DECISION_CHILD")
	if dir == "" {
		t.Skip("subprocess fixture")
	}
	j, err := Open(dir, testBinding())
	require.NoError(t, err)
	pause := func(message []byte) {
		fmt.Printf("custody-cut %x\n", message)
		time.Sleep(time.Minute)
	}
	switch os.Getenv("BFT_CUSTODY_DECISION_STAGE") {
	case "before-decision":
		afterDecisionSigned = func() { pause(nil) }
	case "before-fence":
		beforeFenceUpdate = func() error { pause(nil); return nil }
	case "after-publish":
	default:
		t.Fatal("unknown custody cut")
	}
	_, raw, err := j.DecideVote(allow(1), voteInput(t, 1, 5, true, nil))
	require.NoError(t, err)
	pause(raw)
	t.Fatal("parent did not terminate the child")
}

func TestCustodyDecisionSurvivesProcessTermination(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("uses SIGKILL")
	}
	for _, stage := range []string{"before-decision", "before-fence", "after-publish"} {
		t.Run(stage, func(t *testing.T) {
			j, dir, binding := newCustody(t)
			require.NoError(t, j.Close())
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestCustodyDecisionProcess$", "-test.v")
			cmd.Env = append(os.Environ(), "BFT_CUSTODY_DECISION_CHILD="+dir, "BFT_CUSTODY_DECISION_STAGE="+stage)
			out, err := cmd.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, cmd.Start())
			scanner := bufio.NewScanner(out)
			var encoded string
			reached := false
			for scanner.Scan() {
				if value, ok := strings.CutPrefix(scanner.Text(), "custody-cut "); ok {
					encoded, reached = value, true
					require.NoError(t, cmd.Process.Kill())
					break
				}
			}
			var exit *exec.ExitError
			require.ErrorAs(t, cmd.Wait(), &exit)
			require.True(t, reached, "the child reached its requested boundary")
			require.Equal(t, syscall.SIGKILL, exit.Sys().(syscall.WaitStatus).Signal())

			j, err = Open(dir, binding)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, j.Close()) })
			_, stored := decision(t, j, DecisionVote, 1, 5)
			if stage == "before-decision" {
				require.Empty(t, stored)
				return
			}
			require.NotEmpty(t, stored)
			if stage == "after-publish" {
				published, err := hex.DecodeString(encoded)
				require.NoError(t, err)
				require.Equal(t, published, stored)
			}
			_, replay, err := j.DecideVote(allow(1), voteInput(t, 1, 5, true, nil))
			require.NoError(t, err)
			require.Equal(t, stored, replay)
		})
	}
}

func TestCustodySyncTrace(t *testing.T) {
	for _, syncWrites := range []bool{true, false} {
		name := "off"
		if syncWrites {
			name = "on"
		}
		t.Run(name, func(t *testing.T) {
			j, dir, binding := newCustody(t)
			require.NoError(t, j.Close())
			j, err := OpenWithSigningBatch(dir, binding, !syncWrites)
			require.NoError(t, err)
			require.False(t, j.db.NoSync || j.db.NoGrowSync)
			require.False(t, j.fence.db.NoSync || j.fence.db.NoGrowSync)
			fmt.Printf("durability %s custody begin\n", name)
			_, vote, err := j.DecideVote(allow(1), voteInput(t, 1, 5, true, nil))
			require.NoError(t, err)
			fmt.Printf("durability %s custody end\n", name)
			require.NoError(t, j.Close())
			j, err = Open(dir, binding)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, j.Close()) })
			_, stored := decision(t, j, DecisionVote, 1, 5)
			require.Equal(t, vote, stored)
		})
	}
}
