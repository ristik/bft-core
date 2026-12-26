package consensus

import (
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network"
)

func TestHandoverMarksOfTheSwitchLine(t *testing.T) {
	values := func(attrs []slog.Attr) map[string]any {
		out := map[string]any{}
		for _, a := range attrs {
			out[a.Key] = a.Value.Any()
		}
		return out
	}
	now := time.Now()
	h := handoverMarks{final: now, signed: now.Add(10 * time.Millisecond)}
	done := h.arrivesFrom(certificateProposal)
	h.certificate(h.from)
	done()
	h.certificate(certificateAsked) // only the first one counts
	h.certified = now.Add(20 * time.Millisecond)
	require.Equal(t, map[string]any{"finalToOwnSignatureMs": int64(10), "finalToCertificateMs": int64(20), "certificateFrom": "proposal",
		"finalToSwitchStartMs": int64(30)}, values(h.attrs(now.Add(30*time.Millisecond))))

	lagging := handoverMarks{}
	lagging.certificate(certificateAsked)
	require.Equal(t, map[string]any{"certificateFrom": "askedPeer"}, values(lagging.attrs(now)), "no times without a start")
}

func TestProposalSendsAtTheSwitch(t *testing.T) {
	var sends proposalSends
	var _ network.SendWatch = &sends
	finished, cancelled := sends.SendStarted(), sends.SendStarted()
	finished(false)
	time.Sleep(2 * time.Millisecond)
	unfinished, oldest := sends.atSwitch()
	require.Equal(t, 1, unfinished)
	require.GreaterOrEqual(t, oldest, 2*time.Millisecond)
	cancelled(true)
	require.Equal(t, 1, sends.cancelledSinceSwitch())
	unfinished, _ = sends.atSwitch()
	require.Zero(t, unfinished)
}
