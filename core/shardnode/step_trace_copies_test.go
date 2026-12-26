package shardnode

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// The copies of a certificate from the other subscribed roots wait while the first one's round waits; their queued time alone logs nothing.
func TestQueuedCopiesOfACertificateAreNotSlow(t *testing.T) {
	f := newConfBindingFixture(t)
	c, _ := resubmitClient(t, f, DefaultBFTClientOptions)
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, nil))
	response := f.respond(f.ucMine)

	c.arrived = time.Now().Add(-time.Second)
	require.NoError(t, c.handleCertificationResponse(context.Background(), response))
	require.Contains(t, buf.String(), `msg="`+steptrace.Message+`"`, "the certificate handed to the round waited a second")

	buf.Reset()
	c.arrived = time.Now().Add(-time.Second)
	require.NoError(t, c.handleCertificationResponse(context.Background(), response))
	require.NotContains(t, buf.String(), steptrace.Message, "its copy did nothing")
}
