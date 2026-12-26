package shardnode

import (
	"bytes"
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/steptrace"
	"github.com/unicitynetwork/bft-go-base/types"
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

// deliveringSession hands every certificate on after its commit, copies too, as the execution journal's admission does.
type deliveringSession struct {
	*admissionTestSession
	client *BFTClient
}

func (s deliveringSession) Submit(ctx context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	return s.client.deliverConfigured(ctx, uc, tr)
}

// The same for a node with an execution journal, whose round runs inside the admission.
func TestQueuedCopiesOfAnAdmittedCertificateAreNotSlow(t *testing.T) {
	sink := &admissionSink{}
	c, f := newAdmissionTestClient(t, sink, &admissionTestNet{})
	c.admission, c.admissionSink = deliveringSession{&admissionTestSession{}, c}, sink
	var buf bytes.Buffer
	c.log = slog.New(slog.NewTextHandler(&buf, nil))
	response := f.respond(f.ucMine)

	c.arrived = time.Now().Add(-time.Second)
	require.NoError(t, c.handleCertificationResponse(context.Background(), response))
	require.Equal(t, 1, sink.count())
	require.Contains(t, buf.String(), `msg="`+steptrace.Message+`"`, "the certificate handed to the round waited a second")

	buf.Reset()
	c.arrived = time.Now().Add(-time.Second)
	require.NoError(t, c.handleCertificationResponse(context.Background(), response))
	require.Equal(t, 1, sink.count())
	require.NotContains(t, buf.String(), steptrace.Message, "its copy did nothing")
}
