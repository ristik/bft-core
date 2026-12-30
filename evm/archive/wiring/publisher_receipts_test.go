package archivewiring

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/archive"
)

type nullReceiptsNotReady struct{}

func TestReplicaPutWaitsForReceiptsWithoutHistoricalCopy(t *testing.T) {
	f := newWiringFixture(t, 1)
	q, rec := f.record(t, 0)
	local, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	receipts := &alwaysNullReceiptSource{}
	binding := CertifiedBinding{Context: f.context, Subject: f.subject}
	verify := ChainVerifiers(JournalVerifier(f.store, f.context, f.limits, f.subject, receipts), HistoryVerifier(local, binding))
	server, err := NewServer(local, f.subject, verify, []peer.ID{"validator"}, DefaultLimits())
	require.NoError(t, err)
	wire, err := archive.EncodeResponse(archive.Response{Request: q, Outcome: archive.OK, Record: rec})
	require.NoError(t, err)
	put := append([]byte{1}, wire...)
	_, err = serveOne(t, server, put)
	require.ErrorIs(t, err, ErrVerifier)
	require.ErrorIs(t, err, ErrUncertified)
	var pending nullReceiptsNotReady
	require.True(t, errors.As(err, &pending))
	require.EqualValues(t, 1, receipts.calls.Load())
	_, err = local.Get(q)
	require.ErrorIs(t, err, archive.ErrUnavailable)

	// The fixture's empty block has an empty receipt list once the RPC is ready.
	server.verify = ChainVerifiers(JournalVerifier(f.store, f.context, f.limits, f.subject, receiptExecutor{}), HistoryVerifier(local, binding))
	ack, err := serveOne(t, server, put)
	require.NoError(t, err)
	require.Equal(t, []byte{1}, ack)
}

func (nullReceiptsNotReady) Error() string   { return "eth_getBlockReceipts returned null" }
func (nullReceiptsNotReady) Temporary() bool { return true }

type nullThenSuccessReceiptSource struct {
	calls atomic.Int32
	until int32
}

func (s *nullThenSuccessReceiptSource) GetBlockReceipts(context.Context, [32]byte) ([][]byte, error) {
	if s.calls.Add(1) <= s.until {
		return nil, nullReceiptsNotReady{}
	}
	return [][]byte{{0xc0}}, nil
}

type alwaysNullReceiptSource struct{ calls atomic.Int32 }

func (s *alwaysNullReceiptSource) GetBlockReceipts(context.Context, [32]byte) ([][]byte, error) {
	s.calls.Add(1)
	return nil, nullReceiptsNotReady{}
}

func TestCaptureBlockReceiptsRetriesNullUntilSuccess(t *testing.T) {
	source := &nullThenSuccessReceiptSource{until: 2}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	got, err := captureBlockReceipts(ctx, source, [32]byte{1})
	require.NoError(t, err)
	require.Equal(t, [][]byte{{0xc0}}, got)
	require.EqualValues(t, 3, source.calls.Load())
}

func TestPublisherDoesNotPublishReceiptsStillNullAfterBound(t *testing.T) {
	t.Parallel()
	f := newWiringFixture(t, 1)
	local, err := archive.Open(t.TempDir())
	require.NoError(t, err)
	source := &alwaysNullReceiptSource{}
	p := &Publisher{
		Journal: f.store, Context: f.context, JournalLimits: f.limits,
		Archive: local, Subject: f.subject, ReceiptSource: source,
	}

	started := time.Now()
	err = p.pass(t.Context())
	require.ErrorIs(t, err, archive.ErrUnavailable)
	var retryable interface{ Temporary() bool }
	require.ErrorAs(t, err, &retryable)
	require.True(t, retryable.Temporary())
	require.GreaterOrEqual(t, time.Since(started), 5*time.Second)
	require.Less(t, time.Since(started), 6*time.Second)
	require.Greater(t, source.calls.Load(), int32(1))

	q, _ := f.record(t, 0)
	_, err = local.Get(q)
	require.ErrorIs(t, err, archive.ErrUnavailable)
}
