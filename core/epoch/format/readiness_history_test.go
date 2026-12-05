package q3format_test

import (
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestHistoryVerifiesEachDetachedQuorumForTheSameCommittedHandoff(t *testing.T) {
	legacy := q3fixture.New(t, q3fixture.Options{Weights: []uint64{1, 1, 1, 1}})
	incomplete := legacy.Link
	incomplete.Receipts = incomplete.Receipts[:3]
	_, err := legacy.NewHistory(t).WithV3(incomplete)
	require.ErrorIs(t, err, q3format.ErrReceiptMissing)

	f := q3fixture.New(t, q3fixture.Options{Derived: true, Weights: []uint64{1, 1, 1, 1}})
	genesis := f.NewHistory(t)
	first := f.Link
	first.Receipts = first.Receipts[:3]
	active, err := genesis.WithV3(first)
	require.NoError(t, err)

	second := f.Link
	second.Receipts = second.Receipts[1:]
	ref := q3format.Envelope{Links: []q3format.Link{second}}
	retained, err := active.VerifyEnvelope(ref)
	require.NoError(t, err, "a different verified subset names the same activation")
	require.Equal(t, active.Tip().Claim(), retained.Tip().Claim())
	live, err := genesis.VerifyEnvelope(ref)
	require.NoError(t, err)

	full, err := genesis.WithV3(f.Link)
	require.NoError(t, err)
	fullEntries, err := full.UTBUnsigned()
	require.NoError(t, err)
	want, err := types.Cbor.Marshal(fullEntries)
	require.NoError(t, err)
	wantSigned := signedUTBEncodings(t, f, fullEntries)
	for _, h := range []*q3format.History{active, live, retained} {
		entries, err := h.UTBUnsigned()
		require.NoError(t, err)
		got, err := types.Cbor.Marshal(entries)
		require.NoError(t, err)
		require.Equal(t, want, got, "receipt subsets leave the unsigned UTB bytes unchanged")
		require.Equal(t, wantSigned, signedUTBEncodings(t, f, entries), "the SDK signed entry, paginated response and history bundle bytes match")
	}

	ref.Links[0].Receipts = second.Receipts[:2]
	_, err = active.VerifyEnvelope(ref)
	require.ErrorIs(t, err, q3format.ErrConflict)
	require.ErrorIs(t, err, q3format.ErrReadinessQuorum)
	ref.Links[0].Receipts = slices.Clone(f.Link.Receipts)
	ref.Links[0].Receipts[3].Signature = f.Link.Receipts[2].Signature
	_, err = active.VerifyEnvelope(ref)
	require.ErrorIs(t, err, q3format.ErrReceiptSignature)
}

type sdkUTBEncodings struct {
	entry  []byte
	pages  [][]byte
	bundle []byte
}

func signedUTBEncodings(t *testing.T, f *q3fixture.Fixture, entries []*types.RootTrustBaseV2) sdkUTBEncodings {
	t.Helper()
	require.Len(t, entries, 2)
	g, next := entries[0], entries[1]
	pin, err := g.EntryID()
	require.NoError(t, err)
	s, err := utbstore.Open(memorydb.New(), g, pin)
	require.NoError(t, err)
	for _, n := range f.OldNodes {
		require.NoError(t, next.Sign(n.PeerConf.ID.String(), n.Signer))
	}
	entry, err := next.MarshalCBOR()
	require.NoError(t, err)
	_, err = s.Append(entry)
	require.NoError(t, err)
	q, err := gettrustbase.NewServer(s, gettrustbase.Config{MaxEntries: 1})
	require.NoError(t, err)
	var pages [][]byte
	for from := g.Epoch; from <= next.Epoch; from++ {
		r := q.Respond(&gettrustbase.Request{Version: gettrustbase.Version, Network: g.NetworkID,
			FromEpoch: from, MaxEntries: 1, MaxBytes: types.DefaultTrustBaseMaxResponse})
		require.Equal(t, types.TrustBaseStatusOK, r.Status)
		page, err := r.Encode()
		require.NoError(t, err)
		_, decoded, err := types.DecodeTrustBaseResponse(page, types.TrustBasePageLimits)
		require.NoError(t, err)
		require.Len(t, decoded, 1)
		pages = append(pages, page)
	}
	bundle, err := gettrustbase.ExportStore(s)
	require.NoError(t, err)
	return sdkUTBEncodings{entry: entry, pages: pages, bundle: bundle}
}

func TestQuorumHistoryNeedsTheAuthenticatedCoupledProjection(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{Derived: true, Assignment: true, Weights: []uint64{1, 1, 1, 1}})
	genesis := f.NewHistory(t)
	l := f.Link
	l.Receipts = l.Receipts[:3]
	_, err := genesis.WithV3(l)
	require.NoError(t, err)
	l.Preimage = nil
	_, err = genesis.WithV3(l)
	require.ErrorIs(t, err, q3format.ErrCandidateMissing)
}
