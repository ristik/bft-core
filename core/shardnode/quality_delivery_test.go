package shardnode

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	testcertificates "github.com/unicitynetwork/bft-core/internal/testutils/certificates"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestQualityResponseCoalescingRequiresAuthenticatedExactPreimage(t *testing.T) {
	ctx := context.Background()
	f := newConfBindingFixture(t)
	client, _ := f.client(f.confMine)
	calls := 0
	client.opts.QualityVerifier = func(_ context.Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
		calls++
		_, err := certification.CheckQualityPair(uc, tr, raw)
		return err
	}
	pdr := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: authPartitionID, T2Timeout: 2500000000}
	zero := make([]byte, 32)
	ir := &types.InputRecord{Version: 1, RoundNumber: 5, PreviousHash: zero, Hash: []byte("state-5"), BlockHash: []byte("block-5"), SummaryValue: []byte{}, Timestamp: 1}
	response := func(rootRound, nextRound uint64) *certification.CertificationResponse {
		t.Helper()
		s := quality.Summary{Profile: quality.TestProfile, RootEpoch: f.tb.GetEpoch(), ShardEpoch: 0, ObservationRound: rootRound, Rows: make([]quality.Row, 4)}
		for i := range s.Rows {
			s.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
		}
		raw, err := quality.EncodePair(quality.Record{Summary: s}, quality.Record{Summary: s})
		require.NoError(t, err)
		stat := sha256.Sum256(raw[2:])
		tr := certification.TechnicalRecord{Round: nextRound, Epoch: 0, Leader: "leader", StatHash: stat[:], FeeHash: zero}
		hash, err := tr.Hash()
		require.NoError(t, err)
		uc := testcertificates.CreateUnicityCertificate(t, f.signer, ir, pdr, rootRound, zero, hash)
		require.NoError(t, uc.Verify(f.tb, crypto.SHA256, authPartitionID, types.ShardID{}, f.confMine))
		return &certification.CertificationResponse{Partition: authPartitionID, Technical: tr, UC: *uc, QualityPair: raw}
	}
	first := response(10, 6)
	t.Run("followed archive certificate", func(t *testing.T) {
		client.followed = make(chan *certification.CertificationResponse, 1)
		tr := first.Technical
		tr.QualityPair = bytes.Clone(first.QualityPair)
		require.True(t, client.FollowCertificate(&first.UC, &tr))
		tr.QualityPair[0] ^= 1
		cr := <-client.followed
		var admitted []byte
		client.admission = &admissionTestSession{epoch: first.UC.GetRootEpoch(), profile2Ready: true,
			callbacks: AdmissionCallbacks{AuthenticatedFeed: func(_ *types.UnicityCertificate, r *certification.TechnicalRecord) {
				admitted = r.QualityPair
			}}}
		defer func() { client.admission = nil }()
		require.NoError(t, client.handleCertificationResponse(ctx, cr))
		require.Equal(t, first.QualityPair, admitted)
	})
	newest := response(12, 7)
	legacy := response(13, 8)
	legacy.QualityPair = nil
	corrupt := certification.NewCertificationResponseV4(response(14, 9), nil)
	corrupt.QualityPair = bytes.Clone(newest.QualityPair)
	queued := make(chan any, 3)
	queued <- certification.NewCertificationResponseV4(newest, nil)
	queued <- certification.NewCertificationResponseV3(legacy, nil)
	queued <- corrupt
	batch, _ := client.coalesceBufferedCertificationResponses(ctx, certification.NewCertificationResponseV4(first, nil), queued)
	var authenticated []*certification.CertificationResponse
	for _, msg := range batch {
		cr, ok := msg.(*certification.CertificationResponse)
		if !ok {
			continue
		}
		if _, err := client.verifyCertificationAuthorization(ctx, cr); err == nil {
			authenticated = append(authenticated, cr)
		}
	}
	require.Len(t, authenticated, 1)
	require.Equal(t, newest.UC.TRHash, authenticated[0].UC.TRHash)
	require.Equal(t, newest.QualityPair, authenticated[0].QualityPair)
	require.Error(t, client.handleCertificationResponse(ctx, legacy), "a bare V3 response cannot be adopted on the governed route")
	require.Nil(t, client.ingestTrustBaseUpdates(ctx, corrupt))
	bad := *newest
	bad.UC.UnicitySeal = nil
	before := calls
	_, err := client.verifyCertificationAuthorization(ctx, &bad)
	require.Error(t, err)
	require.Equal(t, before, calls, "quality contexts are consulted only after authenticating the certificate")
}
