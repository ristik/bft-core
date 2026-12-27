package rootchain

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestQualityDeliveryUsesCommittedLastGoodAuthorization(t *testing.T) {
	s := quality.Summary{Profile: quality.TestProfile, RootEpoch: 1, ShardEpoch: 2, Rows: make([]quality.Row, 4)}
	for i := range s.Rows {
		s.Rows[i] = quality.Row{Lower: quality.Fraction{Den: 1}, Upper: quality.Fraction{Num: 1, Den: 1}}
	}
	previous, current := quality.Record{Summary: s}, quality.Record{Summary: s}
	current.Counters[0] = 1
	raw, err := quality.EncodePair(previous, current)
	require.NoError(t, err)
	hash := sha256.Sum256(raw[2:])
	cr := &certification.CertificationResponse{Partition: 8, Status: certification.CertStatusRequestInvalid, Message: "stale round", UC: types.UnicityCertificate{Version: 1, UnicityTreeCertificate: &types.UnicityTreeCertificate{Version: 1, Partition: 8}, UnicitySeal: &types.UnicitySeal{Version: 1, NetworkID: 3, Epoch: 1, RootChainRoundNumber: 20}}}
	require.NoError(t, cr.SetTechnicalRecord(certification.TechnicalRecord{Round: 11, Epoch: 2, Leader: "leader", StatHash: hash[:], FeeHash: make([]byte, 32)}))
	lookup := func(k network.QualityPairKey) ([]byte, error) {
		require.Equal(t, types.NetworkID(3), k.Network)
		require.Equal(t, cr.Partition, k.Partition)
		require.True(t, k.Shard.Equal(cr.Shard))
		require.Equal(t, [32]byte(cr.UC.TRHash), k.TRHash)
		return raw, nil
	}
	prepared, err := prepareResponseQuality(cr, true, lookup)
	require.NoError(t, err)
	require.Nil(t, cr.QualityPair, "last good certificate is immutable")
	require.Equal(t, raw, prepared.QualityPair)
	message, _ := withOffers(nil, "", prepared, true)
	v4, ok := message.(*certification.CertificationResponseV4)
	require.True(t, ok)
	require.NoError(t, v4.IsValid())
	require.False(t, v4.Legacy().IsAccepted())
	require.Equal(t, cr.Message, v4.Response.Message)
	// Repeated delivery uses the exact same historical TR key and bytes.
	repeat, err := prepareResponseQuality(prepared, true, lookup)
	require.NoError(t, err)
	require.Equal(t, prepared.QualityPair, repeat.QualityPair)
	_, err = prepareResponseQuality(prepared, true, func(network.QualityPairKey) ([]byte, error) { return nil, quality.ErrMissing })
	require.ErrorIs(t, err, quality.ErrMissing)
	bad := bytes.Clone(raw)
	bad[len(bad)-1] ^= 1
	_, err = prepareResponseQuality(prepared, true, func(network.QualityPairKey) ([]byte, error) { return bad, nil })
	require.Error(t, err)
	_, err = prepareResponseQuality(prepared, false, nil)
	require.Error(t, err)
}
