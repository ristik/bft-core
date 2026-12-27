package quality_test

import (
	"testing"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestSharedQualityVectors(t *testing.T) {
	quality.RunSharedQualityVectors(t, func(tr quality.TechnicalRecord) ([]byte, error) {
		return types.Cbor.Marshal(certification.TechnicalRecord{
			Round: tr.Round, Epoch: tr.Epoch, Leader: tr.Leader,
			StatHash: tr.StatHash[:], FeeHash: tr.FeeHash[:],
		})
	}, func(raw []byte) ([]byte, error) {
		var record certification.StatisticalRecord
		if err := types.Cbor.Unmarshal(raw, &record); err != nil {
			return nil, err
		}
		return types.Cbor.Marshal(record)
	})
}
