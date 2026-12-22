package certification

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

const (
	CertificationResponseV4Version  uint32 = 4
	MaxCertificationResponseV4Frame        = MaxCertificationResponseV3Frame + 3 + quality.MaxPairBytes
)

var ErrResponseV4 = errors.New("invalid certification response v4")

// CertificationResponseV4 transports a governed shard's exact statistical
// preimage alongside the unchanged certificate and authority updates.
type CertificationResponseV4 struct {
	_                struct{} `cbor:",toarray"`
	Version          uint32
	Response         CertificationResponse
	PartitionView    []byte
	TrustBaseUpdates []hex.Bytes
	QualityPair      []byte
}

func NewCertificationResponseV4(cr *CertificationResponse, updates [][]byte) *CertificationResponseV4 {
	v3 := NewCertificationResponseV3(cr, updates)
	v4 := &CertificationResponseV4{
		Version: CertificationResponseV4Version, Response: v3.Response,
		PartitionView: v3.PartitionView, TrustBaseUpdates: v3.TrustBaseUpdates,
		QualityPair: cr.QualityPair,
	}
	v4.Response.QualityPair = nil
	// The V4 envelope requires an array, even when there are no updates.
	if v4.TrustBaseUpdates == nil {
		v4.TrustBaseUpdates = []hex.Bytes{}
	}
	return v4
}

// Legacy retains the sidecars in process. The wrapped native response's
// encoding (and the UC/TR commitments) remains unchanged.
func (v4 *CertificationResponseV4) Legacy() *CertificationResponse {
	cr := v4.Response
	cr.PartitionView = bytes.Clone(v4.PartitionView)
	cr.QualityPair = bytes.Clone(v4.QualityPair)
	cr.Technical.QualityPair = bytes.Clone(v4.QualityPair)
	return &cr
}

// CheckQualityPair binds the strictly decoded records to this UC/TR. It does
// not confer authority: callers must authenticate the certificate and the
// historical assignment contexts before admitting the evidence.
func CheckQualityPair(uc *types.UnicityCertificate, tr *TechnicalRecord, raw []byte) (*quality.Pair, error) {
	pair, err := quality.DecodePair(raw)
	if err != nil {
		return nil, err
	}
	if uc == nil || uc.UnicitySeal == nil || tr == nil {
		return nil, quality.ErrMissing
	}
	stat := pair.StatHash()
	if !bytes.Equal(stat[:], tr.StatHash) || len(tr.FeeHash) != 32 || len(tr.Leader) == 0 || len(tr.Leader) > 128 || !utf8.ValidString(tr.Leader) || tr.Round == 0 {
		return nil, quality.ErrMismatch
	}
	if err = tr.HashMatches(uc.TRHash); err != nil {
		return nil, err
	}
	current, previous := pair.Current().Summary, pair.Previous().Summary
	if current.RootEpoch != uc.GetRootEpoch() || current.ShardEpoch != tr.Epoch || previous.RootEpoch > current.RootEpoch || previous.ShardEpoch > current.ShardEpoch ||
		current.ObservationRound > uc.GetRootRoundNumber() || previous.ObservationRound > uc.GetRootRoundNumber() {
		return nil, quality.ErrMismatch
	}
	return pair, nil
}

// QualityVerifier is called with an already authenticated UC and TR. The
// implementation must resolve both historical assignment contexts locally.
type QualityVerifier func(context.Context, *types.UnicityCertificate, *TechnicalRecord, []byte) error

func (v4 *CertificationResponseV4) IsValid() error {
	if v4 == nil || v4.Version != CertificationResponseV4Version || v4.TrustBaseUpdates == nil {
		return ErrResponseV4
	}
	v3 := CertificationResponseV3{Version: CertificationResponseV3Version, Response: v4.Response, PartitionView: v4.PartitionView, TrustBaseUpdates: v4.TrustBaseUpdates}
	if err := v3.IsValid(); err != nil {
		return errors.Join(ErrResponseV4, err)
	}
	if len(v4.Response.Message) > MaxStatusMessageLen {
		return ErrResponseV4
	}
	var priorEpoch uint64
	for _, raw := range v4.TrustBaseUpdates {
		entry, err := types.DecodeRootTrustBaseV2(raw)
		if err != nil || entry.Epoch <= priorEpoch {
			return ErrResponseV4
		}
		priorEpoch = entry.Epoch
	}

	if _, err := CheckQualityPair(&v4.Response.UC, &v4.Response.Technical, v4.QualityPair); err != nil {
		return errors.Join(ErrResponseV4, err)
	}
	return nil
}

func (v4 CertificationResponseV4) MarshalCBOR() ([]byte, error) {
	if err := v4.IsValid(); err != nil {
		return nil, err
	}
	type wire CertificationResponseV4
	data, err := types.Cbor.Marshal(wire(v4))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxCertificationResponseV4Frame && v4.PartitionView != nil {
		v4.PartitionView = nil
		data, err = types.Cbor.Marshal(wire(v4))
		if err != nil {
			return nil, err
		}
	}
	if len(data) > MaxCertificationResponseV4Frame {
		return nil, fmt.Errorf("%w: payload exceeds %d bytes", ErrResponseV4, MaxCertificationResponseV4Frame)
	}
	return data, nil
}

func (v4 *CertificationResponseV4) UnmarshalCBOR(data []byte) error {
	if len(data) == 0 || len(data) > MaxCertificationResponseV4Frame {
		return ErrResponseV4
	}
	type wire CertificationResponseV4
	var out wire
	if err := types.Cbor.Unmarshal(data, &out); err != nil {
		return errors.Join(ErrResponseV4, err)
	}
	candidate := CertificationResponseV4(out)
	if err := candidate.IsValid(); err != nil {
		return err
	}
	// All envelopes, including the legacy-shaped inner response, have one
	// encoding. This also rejects tags, indefinite items, and nonminimal heads.
	encoded, err := types.Cbor.Marshal(out)
	if err != nil || !bytes.Equal(encoded, data) {
		return ErrResponseV4
	}
	*v4 = candidate
	return nil
}
