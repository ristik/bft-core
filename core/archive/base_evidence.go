package archive

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrBaseEvidence is a file that isn't an encoded BaseEvidence.
var ErrBaseEvidence = errors.New("archive: invalid evidence of a block to start from")

const (
	baseEvidenceVersion        = uint64(1)
	qualityBaseEvidenceVersion = uint64(2)
	// MaxBaseEvidenceBytes bounds an encoded BaseEvidence: a header, a root input, a certificate and a technical record.
	MaxBaseEvidenceBytes = 4 << 20
)

// BaseEvidence is what the authorizing pair of a certified block is verified from without an execution client: its header, its canonical root
// input, and the certificate and technical record that authorized it. It is untrusted. The block's certified hash decides the first two, and they
// decide the pair (archivewiring.PinHistory.BaseAdmission).
type BaseEvidence struct {
	Header                                    []byte // RLP
	RootInput                                 []byte
	UC, TR                                    []byte
	OriginalQualityPair, ResultingQualityPair []byte
}

// BaseEvidenceOf takes it from the block's archive record.
func BaseEvidenceOf(rec *Record) BaseEvidence {
	return BaseEvidence{Header: rec.Header, RootInput: rec.CanonicalRootInput, UC: rec.OriginalUC, TR: rec.OriginalTR, OriginalQualityPair: rec.Extensions[OriginalQualityPairKey], ResultingQualityPair: rec.Extensions[ResultingQualityPairKey]}
}

// Encode is the file form.
func (e BaseEvidence) Encode() ([]byte, error) {
	fields := []any{baseEvidenceVersion, e.Header, e.RootInput, e.UC, e.TR}
	if len(e.OriginalQualityPair) != 0 || len(e.ResultingQualityPair) != 0 {
		if len(e.OriginalQualityPair) > quality.MaxPairBytes || len(e.ResultingQualityPair) > quality.MaxPairBytes {
			return nil, ErrBaseEvidence
		}
		fields[0] = qualityBaseEvidenceVersion
		fields = append(fields, e.OriginalQualityPair, e.ResultingQualityPair)
	}
	raw, err := types.Cbor.Marshal(fields)
	if err == nil && len(raw) > MaxBaseEvidenceBytes {
		err = fmt.Errorf("%w: %d bytes of evidence", ErrBaseEvidence, len(raw))
	}
	return raw, err
}

// DecodeBaseEvidence accepts exactly the canonical encoding.
func DecodeBaseEvidence(raw []byte) (BaseEvidence, error) {
	var e BaseEvidence
	var v []any
	if len(raw) > MaxBaseEvidenceBytes {
		return e, fmt.Errorf("%w: %d bytes of evidence", ErrBaseEvidence, len(raw))
	}
	if err := types.Cbor.Unmarshal(raw, &v); err != nil || !(len(v) == 5 && v[0] == baseEvidenceVersion || len(v) == 7 && v[0] == qualityBaseEvidenceVersion) {
		return e, fmt.Errorf("%w: not the evidence of a base, version %d", ErrBaseEvidence, baseEvidenceVersion)
	}
	for i, f := range []*[]byte{&e.Header, &e.RootInput, &e.UC, &e.TR} {
		var ok bool
		if *f, ok = v[i+1].([]byte); !ok {
			return BaseEvidence{}, fmt.Errorf("%w: field %d of the evidence", ErrBaseEvidence, i+1)
		}
	}
	if len(v) == 7 {
		for i, f := range []*[]byte{&e.OriginalQualityPair, &e.ResultingQualityPair} {
			if v[i+5] == nil {
				continue
			}
			var ok bool
			if *f, ok = v[i+5].([]byte); !ok || len(*f) > quality.MaxPairBytes {
				return BaseEvidence{}, ErrBaseEvidence
			}
		}
	}
	if again, err := e.Encode(); err != nil || !bytes.Equal(again, raw) {
		return BaseEvidence{}, fmt.Errorf("%w: the evidence is not canonical", ErrBaseEvidence)
	}
	return e, nil
}
