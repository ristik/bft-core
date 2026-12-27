package configuredprogress

import (
	"bytes"
	"context"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/network"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
	bolt "go.etcd.io/bbolt"
)

var qualityPairPrefix = []byte("quality-pair/")

func qualityKey(uc *types.UnicityCertificate) (network.QualityPairKey, error) {
	if uc == nil || uc.UnicitySeal == nil || uc.UnicityTreeCertificate == nil || len(uc.TRHash) != 32 {
		return network.QualityPairKey{}, quality.ErrMismatch
	}
	return network.QualityPairKey{Network: uc.UnicitySeal.NetworkID, Partition: uc.UnicityTreeCertificate.Partition, Shard: uc.ShardTreeCertificate.Shard, TRHash: [32]byte(uc.TRHash)}, nil
}

func qualityDBKey(key network.QualityPairKey) ([]byte, error) {
	encoded, err := types.Cbor.Marshal(key)
	if err != nil {
		return nil, err
	}
	if len(encoded) > network.MaxQualityPairRequest {
		return nil, quality.ErrLength
	}
	return append(bytes.Clone(qualityPairPrefix), encoded...), nil
}

// retainQualityPair participates in the existing journal transaction. The
// caller has already authenticated both the native authorization and the
// historical quality context. No independent per-round disk barrier is added.
func retainQualityPair(b *bolt.Bucket, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) error {
	if tr == nil || len(tr.QualityPair) == 0 {
		return nil
	}
	if _, err := certification.CheckQualityPair(uc, tr, tr.QualityPair); err != nil {
		return err
	}
	key, err := qualityKey(uc)
	if err != nil {
		return err
	}
	dbKey, err := qualityDBKey(key)
	if err != nil {
		return err
	}
	if old := b.Get(dbKey); old != nil {
		if !bytes.Equal(old, tr.QualityPair) {
			return quality.ErrMismatch
		}
		return nil
	}
	return b.Put(dbKey, tr.QualityPair)
}

// QualityPair serves the exact retained value. A consumer must authenticate
// it against the UC/TR and the historical assignment, even for a local read.
func (s *Store) QualityPair(key network.QualityPairKey) ([]byte, error) {
	dbKey, err := qualityDBKey(key)
	if err != nil {
		return nil, err
	}
	var raw []byte
	err = s.db.View(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if b == nil {
			return quality.ErrMissing
		}
		value := b.Get(dbKey)
		if value == nil {
			return quality.ErrMissing
		}
		if _, err := quality.DecodePair(value); err != nil {
			return err
		}
		raw = bytes.Clone(value)
		return nil
	})
	return raw, err
}

// RememberQualityPair repairs missing local material for an already-known
// authenticated authorization. It never advances the observation or head.
func (s *Store) RememberQualityPair(ctx context.Context, c Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord, raw []byte) error {
	if c.Observation.QualityVerifier == nil || tr == nil || len(raw) == 0 {
		return quality.ErrMissing
	}
	copyTR := *tr
	copyTR.QualityPair = bytes.Clone(raw)
	v, err := rootinput.AuthenticateHistoricalObservationV2(ctx, c.Observation, uc, &copyTR)
	if err != nil {
		return err
	}
	if !bytes.Equal(v.TechnicalRecord().QualityPair, raw) {
		return quality.ErrMismatch
	}
	if err = c.check(); err != nil {
		return err
	}
	key, err := qualityKey(v.Certificate())
	if err != nil {
		return err
	}
	if prior, e := s.QualityPair(key); e == nil {
		if !bytes.Equal(prior, raw) {
			return quality.ErrMismatch
		}
		return nil
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketName)
		if b == nil {
			return ErrUnavailable
		}
		if _, err := verifyDescriptor(b.Get(descriptorKey), c.Origin, c.ExecutionConfigV2); err != nil {
			return err
		}
		return retainQualityPair(b, v.Certificate(), v.TechnicalRecord())
	})
}

// readQualityFromBucket runs only after native authorization authentication.
// A missing or damaged optional preimage makes quality unavailable, while the
// certified block remains usable for ordinary chain recovery.
func readQualityFromBucket(ctx context.Context, b *bolt.Bucket, verifier certification.QualityVerifier, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) []byte {
	if verifier == nil || uc == nil || tr == nil {
		return nil
	}
	key, err := qualityKey(uc)
	if err != nil {
		return nil
	}
	dbKey, err := qualityDBKey(key)
	if err != nil {
		return nil
	}
	raw := b.Get(dbKey)
	if len(raw) == 0 || verifier(ctx, uc, tr, raw) != nil {
		return nil
	}
	return bytes.Clone(raw)
}

func attachJournalQuality(ctx context.Context, b *bolt.Bucket, c Context, uc *types.UnicityCertificate, tr *certification.TechnicalRecord) {
	if tr != nil {
		tr.QualityPair = readQualityFromBucket(ctx, b, c.Observation.QualityVerifier, uc, tr)
	}
}
