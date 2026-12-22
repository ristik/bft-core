package assignment

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"slices"

	"github.com/fxamacker/cbor/v2"
	"github.com/unicitynetwork/bft-go-base/types"
)

const (
	QualityCandidateVersion = 8
	QualityStandingVersion  = 9
	QualityRecoveryVersion  = 10
	// QualityProfileParam is pinned in the governed generation's EVM PDR.
	// The two native consent schemes remain distinct; genesis composition
	// must pin this together with its registry and execution artifacts.
	QualityProfileParam = "validator_quality_profile"
)

func QualityProfile(p *types.PartitionDescriptionRecord) (uint8, error) {
	if p == nil {
		return 0, ErrCandidate
	}
	switch p.PartitionParams[QualityProfileParam] {
	case "":
		return 0, nil
	case "1":
		return 1, nil
	case "2":
		return 2, nil
	default:
		return 0, fmt.Errorf("%w: quality profile", ErrCandidate)
	}
}

func CandidateQualityVersion(version uint64) bool {
	return version == QualityCandidateVersion || version == QualityStandingVersion || version == QualityRecoveryVersion
}

// The base encoders own the native array shapes and null rules. A governed
// envelope changes just the version and appends the mandatory ABI byte string.
func WrapQualityCandidate(base []byte, version uint64, quality []byte) ([]byte, error) {
	if !CandidateQualityVersion(version) {
		return nil, ErrCandidate
	}
	q, err := DecodeQualityResult(quality)
	if err != nil {
		return nil, err
	}
	if err = q.validate(); err != nil {
		return nil, err
	}
	var outer []cbor.RawMessage
	var body []cbor.RawMessage
	if len(base) > MaxCandidateBytes || types.Cbor.Unmarshal(base, &outer) != nil || len(outer) != 2 || types.Cbor.Unmarshal(outer[1], &body) != nil || len(body) == 0 {
		return nil, ErrCandidate
	}
	v, err := types.Cbor.Marshal(version)
	if err != nil {
		return nil, err
	}
	last, err := types.Cbor.Marshal(quality)
	if err != nil {
		return nil, err
	}
	body[0] = v
	body = append(body, last)
	b, err := types.Cbor.Marshal([]any{candidateDomain, body})
	if err != nil || len(b) > MaxCandidateBytes {
		return nil, ErrCandidate
	}
	return b, nil
}

// UnwrapQualityCandidate selects one explicit version. It reconstructs a
// legacy-shaped envelope solely for the native decoder and checks the full
// original bytes on re-encoding; that legacy envelope is never authenticated
// in place of the governed bytes.
func UnwrapQualityCandidate(raw []byte, version, baseVersion uint64) ([]byte, []byte, error) {
	if len(raw) == 0 || len(raw) > MaxCandidateBytes || !CandidateQualityVersion(version) {
		return nil, nil, ErrCandidate
	}
	var outer, body []cbor.RawMessage
	var got uint64
	var quality []byte
	var name string
	if types.Cbor.Unmarshal(raw, &outer) != nil || len(outer) != 2 || types.Cbor.Unmarshal(outer[0], &name) != nil || name != candidateDomain || types.Cbor.Unmarshal(outer[1], &body) != nil || len(body) < 2 || types.Cbor.Unmarshal(body[0], &got) != nil || got != version || types.Cbor.Unmarshal(body[len(body)-1], &quality) != nil {
		return nil, nil, ErrCandidate
	}
	body = body[:len(body)-1]
	body[0], _ = types.Cbor.Marshal(baseVersion)
	base, err := types.Cbor.Marshal([]any{candidateDomain, body})
	if err != nil {
		return nil, nil, err
	}
	canonical, err := WrapQualityCandidate(base, version, quality)
	if err != nil || !bytes.Equal(canonical, raw) {
		return nil, nil, errors.Join(ErrCandidate, err)
	}
	return base, quality, nil
}

// AttachQuality binds the full-width principals to the decoded native identity
// views. They are authenticated by the extension, not by changing the existing
// ten-field identity encoding. Committed provenance can thus restore them.
func (c *Candidate) AttachQuality(version uint64, raw []byte) error {
	if !CandidateQualityVersion(version) || c.Authorization == nil {
		return ErrQualityResult
	}
	q, err := DecodeQualityResult(raw)
	if err != nil {
		return err
	}
	if err = q.validate(); err != nil {
		return err
	}
	if !bytes.Equal(q.ResultId[:], c.Authorization.ResultID) || !bytes.Equal(q.PolicyDigest[:], c.Authorization.Policies) {
		return ErrQualityResult
	}
	snapshot, err := q.SnapshotDigest()
	if err != nil || !bytes.Equal(snapshot[:], c.Authorization.SnapshotDigest) {
		return ErrQualityResult
	}
	if err = q.verifyRoster(q.Recovery, c.Authorization.K); err != nil {
		return err
	}
	seats := q.Primary
	if version == QualityRecoveryVersion {
		if c.Kind != KindRecovery || len(c.Changes) != 0 || len(c.SourceRef) != 0 {
			return ErrQualityResult
		}
		seats = q.Recovery
	} else if c.Kind != KindPrimary {
		return ErrQualityResult
	}
	if err = q.verifyRoster(seats, c.Identities); err != nil {
		return err
	}
	c.Version = version
	c.Quality = bytes.Clone(raw)
	c.Identities = slices.Clone(c.Identities)
	auth := *c.Authorization
	auth.K = slices.Clone(auth.K)
	c.Authorization = &auth
	for i, s := range seats {
		c.Identities[i].Principal = new(big.Int).Set(s.Principal)
	}
	for i, s := range q.Recovery {
		c.Authorization.K[i].Principal = new(big.Int).Set(s.Principal)
	}
	return nil
}

func (c Candidate) checkQualityProfile(p *types.PartitionDescriptionRecord) error {
	profile, err := QualityProfile(p)
	if err != nil {
		return err
	}
	if (profile != 0) != CandidateQualityVersion(c.Version) || (profile != 0) != (len(c.Quality) != 0) {
		return fmt.Errorf("%w: candidate quality profile", ErrCandidate)
	}
	if profile != 0 {
		q, err := DecodeQualityResult(c.Quality)
		if err != nil || q.Policy.Profile != profile {
			return fmt.Errorf("%w: candidate quality measurement profile", ErrCandidate)
		}
	}
	return nil
}
