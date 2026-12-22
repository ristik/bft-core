// Package observation defines the trusted context of a certified shard observation.
package observation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sort"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
)

var ErrV2Context = errors.New("rootinput: v2 configured context mismatch")

// MaxObservationRoots is the committee ceiling of the root trust base in the configured-progress observation context: the native 256 (owner
// §49). It is not B1 gas pricing, and the existing 1 MiB aggregate context budget is unchanged.
const MaxObservationRoots = 256

// ObservationProfileBindingV2 identifies an owned fixed observation context
// and root trust base. It is process-local comparison metadata and grants no
// authority by itself.
func ObservationProfileBindingV2(c ObservationContextV2, tb *types.RootTrustBaseV1) ([32]byte, error) {
	if tb == nil || c.NetworkID == 0 || c.PartitionID == 0 || c.ShardID.Length() > 4096 || len(c.ShardConfHash) != 32 || c.RootEpoch == 0 || len(tb.RootNodes) == 0 || len(tb.RootNodes) > MaxObservationRoots {
		return [32]byte{}, ErrV2Context
	}
	for _, n := range tb.RootNodes {
		if n == nil || len(n.NodeID) == 0 || len(n.NodeID) > 256 || len(n.SigKey) == 0 || len(n.SigKey) > 256 {
			return [32]byte{}, ErrV2Context
		}
	}
	if len(tb.Signatures) > MaxObservationRoots {
		return [32]byte{}, ErrV2Context
	}
	total := len(tb.StateHash) + len(tb.ChangeRecordHash) + len(tb.PreviousEntryHash)
	for _, n := range tb.RootNodes {
		total += len(n.NodeID) + len(n.SigKey)
	}
	for author, sig := range tb.Signatures {
		if len(author) == 0 || len(author) > 256 || len(sig) > 256 {
			return [32]byte{}, ErrV2Context
		}
		total += len(author) + len(sig)
	}
	if total > 1<<20 {
		return [32]byte{}, ErrV2Context
	}
	raw, err := types.Cbor.Marshal(tb)
	if err != nil {
		return [32]byte{}, err
	}
	var owned types.RootTrustBaseV1
	if err = types.Cbor.Unmarshal(raw, &owned); err != nil {
		return [32]byte{}, err
	}
	sort.Slice(owned.RootNodes, func(i, j int) bool { return owned.RootNodes[i].NodeID < owned.RootNodes[j].NodeID })
	trust, err := types.Cbor.Marshal(&owned)
	if err != nil {
		return [32]byte{}, err
	}
	tuple := struct {
		_         struct{} `cbor:",toarray"`
		Domain    string
		Version   uint64
		Network   types.NetworkID
		Partition types.PartitionID
		Shard     []byte
		Conf      []byte
		Epoch     uint64
		Trust     []byte
	}{Domain: "configured-progress/observation-profile", Version: 1, Network: c.NetworkID, Partition: c.PartitionID, Shard: c.ShardID.Bytes(), Conf: bytes.Clone(c.ShardConfHash), Epoch: c.RootEpoch, Trust: trust}
	b, err := types.Cbor.Marshal(tuple)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// AdmissionProfileBindingV2 additionally binds the configured genesis-origin
// identity used by an admission coordinator.
func AdmissionProfileBindingV2(c ObservationContextV2, tb *types.RootTrustBaseV1, originIdentity []byte) ([32]byte, error) {
	if len(originIdentity) != sha256.Size {
		return [32]byte{}, ErrV2Context
	}
	observation, err := ObservationProfileBindingV2(c, tb)
	if err != nil {
		return [32]byte{}, err
	}
	tuple := struct {
		_           struct{} `cbor:",toarray"`
		Domain      string
		Version     uint64
		Observation []byte
		Origin      []byte
	}{Domain: "configured-progress/admission-profile", Version: 1, Observation: observation[:], Origin: bytes.Clone(originIdentity)}
	b, err := types.Cbor.Marshal(tuple)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// ObservationContextV2 contains only locally configured trust and identity pins.
type ObservationContextV2 struct {
	NetworkID     types.NetworkID
	PartitionID   types.PartitionID
	ShardID       types.ShardID
	ShardConfHash []byte
	// ConfForEpoch, when set, supersedes ShardConfHash: the certificate must commit to exactly the
	// configuration hash installed for the shard epoch its technical record names (which the unicity certificate binds). A shard epoch
	// with no installed configuration is ErrConfEpochUnknown (retryable once its assignment is installed), never a fallback to
	// another epoch's hash. The pinned ShardConfHash stays the deployment's genesis identity.
	ConfForEpoch func(shardEpoch uint64) ([]byte, bool)
	RootEpoch    uint64
	TrustBases   TrustBases
	// EpochAuthority is set only for profile 2. It reports the epoch whose
	// handoff has been installed; nil preserves the fixed genesis profile.
	EpochAuthority RootEpochAuthority
	// VerifyMemo, when set, remembers successful certificate signature verifications so that re-reading a journal does not repeat them (bft-core#728). The
	// zero value (nil) verifies every certificate every time. It memoizes only UnicityCertificate.Verify, whose inputs are exactly the key (the certificate,
	// the content of the trust base it is checked under, the partition, the shard and the shard configuration hash); every other check of this function
	// (shape, network, current-epoch authority, technical record) always runs.
	VerifyMemo VerifyMemo
	// QualityVerifier checks optional statistical evidence after the ordinary
	// certificate has authenticated. Historical chain following may have no pair.
	QualityVerifier certification.QualityVerifier
}

// VerifyMemo remembers successful certificate verifications by an opaque key derived from every input of the verification. Only successes are ever
// remembered; an implementation must be safe for concurrent use.
type VerifyMemo interface {
	Verified(key [32]byte) bool
	Remember(key [32]byte)
}

// RootEpochAuthority is backed by locally verified handoff state. A trust
// history lookup alone does not grant current-epoch authority.
type RootEpochAuthority interface {
	CurrentRootEpoch() (uint64, bool)
}

// VerifiedObservationV2 is authenticated signed evidence, but makes no execution ancestry/readiness claim.
// TrustBases resolves the root trust base for a root epoch. It is the caller's own store —
// shardnode.TrustBaseStore satisfies it — never anything travelling with a certificate.
type TrustBases interface {
	GetByEpoch(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error)
}

// BootstrapAdmissionState is the narrow live process state consulted by
// process-local bootstrap receipt issuers. Once Allowed is false it cannot
// become true again during this coordinator's lifetime.
type BootstrapAdmissionState struct {
	BootstrapInvalidated bool
	UnsupportedSeen      bool
	Closed               bool
	ProcessStopped       bool
}

func (s BootstrapAdmissionState) Allowed() bool {
	return !s.BootstrapInvalidated && !s.UnsupportedSeen && !s.Closed && !s.ProcessStopped
}
