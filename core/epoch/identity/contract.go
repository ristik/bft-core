// Package m2contract defines M2 trust and execution identities for handoff
// validation, trust-history persistence and execution configuration.
// See docs/design/m2-h1-trust-identity.md.
package m2contract

import (
	"crypto/sha256"
	"errors"

	"github.com/unicitynetwork/bft-core/core/epoch/trust"
	bfttypes "github.com/unicitynetwork/bft-go-base/types"
)

const ExecutionConfigVersion = 2
const executionDomain = "UNICITY_EXECUTION_CONFIG_V2"

var (
	ErrLegacyConfig = errors.New("m2contract: missing legacy execution config identity")
	ErrFeeProfile   = errors.New("m2contract: unsupported fee profile")
)

// FeeProfile mirrors the five consensus-relevant BlockProfile fields in ureth.
type FeeProfile struct {
	MaxGas, SystemGas, BaseFeeFloor, Elasticity, ChangeDenominator uint64
}

// ExecutionConfigV2 extends the legacy chain/fork configuration identity with
// every fee rule and the exact 20-byte collector configured for execution.
type ExecutionConfigV2 struct {
	LegacyConfigIdentity [32]byte
	Fee                  FeeProfile
	Collector            [20]byte
}

func (c ExecutionConfigV2) Validate() error {
	if c.LegacyConfigIdentity == ([32]byte{}) {
		return ErrLegacyConfig
	}
	f := c.Fee
	if f.MaxGas == 0 || f.SystemGas == 0 || f.SystemGas >= f.MaxGas || f.BaseFeeFloor == 0 || f.BaseFeeFloor > 1<<62 || f.Elasticity != 2 || f.ChangeDenominator == 0 || (f.MaxGas-f.SystemGas)%f.Elasticity != 0 {
		return ErrFeeProfile
	}
	return nil
}

func (c ExecutionConfigV2) Encode() ([]byte, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return bfttypes.Cbor.Marshal([]any{executionDomain, uint64(ExecutionConfigVersion), c.LegacyConfigIdentity[:], c.Fee.MaxGas, c.Fee.SystemGas, c.Fee.BaseFeeFloor, c.Fee.Elasticity, c.Fee.ChangeDenominator, c.Collector[:]})
}

func (c ExecutionConfigV2) Identity() ([32]byte, error) {
	b, err := c.Encode()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

type (
	TrustInterval  = trust.TrustInterval
	V1AnchorRecord = trust.V1AnchorRecord
	TrustHistory   = trust.TrustHistory
)

const (
	IntervalVersion = trust.IntervalVersion
	AnchorVersion   = trust.AnchorVersion
)

var (
	ErrAnchor                   = trust.ErrAnchor
	ErrBody                     = trust.ErrBody
	ErrContext                  = trust.ErrContext
	ErrEpochGap                 = trust.ErrEpochGap
	ErrPredecessor              = trust.ErrPredecessor
	ErrNonUnitWeight            = trust.ErrNonUnitWeight
	ErrActivationBody           = trust.ErrActivationBody
	ErrMissingCommit            = trust.ErrMissingCommit
	ErrActivationBeforeEarliest = trust.ErrActivationBeforeEarliest
	ErrReordered                = trust.ErrReordered
	ErrIntervalBounds           = trust.ErrIntervalBounds
	ErrRoundOutsideHistory      = trust.ErrRoundOutsideHistory
)
