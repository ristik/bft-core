package engineapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-core/core/epoch/observation"
	"github.com/unicitynetwork/bft-core/evm/rootinput"
	"github.com/unicitynetwork/bft-go-base/types"
)

// qualityUnavailable is local missing evidence, which must be retried rather
// than treated as a conflicting certified block during sync or recovery.
type qualityUnavailable struct{ error }

func (e qualityUnavailable) Unwrap() error     { return e.error }
func (e qualityUnavailable) Unavailable() bool { return true }

// AwaitHeadAdmission keeps an ordinary restart fenced while the certified
// quality preimage is missing. Each acquisition keeps its own normal bounds;
// the caller's lifecycle context controls how long startup can wait. A bad
// head or conflicting quality evidence must still be refused immediately.
func AwaitHeadAdmission(ctx context.Context, admit func(context.Context) error) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := admit(ctx)
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var unavailable qualityUnavailable
		if !errors.As(err, &unavailable) || !(errors.Is(err, quality.ErrMissing) || errors.Is(err, context.DeadlineExceeded)) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// qualityTrustBases distinguishes absent historical trust from a certificate
// that fails under an installed trust base. The normal history follower
// installs missing trust; the Engine remains untouched while it is absent.
type qualityTrustBases struct{ observation.TrustBases }

func (s qualityTrustBases) GetByEpoch(ctx context.Context, epoch uint64) (*types.RootTrustBaseV1, error) {
	tb, err := s.TrustBases.GetByEpoch(ctx, epoch)
	if err != nil {
		return nil, qualityUnavailable{err}
	}
	if tb == nil {
		return nil, qualityUnavailable{fmt.Errorf("missing root trust base %d", epoch)}
	}
	return tb, nil
}

// certifiedQuality runs after native UC/TR authentication. The lookup is the
// journal-backed immutable preimage for this TR hash. Its repair path fetches
// and persists the pair before returning. Even a supplied sidecar cannot
// substitute for that lookup.
func (a *Adapter) certifiedQuality(ctx context.Context, o rootinput.VerifiedObservationV2, supplied []byte) (rootinput.VerifiedObservationV2, error) {
	if a.verifier.QualityLookup == nil {
		return rootinput.VerifiedObservationV2{}, qualityUnavailable{quality.ErrMissing}
	}
	tr := o.TechnicalRecord()
	// An archive or journal may already carry the native preimage. The
	// lookup authenticates and persists it before it can return it. It is
	// never taken from the sealed companion's optional qualityProof field.
	tr.QualityPair = bytes.Clone(supplied)
	raw, err := a.verifier.QualityLookup(ctx, o.Certificate(), tr)
	if err != nil {
		return rootinput.VerifiedObservationV2{}, qualityUnavailable{fmt.Errorf("certified quality lookup: %w", err)}
	}
	if len(raw) == 0 {
		return rootinput.VerifiedObservationV2{}, qualityUnavailable{quality.ErrMissing}
	}
	// The C verifier checks both record assignments and profiles, including
	// the previous issuing epoch, and the certified hash.
	checked, err := o.WithQualityPair(ctx, a.verifier.QualityVerifier, raw)
	if err != nil {
		return rootinput.VerifiedObservationV2{}, qualityUnavailable{fmt.Errorf("certified quality history: %w", err)}
	}
	if len(supplied) != 0 && !bytes.Equal(supplied, raw) {
		return rootinput.VerifiedObservationV2{}, qualityUnavailable{ErrQualityBinding}
	}
	return checked, nil
}

// checkQualityProof accepts omission because only ureth knows the gate. If
// present, the proof must exactly equal the certified bytes; an ungoverned
// observation has no certified pair to compare against.
func checkQualityProof(proof, certified []byte) error {
	if proof != nil && (len(certified) == 0 || !bytes.Equal(proof, certified)) {
		return ErrQualityBinding
	}
	return nil
}
