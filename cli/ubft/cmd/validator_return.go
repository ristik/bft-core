package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/unicitynetwork/bft-core/evm/registry/client"
)

// The return of an identity whose standing consent ended (#1741). A removal for poor service ends the consent and the application, with the
// stake, the keys and the identity unchanged. To be elected again the validator offers the same binding (RESUME) and admits the same
// delegation. VR takes the offer at any time, but the election refuses the delegation until both thresholds of the waiting period have
// passed. So apply sends nothing before that: an early offer would shorten nothing and leave a half-made return.

// errReturnWaits is apply during the waiting period after a removal.
var errReturnWaits = errors.New("the waiting period after the removal has not passed")

// qualityOffer is identity id's state in the governed registry, nil on a registry without a quality policy.
func (ch *validatorChain) qualityOffer(ctx context.Context, id uint64) (*vrclient.QualityOfferStatus, error) {
	profile, err := ch.vr.QualityProfile(ctx)
	if err != nil || profile == 0 {
		return nil, err
	}
	return ch.vr.QualityOffer(ctx, id)
}

// checkReturnWait refuses while the election would still refuse a new application of a removed identity.
func (ch *validatorChain) checkReturnWait(ctx context.Context, q *vrclient.QualityOfferStatus) error {
	if q == nil || q.Removals == 0 {
		return nil
	}
	clock, err := ch.vr.Clock(ctx)
	if err != nil {
		return err
	}
	if q.EligibleAt(clock.Progress, clock.UcTime) {
		return nil
	}
	return fmt.Errorf("%w: %w: identity %d can apply again from %s. Nothing was sent. Fix what made it unreliable, then run this again",
		ErrValidator, errReturnWaits, q.ID, returnFrom(q, clock.Progress, clock.UcTime))
}

// returnFrom is when a removed identity can apply again, for the operator: both thresholds, and the clock they are compared with.
func returnFrom(q *vrclient.QualityOfferStatus, progress, ucTime uint64) string {
	at := q.EligibleTime
	var sec int64
	if _, err := fmt.Sscan(q.EligibleTime, &sec); err == nil {
		at += " (" + time.Unix(sec, 0).UTC().Format(time.RFC3339) + ")"
	}
	return fmt.Sprintf("root progress %s and certified time %s (now %d and %d)", q.EligibleProgress, at, progress, ucTime)
}

// returns decides whether apply offers identity id's unchanged binding again: its consent at custody generation generation has ended. A
// removal by the network needs no confirmation. Anything else (a pause by the owner or a duty key, or a cause that cannot be read) was or
// may be on purpose, and needs --resume-paused. False leaves the decision to checkStandingConsent: the consent is live, or the keys, the
// payee or the generation differ.
func (ch *validatorChain) returns(ctx context.Context, w io.Writer, id uint64, st vrclient.StandingState, want vrclient.Registration, generation uint64, leaving, confirmed bool) (bool, error) {
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return false, err
	}
	if st.FirstEligible <= st.Version || !vrclient.BindingMatches(idn.Current, want) {
		return false, nil
	}
	last, err := ch.vr.StandingOffer(ctx, id, st.Version)
	if err != nil || last.CustodyGeneration != generation {
		return false, err
	}
	if leaving {
		return false, fmt.Errorf("%w: identity %d requested its exit: it cannot be elected again before the exit completes", ErrValidator, id)
	}
	q, err := ch.qualityOffer(ctx, id)
	if err != nil {
		return false, err
	}
	cause := ""
	if q == nil || q.Removals == 0 {
		cause = "not by a removal for poor service, so by its owner or a duty key"
	} else if paused, err := ch.vr.StandingPaused(ctx, id, st.Version); err != nil {
		cause = fmt.Sprintf("and whether it was paused on purpose could not be read (%v)", err)
	} else if paused {
		cause = "because its owner or a duty key paused it on purpose"
	}
	if cause != "" && !confirmed {
		return false, fmt.Errorf("%w: identity %d's consent to be elected ended, %s. Nothing was sent. If it should be elected again, add --resume-paused", ErrValidator, id, cause)
	}
	if err := ch.checkReturnWait(ctx, q); err != nil {
		return false, err
	}
	if cause == "" {
		fmt.Fprintf(w, "identity %d was removed for poor service (%d so far) and its waiting period has passed: it applies again with the same keys\n", id, q.Removals)
	} else {
		fmt.Fprintf(w, "identity %d's consent to be elected ended: it is offered again with the same keys (--resume-paused)\n", id)
	}
	return true, nil
}

// reportReturn says after apply whether a once removed identity is an applicant again.
func (ch *validatorChain) reportReturn(ctx context.Context, w io.Writer, id uint64) error {
	q, err := ch.qualityOffer(ctx, id)
	if err != nil || q == nil || q.Removals == 0 {
		return err
	}
	if q.Eligible {
		fmt.Fprintf(w, "identity %d is an applicant again\n", id)
	} else {
		fmt.Fprintf(w, "note: identity %d is not eligible yet: check its stake against the minimum bond, and `ubft validator status`\n", id)
	}
	return nil
}

// returnAdvice is what `validator status` tells the operator of an identity that is not in the committee because its application or its
// consent ended; empty when there is nothing to do.
func returnAdvice(q *vrclient.QualityOfferStatus, st *vrclient.StandingState, member bool, progress, ucTime uint64) string {
	ended := st != nil && st.Version != 0 && st.FirstEligible > st.Version
	switch {
	case q != nil && q.ExitPending:
		return ""
	case ended && member:
		return "its consent to be elected is paused; `ubft validator apply --resume-paused` offers it again"
	case !member && q.Cancelled() && !q.EligibleAt(progress, ucTime):
		return fmt.Sprintf("removed for poor service (or paused since); it can apply again from %s: fix the cause, then run `ubft validator apply`", returnFrom(q, progress, ucTime))
	case !member && q.Cancelled():
		return "removed for poor service (or paused since); it can apply again now: fix the cause, then run `ubft validator apply`"
	case ended:
		return "its consent to be elected ended; `ubft validator apply --resume-paused` offers it again"
	}
	return ""
}
