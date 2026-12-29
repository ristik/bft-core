package cmd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"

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

// excludedByEvidence reports whether identity id is excluded by proven evidence of double signing. The exclusion is final: the identity is never
// elected again, whatever it offers or delegates.
func excludedByEvidence(ctx context.Context, c *vrclient.Client, custody common.Address, id uint64) (bool, error) {
	var evidence common.Address
	if err := c.CallPos(ctx, custody, vrclient.CustodyABI, "evidence", &evidence); err != nil {
		return false, err
	}
	if evidence == (common.Address{}) {
		return false, fmt.Errorf("%w: custody %s names no evidence contract", ErrValidator, custody.Hex())
	}
	var excluded bool
	err := c.CallPos(ctx, evidence, vrclient.EvidenceABI, "excluded", &excluded, id)
	return excluded, err
}

const excludedAdvice = "excluded for proven double signing: it can never be elected again. Take the exit path (`ubft validator exit`, then `claim`)"

// refuseExcluded is apply's check before any transaction.
func (ch *validatorChain) refuseExcluded(ctx context.Context, custody common.Address, id uint64) error {
	excluded, err := excludedByEvidence(ctx, ch.vr, custody, id)
	if err == nil && excluded {
		err = fmt.Errorf("%w: identity %d is %s. Nothing was sent", ErrValidator, id, excludedAdvice)
	}
	return err
}

// standingReturn is the ended consent apply offers again, as it was read when that was decided.
type standingReturn struct {
	ch         *validatorChain
	owner      common.Address
	custody    common.Address
	id         uint64
	state      vrclient.StandingState
	want       vrclient.Registration
	generation uint64
}

// unchanged refuses the offer when what was decided on is no longer so: another offer or pause landed, the binding or the custody
// generation moved, the exit was requested or evidence was proven. It runs again right before the transaction is sent.
func (r *standingReturn) unchanged(ctx context.Context) error {
	view, _, err := r.ch.vr.PinCanonical(ctx, "latest")
	if err != nil {
		return err
	}
	st, err := view.StandingState(ctx, r.id)
	if err != nil {
		return err
	}
	idn, err := view.Identity(ctx, r.id)
	if err != nil {
		return err
	}
	var pos custodyPosition
	if err := view.CallPosMulti(ctx, r.custody, vrclient.CustodyABI, "positions", &pos, r.id); err != nil {
		return err
	}
	generation, err := applyGeneration(pos, r.owner)
	if err != nil {
		return err
	}
	excluded, err := excludedByEvidence(ctx, view, r.custody, r.id)
	if err != nil {
		return err
	}
	if st != r.state || !vrclient.BindingMatches(idn.Current, r.want) || generation != r.generation || (pos.RetirementRequested && pos.OpenLots != 0) || excluded {
		return fmt.Errorf("%w: identity %d changed on-chain after the return was decided. The offer was not sent. Run this again", ErrValidator, r.id)
	}
	return nil
}

// returns decides whether apply offers identity id's unchanged binding again: its consent at custody generation generation has ended. A
// removal by the network needs no confirmation. Anything else (a pause by the owner or a duty key, or a cause that cannot be read) was or
// may be on purpose, and needs --resume-paused. nil leaves the decision to checkStandingConsent: the consent is live, or the keys, the
// payee or the generation differ.
func (ch *validatorChain) returns(ctx context.Context, w io.Writer, owner, custody common.Address, id uint64, st vrclient.StandingState, want vrclient.Registration, generation uint64, leaving, confirmed bool) (*standingReturn, error) {
	idn, err := ch.vr.Identity(ctx, id)
	if err != nil {
		return nil, err
	}
	if st.FirstEligible <= st.Version || !vrclient.BindingMatches(idn.Current, want) {
		return nil, nil
	}
	last, err := ch.vr.StandingOffer(ctx, id, st.Version)
	if err != nil || last.CustodyGeneration != generation {
		return nil, err
	}
	if leaving {
		return nil, fmt.Errorf("%w: identity %d requested its exit: it cannot be elected again before the exit completes", ErrValidator, id)
	}
	q, err := ch.qualityOffer(ctx, id)
	if err != nil {
		return nil, err
	}
	cause := ""
	if q == nil || q.Removals == 0 {
		cause = "not by a removal for poor service, so by its owner or a duty key"
	} else if !confirmed {
		// nobody has to wait for the history when the answer changes nothing
		if paused, err := ch.vr.StandingPaused(ctx, id, st); err != nil {
			cause = fmt.Sprintf("and whether it was paused on purpose could not be read (%v)", err)
		} else if paused {
			cause = "because its owner or a duty key paused it on purpose"
		}
	}
	if cause != "" && !confirmed {
		return nil, fmt.Errorf("%w: identity %d's consent to be elected ended, %s. Nothing was sent. If it should be elected again, add --resume-paused", ErrValidator, id, cause)
	}
	if err := ch.checkReturnWait(ctx, q); err != nil {
		return nil, err
	}
	if confirmed {
		fmt.Fprintf(w, "identity %d's consent to be elected ended: it is offered again with the same keys (--resume-paused)\n", id)
	} else {
		fmt.Fprintf(w, "identity %d was removed for poor service (%d so far) and its waiting period has passed: it applies again with the same keys\n", id, q.Removals)
	}
	return &standingReturn{ch: ch, owner: owner, custody: custody, id: id, state: st, want: want, generation: generation}, nil
}

// followerReturns reports whether apply may go on with a shard node that only follows although the consent of identity id is live: its
// return was interrupted after the offer, or is complete. The stake, the binding and the delegation are then as before the removal, so the
// only transaction left can be the renewed application.
func (ch *validatorChain) followerReturns(ctx context.Context, custody, election common.Address, id uint64, want vrclient.Registration) (bool, error) {
	q, err := ch.qualityOffer(ctx, id)
	if err != nil || q == nil || q.Removals == 0 {
		return false, err
	}
	st, err := readPosBindingState(ctx, ch.vr, custody, election, id, false)
	if err != nil {
		return false, err
	}
	return st.Position.OpenLots != 0 && !st.Position.RetirementRequested && vrclient.BindingMatches(st.Identity.Current, want) &&
		sameDelegation(st.Delegation, delegationOf(want)), nil
}

// listed reports whether the governed registry lists identity id as an eligible applicant, or as a member. Without a quality policy (q is
// nil) there is no such list, and it is true.
func (ch *validatorChain) listed(ctx context.Context, id uint64) (*vrclient.QualityOfferStatus, bool, error) {
	q, err := ch.qualityOffer(ctx, id)
	if err != nil || q == nil || q.Eligible {
		return q, err == nil, err
	}
	members, err := ch.vr.Committee(ctx)
	return q, slices.ContainsFunc(members, func(m vrclient.Member) bool { return m.Id == id }), err
}

var errNotListed = errors.New("not an eligible applicant")

func notListed(id uint64, why string) error {
	return fmt.Errorf("%w: identity %d is %w, so it cannot be elected: %s", ErrValidator, id, errNotListed, why)
}

// qualified refuses when the exit, consent or stake of an identity that is not listed keeps it from applying.
func (ch *validatorChain) qualified(ctx context.Context, custody common.Address, q *vrclient.QualityOfferStatus) error {
	if q.ExitPending {
		return notListed(q.ID, "it requested its exit")
	}
	if standing, err := ch.vr.StandingEnabled(ctx); err != nil {
		return err
	} else if standing {
		if st, err := ch.vr.StandingState(ctx, q.ID); err != nil {
			return err
		} else if st.FirstEligible > st.Version {
			return notListed(q.ID, "its consent to be elected ended; see `ubft validator status`")
		}
	}
	if minBond, ok, err := staked(ctx, ch.vr, custody, q); err != nil {
		return err
	} else if !ok {
		return notListed(q.ID, fmt.Sprintf("its stake of %s base units is below the minimum bond of %s", q.Principal, minBond))
	}
	return nil
}

// staked reports whether the open stake of q reaches the minimum bond in force, which it returns.
func staked(ctx context.Context, c *vrclient.Client, custody common.Address, q *vrclient.QualityOfferStatus) (*big.Int, bool, error) {
	minBond, err := minimumBond(ctx, c, custody)
	if err != nil {
		return nil, false, err
	}
	stake, ok := new(big.Int).SetString(q.Principal, 10)
	return minBond, ok && stake.Cmp(minBond) >= 0, nil
}

// minimumBond is the minimum bond in force in the registry. The custody contract has the one of the genesis, which is only right for a registry
// without stake values.
func minimumBond(ctx context.Context, c *vrclient.Client, custody common.Address) (*big.Int, error) {
	if v, err := c.StakeValues(ctx); err != nil {
		return nil, err
	} else if v != nil {
		return v.MinBond, nil
	}
	var bond *big.Int
	return bond, c.CallPos(ctx, custody, vrclient.CustodyABI, "minBond", &bond)
}

// reportListed is apply's last check: unless the registry lists the identity, apply did not succeed.
func (ch *validatorChain) reportListed(ctx context.Context, w io.Writer, custody common.Address, id uint64) error {
	q, ok, err := ch.listed(ctx, id)
	if err != nil {
		return err
	}
	if !ok {
		if err := ch.qualified(ctx, custody, q); err != nil {
			return err
		}
		return notListed(id, "the registry does not list it, although its consent, delegation and stake are in order. Report this with the output of `ubft validator status --json`")
	}
	if q != nil && q.Eligible {
		fmt.Fprintf(w, "identity %d is an eligible applicant\n", id)
	}
	return nil
}

// returnAdvice is what `validator status` tells the operator of an identity that is not in the committee because its application or its
// consent ended, or that evidence excluded it; empty when there is nothing to do. A larger stake that takes an applicant's place ends only the
// application: consent, delegation and stake (staked: at least the minimum bond) stay.
func returnAdvice(q *vrclient.QualityOfferStatus, st *vrclient.StandingState, member, excluded, staked bool, progress, ucTime uint64) string {
	ended := st != nil && st.Version != 0 && st.FirstEligible > st.Version
	switch {
	case excluded:
		return excludedAdvice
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
	case !member && staked && st != nil && st.Version != 0 && q != nil && !q.Applied && !q.Eligible:
		return "not an applicant, although its consent and stake are in order: a larger stake took its place, or an earlier apply stopped halfway. " +
			"Run `ubft validator apply` again when a place is free, or when its stake is larger than that of the smallest applicant that can be " +
			"displaced; otherwise the registry refuses it (IndexFull). No command raises an existing bond, and `apply --bond` does not change it"
	}
	return ""
}
