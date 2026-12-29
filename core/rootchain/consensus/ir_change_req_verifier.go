package consensus

import (
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/zkverifier"
	"github.com/unicitynetwork/bft-go-base/types"
)

// ErrProofInvalid refuses an IR change whose carried request has a configured consistency proof that does not hold.
var ErrProofInvalid = errors.New("configured proof of a carried request does not hold")

// ErrRequestStateUnavailable is a request that could not be judged because the shard's committed state is not there: nothing about the request.
var ErrRequestStateUnavailable = errors.New("no committed state to judge the request")

type (
	// State supplies the committed shard states requests are collected against. A block's requests and timeouts are judged on the block's
	// own parent instead, which the executor and the proposer supply.
	State interface {
		ShardInfo(partition types.PartitionID, shard types.ShardID) *storage.ShardInfo
	}

	IRChangeReqVerifier struct {
		params *Parameters
		state  State
		// history, when set, selects the view-aware branch (Q2-C). Production leaves it nil: legacy dispatch stays selected.
		history storage.RequestHistory
		// proofs judges the configured consistency proof of every shard request an IR change carries: a voting root does not take the
		// receiving root's word that it held (a Byzantine receiving root could skip its own check)
		proofs     *zkverifier.Registry
		proofsOnce sync.Once
	}

	PartitionTimeoutGenerator struct {
		blockRate time.Duration
		profile   uint64
	}
)

func NewIRChangeReqVerifier(c *Parameters, sMonitor State) (*IRChangeReqVerifier, error) {
	if sMonitor == nil {
		return nil, errors.New("state monitor is nil")
	}
	if c == nil {
		return nil, errors.New("consensus params is nil")
	}
	return &IRChangeReqVerifier{
		params: c,
		state:  sMonitor,
	}, nil
}

// SetRequestHistory selects the view-aware branch: requests are judged under views resolved from this committed history.
func (x *IRChangeReqVerifier) SetRequestHistory(h storage.RequestHistory) { x.history = h }

// RequestHistory is the history of the view-aware branch, nil under legacy dispatch.
func (x *IRChangeReqVerifier) RequestHistory() storage.RequestHistory { return x.history }

// VerifyIRChangeReqView judges a proof under the supplied view only: it never reads the last committed ShardInfo, so the
// committed anchor lagging behind an activation cannot select another assignment.
func (x *IRChangeReqVerifier) VerifyIRChangeReqView(view *storage.RequestRoundView, irChReq *drctypes.IRChangeReq) (*storage.VerifiedRequest, error) {
	if view == nil {
		return nil, fmt.Errorf("%w: no request view", drctypes.ErrInvalidRequest)
	}
	if irChReq == nil {
		return nil, fmt.Errorf("IR change request is nil: %w", drctypes.ErrInvalidRequest)
	}
	if x.params.NetworkProfileVersion == storage.ProfileHandoff && drctypes.ReservedPartition(irChReq.Partition) {
		return nil, drctypes.ErrControlPartition
	}
	vr, err := view.VerifyIRChangeReq(irChReq, roundsOfT2(view, x.params.BlockRate))
	if err != nil {
		return nil, err
	}
	pdr, err := view.PDR()
	if err != nil {
		return nil, fmt.Errorf("the PDR of the request view: %w", err)
	}
	target := zkverifier.Target{Partition: irChReq.Partition, Shard: irChReq.Shard, Epoch: view.ExpectedTR().Epoch, Params: pdr.GetPartitionParams()}
	for _, req := range irChReq.Requests {
		if err := x.verifyProof(req, target); err != nil {
			return nil, err
		}
	}
	return vr, nil
}

// verifyProof is the intake's configured-proof check on a request carried by an IR change. The work is bounded: an IR change carries
// at most one request per member (checked before this), and every verifier bounds its own input.
func (x *IRChangeReqVerifier) verifyProof(req *certification.BlockCertificationRequest, target zkverifier.Target) error {
	x.proofsOnce.Do(func() { x.proofs = zkverifier.NewRegistry() })
	if _, err := x.proofs.VerifyRequest(req, target); err != nil {
		return fmt.Errorf("%w: request of %s: %w", ErrProofInvalid, req.NodeID, err)
	}
	return nil
}

/*
VerifyIRChangeReq verifies the change request for the block of the "rootRound" against parent, the state of
the shard that block is executed on: the request must be valid and carry the configured consistency proofs,
and the shard must not have a change the block's chain does not show committed.
*/
func (x *IRChangeReqVerifier) VerifyIRChangeReq(rootRound uint64, parent *storage.ShardInfo, irChReq *drctypes.IRChangeReq) (*types.InputRecord, error) {
	inputRecord, err := x.verifyRequest(rootRound, parent, irChReq)
	if err != nil {
		return nil, err
	}
	if err := x.verifyProofs(irChReq, parent); err != nil {
		return nil, err
	}
	return inputRecord, nil
}

/*
VerifyRequest verifies the change request against the committed state of the shard. It is for collecting only: the
block the request is added to, and with it the state that decides, is not known yet.
*/
func (x *IRChangeReqVerifier) VerifyRequest(rootRound uint64, irChReq *drctypes.IRChangeReq) (*types.InputRecord, error) {
	if irChReq == nil {
		return nil, fmt.Errorf("IR change request is nil")
	}
	si := x.state.ShardInfo(irChReq.Partition, irChReq.Shard)
	if si == nil && !x.reserved(irChReq) {
		// There shouldn't be an IR change request for a shard with no committed state
		return nil, fmt.Errorf("%w: missing shard info for partition %d shard %s", ErrRequestStateUnavailable, irChReq.Partition, irChReq.Shard.String())
	}
	return x.VerifyIRChangeReq(rootRound, si, irChReq)
}

func (x *IRChangeReqVerifier) reserved(irChReq *drctypes.IRChangeReq) bool {
	return x.params.NetworkProfileVersion == storage.ProfileHandoff && drctypes.ReservedPartition(irChReq.Partition)
}

// verifyProofs is the configured consistency proof of every carried request, as the receiving root checked it.
func (x *IRChangeReqVerifier) verifyProofs(irChReq *drctypes.IRChangeReq, si *storage.ShardInfo) error {
	target := zkverifier.Target{Partition: irChReq.Partition, Shard: irChReq.Shard, Epoch: si.IR.Epoch, Params: si.PartitionParams}
	for _, req := range irChReq.Requests {
		if err := x.verifyProof(req, target); err != nil {
			return err
		}
	}
	return nil
}

// verifyRequest returns the input record the request leads to on the shard state given.
func (x *IRChangeReqVerifier) verifyRequest(rootRound uint64, si *storage.ShardInfo, irChReq *drctypes.IRChangeReq) (*types.InputRecord, error) {
	if irChReq == nil {
		return nil, fmt.Errorf("IR change request is nil")
	}
	if x.reserved(irChReq) {
		return nil, drctypes.ErrControlPartition
	}
	if si == nil {
		return nil, fmt.Errorf("%w: missing shard info for partition %d shard %s", ErrRequestStateUnavailable, irChReq.Partition, irChReq.Shard.String())
	}
	if si.Reference.Inherited {
		return nil, fmt.Errorf("%w: shard %s-%s", storage.ErrPendingChange, irChReq.Partition, irChReq.Shard)
	}
	if !si.Reference.Known() {
		return nil, fmt.Errorf("%w: shard %d %s has no certified record yet", ErrRequestStateUnavailable, irChReq.Partition, irChReq.Shard.String())
	}
	// should never happen, somehow the root node round must have been reset
	if rootRound < si.Reference.Round {
		return nil, fmt.Errorf("current round %v is in the past, the reference round is %v", rootRound, si.Reference.Round)
	}
	// Everything is verified again as if received from the partition node, since we cannot trust the leader is honest.
	inputRecord, err := irChReq.VerifyAgainst(si, si.IR, si.Reference.Round, rootRound, roundsOfT2(si, x.params.BlockRate))
	if err != nil {
		return nil, fmt.Errorf("certification request verification failed: %w", err)
	}
	return inputRecord, nil
}

func NewT2TimeoutGenerator(c *Parameters) (*PartitionTimeoutGenerator, error) {
	if c == nil {
		return nil, errors.New("consensus params is nil")
	}
	return &PartitionTimeoutGenerator{blockRate: c.BlockRate, profile: c.NetworkProfileVersion}, nil
}

// GetT2Timeouts returns the shards of parents which have timed out for the block of the "currentRound". A shard whose configuration switches
// in the proposed block is left out (the executor refuses a block that has a request for it), and so is one with a change that is not shown
// committed yet or without a certified record: a new shard gets its first certificate once the block that activates it commits.
func (x *PartitionTimeoutGenerator) GetT2Timeouts(currentRound uint64, parents *storage.RequestParents, skip ...storage.ShardSet) ([]*storage.ShardInfo, error) {
	var errs []error
	var timedOut []*storage.ShardInfo
	for _, si := range x.candidates(parents, skip) {
		if currentRound < si.Reference.Round {
			errs = append(errs, fmt.Errorf("round %d is before the reference round %d of %s-%s", currentRound, si.Reference.Round, si.PartitionID, si.ShardID))
			continue
		}
		t2, _ := si.T2()
		if currentRound-si.Reference.Round >= roundsOfT2(si, x.blockRate) && si.Reference.T2TimeElapsed(parents.ParentTime(), t2) {
			timedOut = append(timedOut, si)
		}
	}
	return timedOut, errors.Join(errs...)
}

// candidates are the shards that can time out at all, in canonical order.
func (x *PartitionTimeoutGenerator) candidates(parents *storage.RequestParents, skip []storage.ShardSet) []*storage.ShardInfo {
	if parents == nil {
		return nil
	}
	return slices.DeleteFunc(parents.Shards(), func(si *storage.ShardInfo) bool {
		return x.profile == storage.ProfileHandoff && si.PartitionID == drctypes.ControlPartition || skipped(skip, si.PartitionID, si.ShardID) ||
			si.Reference.Inherited || !si.Reference.Known()
	})
}

// roundsOfT2 is the round half of T2 for a shard state or a request view. Both have the timing record of the parent of the block being judged. Without
// a record the rounds are those of the genesis, half of blockRate.
func roundsOfT2(shard interface {
	T2() (timeout, rootRound time.Duration)
}, blockRate time.Duration) uint64 {
	t2, rootRound := shard.T2()
	if rootRound == 0 {
		rootRound = blockRate / 2
	}
	return t2TimeoutToRootRounds(t2, rootRound)
}

func t2TimeoutToRootRounds(t2Timeout time.Duration, blockRate time.Duration) uint64 {
	return uint64(t2Timeout/blockRate) + 1 /* #nosec G115 its unlikely that t2Timeout/blockRate exceeds uint64 max value */
}

// GetT2TimeoutsView is GetT2Timeouts with T2 and the reference taken from the view resolved for each shard (purpose timeout), so all shards
// of one proposal are judged under one snapshot. Both round age and certified time must suffice. Weights and the
// assignment never enter. A shard whose view cannot be resolved is reported in the returned error and never timed out from other state; the
// rest are still returned.
func (x *PartitionTimeoutGenerator) GetT2TimeoutsView(currentRound uint64, parents *storage.RequestParents, res ViewResolver, skip ...storage.ShardSet) ([]*storage.ShardInfo, error) {
	var errs []error
	var timedOut []*storage.ShardInfo
	for _, si := range x.candidates(parents, skip) {
		view, err := res.ResolveView(si.PartitionID, si.ShardID, currentRound, storage.PurposeTimeout)
		if err != nil {
			errs = append(errs, fmt.Errorf("resolving the view of %s-%s for round %d: %w", si.PartitionID, si.ShardID, currentRound, err))
			continue
		}
		if view.HasPendingChange() {
			continue
		}
		last := view.Reference().Round
		if currentRound < last {
			errs = append(errs, fmt.Errorf("round %d is before the reference round %d of %s-%s: %w", currentRound, last, si.PartitionID, si.ShardID, storage.ErrStaleRequestContext))
			continue
		}
		if currentRound-last >= roundsOfT2(view, x.blockRate) &&
			view.Reference().T2TimeElapsed(parents.ParentTime(), view.T2Timeout()) {
			timedOut = append(timedOut, si)
		}
	}
	return timedOut, errors.Join(errs...)
}

// skipped reports whether the shard is in any of the sets.
func skipped(sets []storage.ShardSet, partition types.PartitionID, shard types.ShardID) bool {
	key := types.PartitionShardID{PartitionID: partition, ShardID: shard.Key()}
	for _, set := range sets {
		if _, ok := set[key]; ok {
			return true
		}
	}
	return false
}
