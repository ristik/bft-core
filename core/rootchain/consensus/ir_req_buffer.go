package consensus

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

type (
	IRChangeVerifier interface {
		VerifyRequest(round uint64, irChReq *drctypes.IRChangeReq) (*types.InputRecord, error)
	}
	irChange struct {
		InputRecord *types.InputRecord
		Reason      drctypes.IRChangeReason
		Req         *drctypes.IRChangeReq
		// tags of the view-aware path (zero under legacy dispatch): the view that judged the proof, its assignment, its shard
		// round and anchor, and the digest of the proof bytes
		viewKey     []byte
		assignKey   []byte
		roundTag    string
		proofDigest []byte
	}
	IrReqBuffer struct {
		irChgReqBuffer map[types.PartitionShardID]*irChange
		log            *slog.Logger
		profile        uint64
		// choose, when set, takes the requests that wait for a later proposal out of the eligible ones and returns them. They stay in the
		// buffer, and a timeout of their shards goes into the proposal.
		choose func(eligible map[types.PartitionShardID]*irChange) (waiting map[types.PartitionShardID]*irChange)
	}

	// ViewResolver resolves, for the proposal target round and a purpose, the authenticated view of one shard from the committed
	// history and the verified parent state. A failure is an error: never a fallback to the last committed state.
	ViewResolver interface {
		// ForParent is the same resolver against the exact parent of a proposal.
		ForParent(parent ParentSource) ViewResolver
		ResolveView(partition types.PartitionID, shard types.ShardID, round uint64, purpose storage.RequestPurpose) (*storage.RequestRoundView, error)
	}

	// ViewVerifier judges a proof under a resolved view.
	ViewVerifier interface {
		VerifyIRChangeReqView(view *storage.RequestRoundView, irChReq *drctypes.IRChangeReq) (*storage.VerifiedRequest, error)
	}
)

func NewIrReqBuffer(log *slog.Logger, profile ...uint64) *IrReqBuffer {
	var version uint64
	if len(profile) != 0 {
		version = profile[0]
	}
	return &IrReqBuffer{
		irChgReqBuffer: make(map[types.PartitionShardID]*irChange),
		log:            log,
		profile:        version,
	}
}

// Add validates incoming IR change request and buffers valid requests. If for any reason the IR request is found not
// valid, reason is logged, error is returned and request is ignored.
// Whether the shard has a change in progress is not checked here as it is not known yet which block
// the next proposal extends, GeneratePayload leaves out the requests of such shards.
func (x *IrReqBuffer) Add(round uint64, irChReq *drctypes.IRChangeReq, ver IRChangeVerifier) error {
	if irChReq == nil {
		return errors.New("ir change request is nil")
	}
	if x.profile == storage.ProfileHandoff && drctypes.ReservedPartition(irChReq.Partition) {
		return drctypes.ErrControlPartition
	}
	// special case, timeout cannot be requested, it can only be added to a block by the leader
	if irChReq.CertReason == drctypes.T2Timeout {
		return errors.New("invalid ir change request, timeout can only be proposed by leader issuing a new block")
	}
	ir, err := ver.VerifyRequest(round, irChReq)
	if err != nil {
		return fmt.Errorf("ir change request verification: %w", err)
	}

	psID := types.PartitionShardID{PartitionID: irChReq.Partition, ShardID: irChReq.Shard.Key()}

	// verify and extract proposed IR, NB! in this case we set the age to 0 as
	// currently no request can be received to request timeout
	newIrChReq := &irChange{InputRecord: ir, Reason: irChReq.CertReason, Req: irChReq}
	irChangeReq, found := x.irChgReqBuffer[psID]
	if found {
		// a change of the shard can have been committed after the request was buffered (the node has not made
		// a proposal since), then the buffered request is stale and the new one replaces it
		if _, err := ver.VerifyRequest(round, irChangeReq.Req); err != nil {
			x.log.Debug("stale IR change request replaced", logger.Shard(irChReq.Partition, irChReq.Shard), logger.Error(err))
			found = false
		}
	}
	if found {
		if irChangeReq.Reason != newIrChReq.Reason {
			return fmt.Errorf("equivocating request for partition %s, reason has changed", psID.PartitionID)
		}
		if b, err := types.EqualIR(irChangeReq.InputRecord, newIrChReq.InputRecord); b || err != nil {
			if err != nil {
				return fmt.Errorf("failed to compare IRs: %w", err)
			}
			// duplicate already stored
			x.log.Debug("duplicate IR change request, ignored", logger.Shard(irChReq.Partition, irChReq.Shard))
			return nil
		}
		// At this point it is not possible to cast blame, so just return error and ignore
		return fmt.Errorf("equivocating request for partition %s-%s", irChReq.Partition, irChReq.Shard)
	}
	// Insert first valid request received and compare the others received against it
	x.irChgReqBuffer[psID] = newIrChReq
	return nil
}

// Drop discards the buffered requests of the given shards: a shard whose configuration switches in the block being proposed gets no
// request in it, and a request built on the previous configuration's technical record is stale once the transition is certified.
func (x *IrReqBuffer) Drop(shards storage.ShardSet) {
	for key := range shards {
		delete(x.irChgReqBuffer, key)
	}
}

// IsChangeInBuffer returns true if there is a request for IR change from the partition
// in the buffer
func (x *IrReqBuffer) IsChangeInBuffer(partitionID types.PartitionID, shardID types.ShardID) bool {
	psID := types.PartitionShardID{PartitionID: partitionID, ShardID: shardID.Key()}
	_, found := x.irChgReqBuffer[psID]
	return found
}

// Waiting returns the buffered requests: after a payload was generated, the ones left out of it.
func (x *IrReqBuffer) Waiting() []*drctypes.IRChangeReq {
	reqs := make([]*drctypes.IRChangeReq, 0, len(x.irChgReqBuffer))
	for _, entry := range x.irChgReqBuffer {
		reqs = append(reqs, entry.Req)
	}
	return reqs
}

// GeneratePayload generates new proposal payload from buffered IR change requests. eligible judges a request on the exact parent of the
// proposal, as every root executing it will: the state it was buffered against can have changed since. A request that is not eligible is
// dropped and does not hold back a timeout of its shard.
func (x *IrReqBuffer) GeneratePayload(timeouts []*storage.ShardInfo, eligible func(*drctypes.IRChangeReq) error) *drctypes.Payload {
	kept := make(map[types.PartitionShardID]*irChange, len(x.irChgReqBuffer))
	for psID, entry := range x.irChgReqBuffer {
		if err := eligible(entry.Req); err != nil {
			level := slog.LevelWarn
			if errors.Is(err, storage.ErrPendingChange) {
				level = slog.LevelDebug // the ingress sends the request again until its change is certified
			}
			x.log.Log(context.Background(), level, "change request left out of the proposal", logger.Shard(entry.Req.Partition, entry.Req.Shard), logger.Error(err))
			continue
		}
		kept[psID] = entry
	}
	return x.payload(timeouts, kept)
}

// payload is the timeouts of the shards without an eligible request (progress is preferred to a timeout) and the eligible requests. It
// clears the buffer, except for the requests that wait.
func (x *IrReqBuffer) payload(timeouts []*storage.ShardInfo, eligible map[types.PartitionShardID]*irChange) *drctypes.Payload {
	var waiting map[types.PartitionShardID]*irChange
	if x.choose != nil {
		waiting = x.choose(eligible)
	}
	payload := &drctypes.Payload{Requests: make([]*drctypes.IRChangeReq, 0, len(eligible)+len(timeouts))}
	for _, si := range timeouts {
		if si == nil || (x.profile == storage.ProfileHandoff && si.PartitionID == drctypes.ControlPartition) {
			continue
		}
		if _, ok := eligible[types.PartitionShardID{PartitionID: si.PartitionID, ShardID: si.ShardID.Key()}]; ok {
			x.log.Debug(fmt.Sprintf("T2 timeout request ignored, partition %s has a request in the proposal", si.PartitionID), logger.Shard(si.PartitionID, si.ShardID))
			continue
		}
		x.log.Debug(fmt.Sprintf("partition %s request T2 timeout", si.PartitionID), logger.Shard(si.PartitionID, si.ShardID))
		payload.Requests = append(payload.Requests, &drctypes.IRChangeReq{Partition: si.PartitionID, Shard: si.ShardID, CertReason: drctypes.T2Timeout})
	}
	for _, entry := range eligible {
		payload.Requests = append(payload.Requests, entry.Req)
	}
	clear(x.irChgReqBuffer)
	maps.Copy(x.irChgReqBuffer, waiting)
	return payload
}

// AddView is Add under a resolved view: the proof is verified by the view-aware verifier and the entry is tagged with the view
// key, the assignment, the shard round and anchor and the digest of an owned copy of the proof. An entry buffered under another
// assignment, round or anchor is stale: it is retired before the duplicate and equivocation comparison, so an old proof can never
// make fresh work look equivocating. Nothing changes unless the new proof verified.
var (
	// ErrTimeoutRequest is returned for a node-submitted T2 timeout request: only a leader issuing a new block proposes one.
	ErrTimeoutRequest = errors.New("invalid ir change request, timeout can only be proposed by leader issuing a new block")
	// ErrEquivocation is returned when a buffered request is contradicted, under the same view, by another reason or result.
	ErrEquivocation = errors.New("equivocating request")
)

func (x *IrReqBuffer) AddView(view *storage.RequestRoundView, irChReq *drctypes.IRChangeReq, ver ViewVerifier) error {
	if view == nil {
		return fmt.Errorf("%w: no request view", drctypes.ErrInvalidRequest)
	}
	if irChReq == nil {
		return fmt.Errorf("ir change request is nil: %w", drctypes.ErrInvalidRequest)
	}
	if x.profile == storage.ProfileHandoff && drctypes.ReservedPartition(irChReq.Partition) {
		return drctypes.ErrControlPartition
	}
	if irChReq.CertReason == drctypes.T2Timeout {
		return ErrTimeoutRequest
	}
	owned, err := cloneProof(irChReq)
	if err != nil {
		return fmt.Errorf("%w: copying the proof: %w", drctypes.ErrInvalidRequest, err)
	}
	vr, err := ver.VerifyIRChangeReqView(view, owned)
	if err != nil {
		return fmt.Errorf("ir change request verification: %w", err)
	}
	psID := types.PartitionShardID{PartitionID: owned.Partition, ShardID: owned.Shard.Key()}
	next := &irChange{InputRecord: vr.IR, Reason: owned.CertReason, Req: owned, viewKey: vr.ViewKey, assignKey: view.AssignmentKey(),
		roundTag: view.RoundTag(), proofDigest: vr.ProofDigest}
	if old, found := x.irChgReqBuffer[psID]; found {
		if old.stale(next) {
			x.log.Debug("stale IR change request retired", logger.Shard(owned.Partition, owned.Shard))
			delete(x.irChgReqBuffer, psID)
		} else {
			if old.Reason != next.Reason {
				return fmt.Errorf("%w for partition %s, reason has changed", ErrEquivocation, psID.PartitionID)
			}
			if b, err := types.EqualIR(old.InputRecord, next.InputRecord); b || err != nil {
				if err != nil {
					return fmt.Errorf("failed to compare IRs: %w", err)
				}
				x.log.Debug("duplicate IR change request, ignored", logger.Shard(owned.Partition, owned.Shard))
				return nil
			}
			return fmt.Errorf("%w for partition %s-%s", ErrEquivocation, owned.Partition, owned.Shard)
		}
	}
	x.irChgReqBuffer[psID] = next
	return nil
}

// stale reports whether the entry was judged under another assignment, shard round or anchor than other. An untagged entry
// (legacy dispatch) is never stale by this comparison.
func (c *irChange) stale(other *irChange) bool {
	return !bytes.Equal(c.assignKey, other.assignKey) || c.roundTag != other.roundTag
}

func cloneProof(req *drctypes.IRChangeReq) (*drctypes.IRChangeReq, error) {
	raw, err := types.Cbor.Marshal(req)
	if err != nil {
		return nil, err
	}
	out := new(drctypes.IRChangeReq)
	if err := types.Cbor.Unmarshal(raw, out); err != nil {
		return nil, err
	}
	return out, nil
}

// GeneratePayloadView is GeneratePayload for the proposal of the given round under views; res must resolve against the proposal's exact
// parent. Every buffered entry is verified again under its view: a proof of another assignment, shard round or anchor, one that is no longer
// eligible, or one whose shard is pending, is discarded and neither enters the payload nor suppresses a timeout. If a view cannot be
// resolved the proposal is not generated: the error is returned, the buffer is left as it was, and no timeout is dropped or old state
// substituted.
func (x *IrReqBuffer) GeneratePayloadView(round uint64, timeouts []*storage.ShardInfo, res ViewResolver, ver ViewVerifier) (*drctypes.Payload, error) {
	eligible := make(map[types.PartitionShardID]*irChange, len(x.irChgReqBuffer))
	for psID, entry := range x.irChgReqBuffer {
		view, err := res.ResolveView(entry.Req.Partition, entry.Req.Shard, round, storage.PurposeCertify)
		if errors.Is(err, ErrShardNotInParent) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("resolving the view of %s-%s for round %d: %w", entry.Req.Partition, entry.Req.Shard, round, err)
		}
		if _, err := ver.VerifyIRChangeReqView(view, entry.Req); err != nil {
			x.log.Debug("buffered IR change request is no longer eligible, discarded", logger.Shard(entry.Req.Partition, entry.Req.Shard), logger.Error(err))
			continue
		}
		eligible[psID] = entry
	}
	return x.payload(timeouts, eligible), nil
}
