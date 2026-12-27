package consensus

import (
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

type mockIRVerifier struct{}

func NewAlwaysTrueIRReqVerifier() *mockIRVerifier {
	return &mockIRVerifier{}
}

func (x *mockIRVerifier) VerifyRequest(_ uint64, irChReq *drctypes.IRChangeReq) (*types.InputRecord, error) {
	return irChReq.Requests[0].InputRecord, nil
}

const partitionID1 types.PartitionID = 1
const partitionID2 types.PartitionID = 2

var inputRecord1 = &types.InputRecord{
	Version:         1,
	PreviousHash:    []byte{1, 1, 1},
	Hash:            []byte{2, 2, 2},
	BlockHash:       []byte{3, 3, 3},
	SummaryValue:    []byte{4, 4, 4},
	RoundNumber:     5,
	SumOfEarnedFees: 6,
}
var inputRecord2 = &types.InputRecord{
	Version:         1,
	PreviousHash:    []byte{1, 1, 1},
	Hash:            []byte{5, 5, 5},
	BlockHash:       []byte{3, 3, 3},
	SummaryValue:    []byte{4, 4, 4},
	RoundNumber:     5,
	SumOfEarnedFees: 6,
}

func TestIrReqBuffer_AddNil(t *testing.T) {
	reqBuffer := NewIrReqBuffer(logger.New(t))
	ver := NewAlwaysTrueIRReqVerifier()
	require.ErrorContains(t, reqBuffer.Add(3, nil, ver), "ir change request is nil")
}

func TestProfile2BufferRefusesControlPartition(t *testing.T) {
	buffer := NewIrReqBuffer(logger.New(t), storage.ProfileHandoff)
	req := &drctypes.IRChangeReq{Partition: drctypes.ControlPartition, CertReason: drctypes.Quorum,
		Requests: []*certification.BlockCertificationRequest{{InputRecord: inputRecord1}}}
	require.ErrorIs(t, buffer.Add(3, req, NewAlwaysTrueIRReqVerifier()), drctypes.ErrControlPartition)
	require.False(t, buffer.IsChangeInBuffer(drctypes.ControlPartition, types.ShardID{}))
}

func TestIrReqBuffer_Add(t *testing.T) {
	reqBuffer := NewIrReqBuffer(logger.New(t))
	ver := NewAlwaysTrueIRReqVerifier()
	// add a request that reached consensus
	req1 := &certification.BlockCertificationRequest{
		PartitionID: partitionID1,
		NodeID:      "1",
		InputRecord: inputRecord1,
	}
	IrChReqMsg := &drctypes.IRChangeReq{
		Partition:  partitionID1,
		CertReason: drctypes.Quorum,
		Requests:   []*certification.BlockCertificationRequest{req1},
	}
	// no requests, generate payload
	payload := reqBuffer.GeneratePayload(nil, eligible)
	require.Empty(t, payload.Requests)
	require.False(t, reqBuffer.IsChangeInBuffer(partitionID1, types.ShardID{}))
	// add request
	require.NoError(t, reqBuffer.Add(3, IrChReqMsg, ver))
	// sysID1 change is in buffer
	require.True(t, reqBuffer.IsChangeInBuffer(partitionID1, types.ShardID{}))
	// try to add the same again, considered duplicate no error
	require.NoError(t, reqBuffer.Add(3, IrChReqMsg, ver))
	// change reason and try to add, must be rejected as equivocating, we already have a valid request
	IrChReqMsg.CertReason = drctypes.T2Timeout
	require.ErrorContains(t, reqBuffer.Add(3, IrChReqMsg, ver),
		"invalid ir change request, timeout can only be proposed by leader issuing a new block")
	// change IR and try to add, must be rejected as equivocating, we already have a valid request
	IrChReqMsg.CertReason = drctypes.Quorum
	IrChReqMsg.Requests[0].InputRecord = inputRecord2
	require.ErrorContains(t, reqBuffer.Add(3, IrChReqMsg, ver),
		"equivocating request for partition 00000001")
	// try to change reason
	IrChReqMsg.CertReason = drctypes.QuorumNotPossible
	IrChReqMsg.Requests[0].InputRecord = inputRecord1
	require.ErrorContains(t, reqBuffer.Add(3, IrChReqMsg, ver),
		"equivocating request for partition 00000001, reason has changed")
	// Generate proposal payload, one request in buffer
	payload = reqBuffer.GeneratePayload(nil, eligible)
	require.Len(t, payload.Requests, 1)
	// generate payload again, but now it is empty
	payloadNowEmpty := reqBuffer.GeneratePayload(nil, eligible)
	require.Empty(t, payloadNowEmpty.Requests)
	require.False(t, reqBuffer.IsChangeInBuffer(partitionID1, types.ShardID{}))
	// finally verify that we got the original message back
	require.Equal(t, IrChReqMsg, payload.Requests[0])
}

func TestIrReqBuffer_TimeoutReq(t *testing.T) {
	reqBuffer := NewIrReqBuffer(logger.New(t))
	timeouts := []*storage.ShardInfo{shardOf(partitionID1), shardOf(partitionID2)}

	payload := reqBuffer.GeneratePayload(timeouts, eligible)
	require.Len(t, payload.Requests, 2)
	// if both then prefer to make progress over timeout
	require.Equal(t, partitionID1, payload.Requests[0].Partition)
	require.Equal(t, drctypes.T2Timeout, payload.Requests[0].CertReason)
	require.Empty(t, payload.Requests[0].Requests)
	require.Equal(t, partitionID2, payload.Requests[1].Partition)
	require.Equal(t, drctypes.T2Timeout, payload.Requests[1].CertReason)
	require.Empty(t, payload.Requests[1].Requests)
}

func TestIrReqBuffer_TimeoutAndNewReq(t *testing.T) {
	reqBuffer := NewIrReqBuffer(logger.New(t))
	ver := NewAlwaysTrueIRReqVerifier()
	// add a request that reached consensus
	req1 := &certification.BlockCertificationRequest{
		PartitionID: partitionID1,
		NodeID:      "1",
		InputRecord: inputRecord1,
	}
	IrChReqMsg := &drctypes.IRChangeReq{
		Partition:  partitionID1,
		CertReason: drctypes.Quorum,
		Requests:   []*certification.BlockCertificationRequest{req1},
	}
	timeouts := []*storage.ShardInfo{shardOf(partitionID1)}
	require.NoError(t, reqBuffer.Add(3, IrChReqMsg, ver))
	payload := reqBuffer.GeneratePayload(timeouts, eligible)
	require.Len(t, payload.Requests, 1)
	// if both then prefer to make progress over timeout
	require.Equal(t, drctypes.Quorum, payload.Requests[0].CertReason)
}

func TestIrReqBuffer_TimeoutAndReqButAChangeIsPending(t *testing.T) {
	reqBuffer := NewIrReqBuffer(logger.New(t))
	ver := NewAlwaysTrueIRReqVerifier()
	// add a request that reached consensus
	req1 := &certification.BlockCertificationRequest{
		PartitionID: partitionID1,
		NodeID:      "1",
		InputRecord: inputRecord1,
	}
	IrChReqMsg := &drctypes.IRChangeReq{
		Partition:  partitionID1,
		CertReason: drctypes.Quorum,
		Requests:   []*certification.BlockCertificationRequest{req1},
	}

	// the timeout generator leaves a pending shard out already; the buffered request is refused on the parent
	require.NoError(t, reqBuffer.Add(3, IrChReqMsg, ver))
	payload := reqBuffer.GeneratePayload(nil, func(req *drctypes.IRChangeReq) error {
		require.Same(t, IrChReqMsg, req)
		return storage.ErrPendingChange
	})
	require.Empty(t, payload.Requests)
	require.False(t, reqBuffer.IsChangeInBuffer(partitionID1, types.ShardID{}), "it is sent again once the change is certified")

	// any other refusal drops the request too, and it does not hold back the shard's timeout
	require.NoError(t, reqBuffer.Add(3, IrChReqMsg, ver))
	payload = reqBuffer.GeneratePayload([]*storage.ShardInfo{shardOf(partitionID1)}, func(*drctypes.IRChangeReq) error { return drctypes.ErrInvalidRequest })
	require.Len(t, payload.Requests, 1)
	require.Equal(t, drctypes.T2Timeout, payload.Requests[0].CertReason)
}

func shardOf(partitionID types.PartitionID) *storage.ShardInfo {
	return &storage.ShardInfo{PartitionID: partitionID}
}

// eligible is a parent on which every request holds.
func eligible(*drctypes.IRChangeReq) error { return nil }

// A shard whose configuration switches in the proposed block gets no request in it: the buffered request is discarded before any view
// is resolved (a view of the switching shard is never asked for), and the other shard's request is proposed as before.
func TestIrReqBuffer_DropExcludesSwitchingShardsBeforeViewResolution(t *testing.T) {
	buffer := NewIrReqBuffer(logger.New(t))
	ver := NewAlwaysTrueIRReqVerifier()
	for _, id := range []types.PartitionID{partitionID1, partitionID2} {
		require.NoError(t, buffer.Add(3, &drctypes.IRChangeReq{Partition: id, CertReason: drctypes.Quorum,
			Requests: []*certification.BlockCertificationRequest{{PartitionID: id, NodeID: "1", InputRecord: inputRecord1}}}, ver))
	}
	switching := storage.ShardSet{types.PartitionShardID{PartitionID: partitionID1, ShardID: types.ShardID{}.Key()}: {}}
	buffer.Drop(switching)
	require.False(t, buffer.IsChangeInBuffer(partitionID1, types.ShardID{}))
	require.True(t, buffer.IsChangeInBuffer(partitionID2, types.ShardID{}))
	payload := buffer.GeneratePayload(nil, eligible)
	require.Len(t, payload.Requests, 1)
	require.Equal(t, partitionID2, payload.Requests[0].Partition)
}
