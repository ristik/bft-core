package consensus

import (
	"crypto"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	abtypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	testpartition "github.com/unicitynetwork/bft-core/core/rootchain/partitions/testutils"
	"github.com/unicitynetwork/bft-core/core/rootchain/testutils"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	"github.com/unicitynetwork/bft-go-base/types"
)

type (
	MockState struct {
		shardInfo func(partition types.PartitionID, shard types.ShardID) *storage.ShardInfo
	}
)

var irSysID1 = &types.InputRecord{
	Version:         1,
	PreviousHash:    []byte{1, 1, 1},
	Hash:            []byte{2, 2, 2},
	BlockHash:       []byte{3, 3, 3},
	SummaryValue:    []byte{4, 4, 4},
	RoundNumber:     1,
	SumOfEarnedFees: 0,
}

func TestHandoffProfileSkipsControlPartitionTimeout(t *testing.T) {
	generator, err := NewT2TimeoutGenerator(&Parameters{NetworkProfileVersion: storage.ProfileHandoff, BlockRate: time.Second})
	require.NoError(t, err)
	timedOut, err := generator.GetT2Timeouts(100, storage.NewRequestParents([]byte{1}, 6, &storage.ShardInfo{
		PartitionID: abtypes.ControlPartition, T2Timeout: time.Second, Reference: abtypes.ShardReference{Round: 1, Time: 1}}))
	require.NoError(t, err)
	require.Empty(t, timedOut)
}

func TestProfile2VerifierRefusesControlPartition(t *testing.T) {
	verifier := &IRChangeReqVerifier{params: &Parameters{NetworkProfileVersion: storage.ProfileHandoff}, state: &MockState{
		shardInfo: func(types.PartitionID, types.ShardID) *storage.ShardInfo {
			t.Fatal("reserved partition reached shard state")
			return nil
		},
	}}
	_, err := verifier.VerifyIRChangeReq(3, nil, &abtypes.IRChangeReq{Partition: abtypes.ControlPartition})
	require.ErrorIs(t, err, abtypes.ErrControlPartition)
}

func (s *MockState) ShardInfo(partition types.PartitionID, shard types.ShardID) *storage.ShardInfo {
	return s.shardInfo(partition, shard)
}

func TestIRChangeReqVerifier_VerifyIRChangeReq(t *testing.T) {
	tn := testutils.NewTestNode(t)
	signer := tn.Signer

	shardConf := &types.PartitionDescriptionRecord{
		Version:         1,
		NetworkID:       5,
		PartitionID:     partitionID1,
		ShardID:         types.ShardID{},
		PartitionTypeID: 1,
		TypeIDLen:       8,
		UnitIDLen:       256,
		T2Timeout:       2000 * time.Millisecond,
		Validators:      []*types.NodeInfo{tn.NodeInfo(t)},
		Epoch:           0,
		EpochStart:      1,
	}
	orchestration := testpartition.NewOrchestration(t, logger.New(t))
	require.NoError(t, orchestration.AddShardConfig(shardConf))

	// the shard was certified in root round 2; ref, when given, is its reference instead
	parent := func(ref ...abtypes.ShardReference) *storage.ShardInfo {
		si, err := storage.NewShardInfo(shardConf, crypto.SHA256)
		require.NoError(t, err)
		si.IR, si.TR.Round, si.RootHash = &types.InputRecord{Version: 1, RoundNumber: 1, Hash: irSysID1.Hash}, 2, irSysID1.Hash
		si.Reference = abtypes.ShardReference{Round: 2, Time: 1}
		if len(ref) > 0 {
			si.Reference = ref[0]
		}
		return si
	}
	state := &MockState{shardInfo: func(partitionID types.PartitionID, shard types.ShardID) *storage.ShardInfo {
		if partitionID != shardConf.PartitionID {
			return nil
		}
		return parent()
	}}

	t.Run("ir change request nil", func(t *testing.T) {
		ver := &IRChangeReqVerifier{
			params: &Parameters{BlockRate: 500 * time.Millisecond},
			state:  state,
		}
		data, err := ver.VerifyIRChangeReq(2, parent(), nil)
		require.Nil(t, data)
		require.EqualError(t, err, "IR change request is nil")
	})

	t.Run("shard without a certified record yet", func(t *testing.T) {
		ver := &IRChangeReqVerifier{params: &Parameters{BlockRate: 500 * time.Millisecond}, state: state}
		data, err := ver.VerifyIRChangeReq(2, parent(abtypes.ShardReference{}), &abtypes.IRChangeReq{Partition: partitionID1, CertReason: abtypes.T2Timeout})
		require.Nil(t, data)
		require.ErrorIs(t, err, ErrRequestStateUnavailable)
		require.ErrorContains(t, err, "no certified record yet")
	})

	t.Run("error change in progress", func(t *testing.T) {
		ver := &IRChangeReqVerifier{
			params: &Parameters{BlockRate: 500 * time.Millisecond},
			state:  state,
		}
		newIR := &types.InputRecord{
			Version:         1,
			PreviousHash:    irSysID1.Hash,
			Hash:            []byte{3, 3, 3},
			BlockHash:       []byte{4, 4, 4},
			SummaryValue:    []byte{5, 5, 5},
			RoundNumber:     2,
			SumOfEarnedFees: 1,
			Timestamp:       1,
		}
		request := &certification.BlockCertificationRequest{
			PartitionID: partitionID1,
			NodeID:      tn.PeerConf.ID.String(),
			InputRecord: newIR,
		}
		require.NoError(t, request.Sign(signer))
		irChReq := &abtypes.IRChangeReq{
			Partition:  partitionID1,
			CertReason: abtypes.Quorum,
			Requests:   []*certification.BlockCertificationRequest{request},
		}
		data, err := ver.VerifyIRChangeReq(4, parent(abtypes.ShardReference{Round: 2, Time: 1, Inherited: true}), irChReq)
		require.Nil(t, data)
		require.ErrorIs(t, err, storage.ErrPendingChange)
		// so is a timeout of the shard, however long it is due
		_, err = ver.VerifyIRChangeReq(1000, parent(abtypes.ShardReference{Round: 2, Time: 1, Inherited: true}), &abtypes.IRChangeReq{Partition: partitionID1, CertReason: abtypes.T2Timeout})
		require.ErrorIs(t, err, storage.ErrPendingChange)
	})

	t.Run("invalid partition ID", func(t *testing.T) {
		ver := &IRChangeReqVerifier{
			params: &Parameters{BlockRate: 500 * time.Millisecond},
			state:  state,
		}
		newIR := &types.InputRecord{
			Version:         1,
			PreviousHash:    irSysID1.Hash,
			Hash:            []byte{3, 3, 3},
			BlockHash:       []byte{4, 4, 4},
			SummaryValue:    []byte{5, 5, 5},
			RoundNumber:     2,
			SumOfEarnedFees: 1,
			Timestamp:       1,
		}
		request := &certification.BlockCertificationRequest{
			PartitionID: partitionID2,
			NodeID:      tn.PeerConf.ID.String(),
			InputRecord: newIR,
		}
		require.NoError(t, request.Sign(signer))
		irChReq := &abtypes.IRChangeReq{
			Partition:  partitionID2,
			CertReason: abtypes.Quorum,
			Requests:   []*certification.BlockCertificationRequest{request},
		}
		data, err := ver.VerifyRequest(2, irChReq)
		require.Nil(t, data)
		require.ErrorIs(t, err, ErrRequestStateUnavailable)
		require.ErrorContains(t, err, "missing shard info for partition 2 shard ")
	})

	t.Run("invalid root round, the reference round is bigger", func(t *testing.T) {
		ver := &IRChangeReqVerifier{
			params: &Parameters{BlockRate: 500 * time.Millisecond, HashAlgorithm: crypto.SHA256},
			state:  state,
		}
		newIR := &types.InputRecord{
			Version:         1,
			PreviousHash:    irSysID1.Hash,
			Hash:            []byte{3, 3, 3},
			BlockHash:       []byte{4, 4, 4},
			SummaryValue:    []byte{5, 5, 5},
			RoundNumber:     2,
			SumOfEarnedFees: 1,
			Timestamp:       1,
		}
		request := &certification.BlockCertificationRequest{
			PartitionID: partitionID1,
			NodeID:      tn.PeerConf.ID.String(),
			InputRecord: newIR,
		}
		require.NoError(t, request.Sign(signer))
		irChReq := &abtypes.IRChangeReq{
			Partition:  partitionID1,
			CertReason: abtypes.Quorum,
			Requests:   []*certification.BlockCertificationRequest{request},
		}
		data, err := ver.VerifyIRChangeReq(1, parent(), irChReq)
		require.Nil(t, data)
		require.EqualError(t, err, "current round 1 is in the past, the reference round is 2")
	})

	t.Run("ok", func(t *testing.T) {
		ver := &IRChangeReqVerifier{
			params: &Parameters{BlockRate: 500 * time.Millisecond, HashAlgorithm: crypto.SHA256},
			state:  state,
		}
		newIR := &types.InputRecord{
			Version:         1,
			PreviousHash:    irSysID1.Hash,
			Hash:            []byte{3, 3, 3},
			BlockHash:       []byte{4, 4, 4},
			SummaryValue:    []byte{5, 5, 5},
			RoundNumber:     2,
			SumOfEarnedFees: 1,
			Timestamp:       1,
		}
		request := &certification.BlockCertificationRequest{
			PartitionID: partitionID1,
			NodeID:      tn.PeerConf.ID.String(),
			InputRecord: newIR,
		}
		require.NoError(t, request.Sign(signer))
		irChReq := &abtypes.IRChangeReq{
			Partition:  partitionID1,
			CertReason: abtypes.Quorum,
			Requests:   []*certification.BlockCertificationRequest{request},
		}
		ir, err := ver.VerifyIRChangeReq(4, parent(), irChReq)
		require.NoError(t, err)
		require.Equal(t, newIR, ir)
		ir, err = ver.VerifyRequest(4, irChReq)
		require.NoError(t, err, "collecting judges on the committed state")
		require.Equal(t, newIR, ir)
	})
}

func TestNewIRChangeReqVerifier(t *testing.T) {
	t.Run("state monitor is nil", func(t *testing.T) {
		ver, err := NewIRChangeReqVerifier(&Parameters{}, nil)
		require.EqualError(t, err, "state monitor is nil")
		require.Nil(t, ver)
	})

	t.Run("params is nil", func(t *testing.T) {
		ver, err := NewIRChangeReqVerifier(nil, &MockState{})
		require.EqualError(t, err, "consensus params is nil")
		require.Nil(t, ver)
	})

	t.Run("ok", func(t *testing.T) {
		ver, err := NewIRChangeReqVerifier(&Parameters{}, &MockState{})
		require.NoError(t, err)
		require.NotNil(t, ver)
	})
}

func TestNewT2TimeoutGenerator(t *testing.T) {
	tmoGen, err := NewT2TimeoutGenerator(nil)
	require.EqualError(t, err, "consensus params is nil")
	require.Nil(t, tmoGen)

	tmoGen, err = NewT2TimeoutGenerator(&Parameters{})
	require.NoError(t, err)
	require.NotNil(t, tmoGen)
}

func TestPartitionTimeoutGenerator_GetT2Timeouts(t *testing.T) {
	parents := func(ref abtypes.ShardReference) *storage.RequestParents {
		return storage.NewRequestParents([]byte{1}, 6, &storage.ShardInfo{PartitionID: partitionID1, T2Timeout: 2500 * time.Millisecond, Reference: ref})
	}
	certified := parents(abtypes.ShardReference{Round: 1, Time: 3})
	tmoGen := &PartitionTimeoutGenerator{blockRate: 500 * time.Millisecond}

	// Enough time, but the round threshold is eleven.
	tmos, err := tmoGen.GetT2Timeouts(11, certified)
	require.NoError(t, err)
	require.Empty(t, tmos)
	// Even a long run of skipped rounds cannot replace the last second.
	tmos, err = tmoGen.GetT2Timeouts(1000, parents(abtypes.ShardReference{Round: 1, Time: 4}))
	require.NoError(t, err)
	require.Empty(t, tmos)
	// First round with enough of both.
	tmos, err = tmoGen.GetT2Timeouts(12, certified)
	require.NoError(t, err)
	require.Len(t, tmos, 1)
	require.Equal(t, partitionID1, tmos[0].PartitionID)
	// a shard to be skipped, with a pending change, or never certified gets none
	for name, tc := range map[string]struct {
		parents *storage.RequestParents
		skip    []storage.ShardSet
	}{
		"skipped":         {certified, []storage.ShardSet{{types.PartitionShardID{PartitionID: partitionID1, ShardID: types.ShardID{}.Key()}: {}}}},
		"pending":         {parents(abtypes.ShardReference{Round: 1, Time: 1, Inherited: true}), nil},
		"never certified": {parents(abtypes.ShardReference{}), nil},
		"no parent":       {nil, nil},
	} {
		tmos, err = tmoGen.GetT2Timeouts(12, tc.parents, tc.skip...)
		require.NoError(t, err, name)
		require.Empty(t, tmos, name)
	}
	// a round before the reference is an error, never a timeout
	tmos, err = tmoGen.GetT2Timeouts(12, parents(abtypes.ShardReference{Round: 13, Time: 1}))
	require.ErrorContains(t, err, "before the reference round 13")
	require.Empty(t, tmos)
}

func TestPartitionTimeoutGenerator_IndependentShardT2(t *testing.T) {
	shortID, longID := types.PartitionID(31), types.PartitionID(32)
	ref := abtypes.ShardReference{Round: 1, Time: 1}
	parents := storage.NewRequestParents([]byte{1}, 6,
		&storage.ShardInfo{PartitionID: longID, T2Timeout: 5 * time.Second, Reference: ref},
		&storage.ShardInfo{PartitionID: shortID, T2Timeout: time.Second, Reference: ref})
	generator := &PartitionTimeoutGenerator{blockRate: time.Second}
	// Root rounds are spaced at blockRate/2. At round 5 only the one second
	// shard has reached its own T2; the five second shard remains live.
	timedOut, err := generator.GetT2Timeouts(5, parents)
	require.NoError(t, err)
	require.Len(t, timedOut, 1)
	require.Equal(t, shortID, timedOut[0].PartitionID)
	timedOut, err = generator.GetT2Timeouts(13, parents)
	require.NoError(t, err)
	require.Len(t, timedOut, 2)
	require.Equal(t, shortID, timedOut[0].PartitionID)
	require.Equal(t, longID, timedOut[1].PartitionID)
}
