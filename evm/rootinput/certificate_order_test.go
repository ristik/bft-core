package rootinput

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
)

func TestCheckEpochCertificatesOrdersEpochBeforeRound(t *testing.T) {
	previous := &types.UnicityCertificate{InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1, Hash: []byte{1}, BlockHash: []byte{0xb1}},
		UnicitySeal: &types.UnicitySeal{Epoch: 1, RootChainRoundNumber: 100}}
	next := &types.UnicityCertificate{InputRecord: &types.InputRecord{Version: 1, RoundNumber: 2, PreviousHash: []byte{1}, Hash: []byte{2}, BlockHash: []byte{0xb2}},
		UnicitySeal: &types.UnicitySeal{Epoch: 2, RootChainRoundNumber: 1}}
	require.NoError(t, CheckEpochCertificates(previous, next))
	require.NoError(t, CheckEpochCertificates(previous, previous), "an identical certificate is non-equivocating")
	sameEpoch := *next
	sameSeal := *next.UnicitySeal
	sameSeal.Epoch, sameSeal.RootChainRoundNumber = 1, 101
	sameEpoch.UnicitySeal = &sameSeal
	require.NoError(t, CheckEpochCertificates(previous, &sameEpoch), "same-epoch root rounds can advance")
	sameSeal.RootChainRoundNumber = 99
	require.Error(t, CheckEpochCertificates(previous, &sameEpoch), "same-epoch root rounds cannot regress")
	require.Error(t, CheckEpochCertificates(next, previous), "an older root epoch cannot follow a newer one")
	next.UnicitySeal.Epoch = 3
	require.Error(t, CheckEpochCertificates(previous, next), "skipped trust epoch requires its own handoff")
	next.UnicitySeal.Epoch = 2
	next.InputRecord.PreviousHash = []byte{9}
	require.Error(t, CheckEpochCertificates(previous, next), "epoch reset cannot bypass state continuity")
}

// A certificate that was not validated yet may lack its input record: it is refused, in the same epoch and across a handoff.
func TestCheckEpochCertificatesRequiresInputRecords(t *testing.T) {
	complete := &types.UnicityCertificate{InputRecord: &types.InputRecord{Version: 1, RoundNumber: 1, Hash: []byte{1}, BlockHash: []byte{0xb1}},
		UnicitySeal: &types.UnicitySeal{Epoch: 1, RootChainRoundNumber: 100}}
	for _, epoch := range []uint64{1, 2} {
		bare := &types.UnicityCertificate{UnicitySeal: &types.UnicitySeal{Epoch: epoch, RootChainRoundNumber: 100}}
		require.Error(t, CheckEpochCertificates(complete, bare), "epoch %d", epoch)
	}
	bare := &types.UnicityCertificate{UnicitySeal: &types.UnicitySeal{Epoch: 1, RootChainRoundNumber: 100}}
	require.Error(t, CheckEpochCertificates(bare, complete))
	require.Error(t, CheckEpochCertificates(bare, bare))
}
