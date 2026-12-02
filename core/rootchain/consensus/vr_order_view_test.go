package consensus

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/core/handoff/view"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

func localVRProposer(opening func() (storage.VROpening, bool, error)) *ConsensusManager {
	x := &ConsensusManager{log: slog.New(slog.DiscardHandler), vr: &vrProposalState{LeaderState: &handoffview.LeaderState{}, opening: opening}}
	store := &storage.BlockStore{}
	store.SetPosServices(&storage.PosServices{Registry: &storage.VRServices{}})
	x.storeRef.Store(store)
	return x
}

func TestOrderHandoffViewWith(t *testing.T) {
	intent := [32]byte{0x71}
	now := time.Now()
	o := opening(intent, 1, 30, 20, true)
	x := localVRProposer(func() (storage.VROpening, bool, error) { return o, true, nil })
	x.residence = &vrResidence{base: now, clock: func() time.Time { return now }}
	trialErr := error(nil)
	trials := 0
	trial := func(*rctypes.BlockData) error { trials++; return trialErr }
	block := func() *rctypes.BlockData {
		return &rctypes.BlockData{Epoch: 1, Round: 40, Payload: &rctypes.Payload{}}
	}
	views := func(b *rctypes.BlockData) []uint64 {
		var out []uint64
		for _, c := range b.Payload.PosControls {
			if c.Op == rctypes.OpHandoffView {
				out = append(out, c.View.View)
			}
		}
		return out
	}

	b := block()
	x.orderHandoffViewWith(context.Background(), b, trial)
	require.Empty(t, views(b), "the residence wait from the first held opening has not passed")
	require.Zero(t, trials)
	wait, ok := backoff.ViewResidenceWaitMillis(0, 1, 4)
	require.True(t, ok)
	now = now.Add(time.Duration(wait) * time.Millisecond)

	b = block()
	x.orderHandoffViewWith(context.Background(), b, trial)
	require.Equal(t, []uint64{2}, views(b), "the next view, after the trial execution admits it")

	trialErr = errors.New("not due at this parent")
	b = block()
	x.orderHandoffViewWith(context.Background(), b, trial)
	require.Empty(t, views(b), "a refused trial orders nothing")
	trialErr = nil

	b = block()
	b.Payload.PosControls = make([]rctypes.PosControl, rctypes.MaxPosControls)
	x.orderHandoffViewWith(context.Background(), b, trial)
	require.Len(t, b.Payload.PosControls, rctypes.MaxPosControls, "no room for another control")

	b = block()
	b.Payload.HandoffRecords = [][]byte{{1}}
	x.orderHandoffViewWith(context.Background(), b, trial)
	require.Empty(t, views(b), "a handoff record is ordered")

	for _, set := range []func(*storage.VROpening){
		func(o *storage.VROpening) { o.State.Backoff.Prepared = true },
		func(o *storage.VROpening) { o.State.Backoff.Settled = true },
	} {
		o = opening(intent, 1, 30, 20, true)
		set(&o)
		b = block()
		x.orderHandoffViewWith(context.Background(), b, trial)
		require.Empty(t, views(b), "a prepared or settled attempt takes no view")
	}
	o = opening(intent, 1, 30, 20, true)

	x.vr.SetPlan(true, &handoffview.PreparedPlan{Intent: intent})
	b = block()
	x.orderHandoffViewWith(context.Background(), b, trial)
	require.Empty(t, views(b), "a complete verified certificate: the Prepare comes first")
}
