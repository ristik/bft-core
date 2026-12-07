package vrschedule

import (
	"context"
	"crypto"
	"testing"

	"github.com/stretchr/testify/require"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-core/evm/registry/state"
	"github.com/unicitynetwork/bft-core/internal/testutils/vrhandofffix"
)

// The staged protocol among four roots over the real executor (VT-05b PR B): every root runs a Service over the intent derived
// from the committed block, the successors send their PoPs and readiness, the committed view's assembler assembles. View 0's assembler is
// silent, so the next HandoffView commits (after its replay floor) and view 1's assembler assembles; the first complete certificate is the
// one every root plans, and its Prepare, Freeze v5 and H execute through the real executor.

type vxBus struct {
	f        *registryExecutorFixture
	d        Derived
	services map[string]*Service
	silent   map[string]bool
}

func (b *vxBus) deliver(from string, ms []Message) {
	for _, m := range ms {
		for id, s := range b.services {
			if id == from {
				continue
			}
			_, out, _ := s.Offer(from, m)
			b.deliver(id, out)
		}
	}
}

func (b *vxBus) update(t *testing.T, at *storage.ExecutedBlock) {
	d := b.f.derive(t, at)
	state, err := rootregistry.DecodeRootState(at.ShardState.Control.VR)
	require.NoError(t, err)
	keys, _ := b.f.Incumbents()
	c := Committed{Derived: d, Derivable: true, Prepared: state.Backoff.Prepared, Incumbents: keys, K: b.f.K, Table: state.Support}
	if string(state.Backoff.Intent) == string(d.Digest[:]) {
		c.CommittedView = state.Backoff.LastView
	}
	for id, s := range b.services {
		out := s.Update(c)
		if !b.silent[id] {
			b.deliver(id, out)
		}
	}
}

// members sends every successor's PoP, and, for every assembly of a view the services hold, every successor's readiness.
func (b *vxBus) members(t *testing.T, view uint64) {
	f := b.f
	for _, proof := range f.PoPs(b.d.Intent) {
		b.deliver("member", []Message{{PoP: &proof}})
	}
	var a *vrhandoff.Assembly
	for _, s := range b.services {
		set, ok := s.Stage(b.d.Digest, view)
		if ok && len(set.Assemblies) > 0 {
			a = &set.Assemblies[len(set.Assemblies)-1]
		}
	}
	if a == nil {
		return
	}
	certificate, _, _ := f.Certificate(b.d.Intent, *a)
	for _, readiness := range certificate.Readiness {
		b.deliver("member", []Message{{Readiness: &readiness}})
	}
}

func TestVRStagedProtocolThroughTheExecutor(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	d := f.derive(t, f.parent)
	f.BC = d.Body
	_, ids := f.Incumbents()
	bus := &vxBus{f: f, d: d, services: map[string]*Service{}, silent: map[string]bool{vrhandoff.Assembler(d.Digest, ids, 0): true}}
	for _, m := range f.K {
		signer := f.ByStaking(m.StakingID).RK.Signer
		if bus.silent[m.RootNodeID] {
			signer = nil // view 0's assembler never assembles
		}
		bus.services[m.RootNodeID] = NewService(ServiceConfig{Self: m.RootNodeID, Signer: signer})
	}
	g := f.parent
	bus.update(t, g)
	bus.members(t, 0)
	for _, s := range bus.services {
		_, ok := s.Plan()
		require.False(t, ok, "view 0's assembler is silent: no certificate")
	}

	// the next view commits once its replay floor has passed (openTime(0) = 950, T(0, 0) = 10 s)
	view := rctypes.PosControl{Registry: true, Network: f.Dep.RootNetwork, ChainID: f.Dep.ChainID, Custody: f.Dep.Registry,
		OrderingEpoch: 1, OrderingRound: 11, Op: rctypes.OpHandoffView, View: &rctypes.ViewContext{IntentDigest: d.Digest, View: 1}}
	early := vrhandofffix.Child(g, 959, nil, view)
	require.ErrorIs(t, f.store.TrialExecute(early, nil), storage.ErrVRControlRefused)
	b1 := f.add(t, vrhandofffix.Child(g, 960, nil, view))
	bus.update(t, b1)
	bus.members(t, 1)
	var plan PreparePlan
	for id, s := range bus.services {
		p, ok := s.Plan()
		require.True(t, ok, "root %s holds the complete verified certificate of view 1", id)
		require.EqualValues(t, 1, p.Certificate.Assembly.Slot)
		if plan.Body.Network == 0 {
			plan = p
		}
		require.Equal(t, plan.Certificate.Assembly.Candidate, p.Certificate.Assembly.Candidate, "every root plans the same certificate")
	}

	// the leader's Prepare, Freeze v5 and H for it, judged by the real executor
	prepRaw, err := PrepareRecord(plan, b1.ShardState.Control, 12, storage.PrepareFreezeLapseRounds)
	require.NoError(t, err)
	prep := f.add(t, vrhandofffix.Child(b1, 961, [][]byte{prepRaw}))
	bus.update(t, prep)
	for _, s := range bus.services {
		_, ok := s.Plan()
		require.False(t, ok, "a committed Prepare ends planning")
		_, ok = s.Prepared()
		require.True(t, ok)
	}
	witness, _, err := vrstate.BuildOutputWitness(context.Background(), f.world, f.pins, f.R)
	require.NoError(t, err)
	freeze, err := FreezeRecord(plan, prep.ShardState.Control, 13, witness)
	require.NoError(t, err)
	fz := f.add(t, vrhandofffix.Child(prep, 962, freeze))
	require.Equal(t, "endorsed", fz.ShardState.Control.Phase)
	state, err := rootregistry.DecodeRootState(fz.ShardState.Control.VR)
	require.NoError(t, err)
	require.Equal(t, uint8(0), state.Backoff.Level, "decLevel(0, 1, 4) = 0")
	h, err := CommitRecord(plan, fz.ShardState.Control, 14, fz.ShardState.States[f.shard], crypto.SHA256)
	require.NoError(t, err)
	committed := f.add(t, vrhandofffix.Child(fz, 963, [][]byte{h}))
	require.Equal(t, "committed", committed.ShardState.Control.Phase)

	// no root's view state holds equivocation evidence on this honest run
	for _, s := range bus.services {
		require.Empty(t, s.Evidence())
	}
}
