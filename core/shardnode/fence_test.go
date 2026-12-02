package shardnode

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/rules"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/fence"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/handoff/delivery"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/evm/registry/schema"
	"github.com/unicitynetwork/bft-core/internal/testutils/handoffbundle"
)

// The fence decides from the authenticated schedule of the checkpoint the bundle carries (empty in the fixture), at the epoch installed.
func TestHandoffInstallFence(t *testing.T) {
	ctx := context.Background()
	fx := handoffbundle.New(t)
	bundle := handoffdelivery.Bundle{Proof: fx.Proof, Body: fx.Body, Snapshot: fx.Snapshot}
	var seen []uint64
	install := func(f func(uint64, []rules.Activation) error) (*HistoricalTrustBaseStore, error) {
		s, err := NewHistoricalTrustBaseStore(ctx, memorydb.New(), fx.Old, [32]byte{2}, true, WithFence(f))
		require.NoError(t, err)
		_, err = s.InstallHandoff(ctx, bundle, fx.Partition, fx.Shard, fx.ConfHash)
		return s, err
	}
	epoch := bundle.Body.Epoch

	_, err := install(func(e uint64, sched []rules.Activation) error {
		seen = append(seen, e)
		require.Empty(t, sched)
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []uint64{epoch}, seen)
	_, err = install(nil)
	require.NoError(t, err, "no fence")

	// the real gate over that (empty) checkpoint schedule passes without an endpoint
	gate := vrrules.NewGate(vrrules.StaticSource{Err: errors.New("no endpoint is needed")}, vrrules.Set{}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, err = install(gate.CheckCheckpoint)
	require.NoError(t, err)

	refuse := &vrrules.UpgradeRequired{RootEpoch: epoch}
	s, err := install(func(uint64, []rules.Activation) error { return refuse })
	require.ErrorIs(t, err, vrrules.ErrUpgradeRequired)
	_, getErr := s.GetByEpoch(ctx, epoch)
	require.Error(t, getErr, "nothing of the epoch was appended")
}

// bft-core#1398 (astra r2, P1): a full root schedule (the genesis entry and VR's 64 governance entries, here a history of postponements of
// one rule) is a valid authenticated checkpoint. The shard's trust history installs it through the real gate, and retrying the same
// certified checkpoint gives the same result; a rule this node lacks that is due still refuses it.
func TestHandoffInstallsACheckpointAtScheduleCapacity(t *testing.T) {
	ctx := context.Background()
	expiry := vrschema.RuleID(vrrules.FreezeCommitExpiryRule)
	postponed := vrschema.RuleID("postponed")
	sched := []rules.Activation{{RuleID: expiry, ReleaseDigest: vrword.Word{0xcd}, RootEpoch: 1, State: rules.ActLatched}}
	for i := uint64(1); i <= rules.MaxActivations; i++ {
		state := uint8(rules.ActSuperseded)
		if i == rules.MaxActivations {
			state = rules.ActActive
		}
		sched = append(sched, rules.Activation{RuleID: postponed, RootEpoch: 2 + i, State: state, ChangeID: i})
	}
	vr := rootregistry.GenesisRootState(1, 4)
	vr.Schedule = sched
	raw, err := vr.Encode()
	require.NoError(t, err)
	fx := handoffbundle.NewWithVR(t, raw)
	bundle := handoffdelivery.Bundle{Proof: fx.Proof, Body: fx.Body, Snapshot: fx.Snapshot}
	install := func(rules vrrules.Set) error {
		gate := vrrules.NewGate(vrrules.StaticSource{Err: errors.New("no endpoint is needed")}, rules, slog.New(slog.NewTextHandler(io.Discard, nil)))
		s, err := NewHistoricalTrustBaseStore(ctx, memorydb.New(), fx.Old, [32]byte{2}, true, WithFence(gate.CheckCheckpoint))
		require.NoError(t, err)
		if _, err = s.InstallHandoff(ctx, bundle, fx.Partition, fx.Shard, fx.ConfHash); err != nil {
			return err
		}
		_, err = s.GetByEpoch(ctx, bundle.Body.Epoch)
		return err
	}
	for range 2 {
		require.NoError(t, install(vrrules.Set{expiry: vrrules.FreezeCommitExpiryRule, postponed: "postponed"}), "a full schedule installs")
	}
	require.ErrorIs(t, install(vrrules.Set{postponed: "postponed"}), vrrules.ErrUpgradeRequired, "the latched genesis rule is due")
}
