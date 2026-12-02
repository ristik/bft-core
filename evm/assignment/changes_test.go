package evmassign

import (
	"bytes"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	epochtrust "github.com/unicitynetwork/bft-core/core/epoch/trust"
	assignment "github.com/unicitynetwork/bft-core/core/handoff/assignment"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-go-base/types"
)

const testControlPartition types.PartitionID = 0x7fff

// aggregatorFixture is an existing aggregator shard (partition 9, one validator, proof_type aggregator_rsmt_v1) and a
// key replacement for it.
type aggregatorFixture struct {
	current *types.PartitionDescriptionRecord
	succ    *types.PartitionDescriptionRecord
	keys    []keyed
	ctx     assignment.PoPContext
}

func newAggregatorFixture(t *testing.T) aggregatorFixture {
	t.Helper()
	old := newKey(t, "agg-old")
	current := &types.PartitionDescriptionRecord{Version: 1, NetworkID: 5, PartitionID: 9, PartitionTypeID: 9, TypeIDLen: 8, UnitIDLen: 256,
		T2Timeout: 2500 * time.Millisecond, Epoch: 0, EpochStart: 1,
		PartitionParams: map[string]string{"proof_type": "aggregator_rsmt_v1"}, Validators: []*types.NodeInfo{old.info}}
	next := []keyed{newKey(t, "agg-new")}
	succ, err := epochtrust.NewSuccessor(current, []*types.NodeInfo{next[0].info})
	require.NoError(t, err)
	return aggregatorFixture{current: current, succ: succ, keys: next,
		ctx: assignment.PoPContext{Network: 5, Attempt: 1, Predecessor: [32]byte{1}}}
}

func (a aggregatorFixture) change(t *testing.T) assignment.Change {
	t.Helper()
	var pops []assignment.PoP
	for _, k := range a.keys {
		p, err := assignment.SignPoP(k.signer, a.ctx, a.succ, k.id)
		require.NoError(t, err)
		pops = append(pops, p)
	}
	ch, err := assignment.EncodeReplaceShardValidators(a.current.PartitionID, a.current.ShardID, a.current, a.succ, pops)
	require.NoError(t, err)
	return ch
}

func TestValidateChangesAcceptsOneKeyReplacement(t *testing.T) {
	a := newAggregatorFixture(t)
	got, err := assignment.ValidateChanges([]assignment.Change{a.change(t)}, nil, a.ctx, testControlPartition)
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.NoError(t, assignment.VerifyChangeInstalled(got[0], a.current))
	// No changes at all is the common case.
	none, err := assignment.ValidateChanges(nil, nil, a.ctx, testControlPartition)
	require.NoError(t, err)
	require.Empty(t, none)
}

func TestValidateChangesRefusals(t *testing.T) {
	a := newAggregatorFixture(t)
	good := a.change(t)
	t.Run("reserved and unknown kinds are unsupported", func(t *testing.T) {
		for _, kind := range []uint64{assignment.ChangeAddPartition, assignment.ChangeUpdatePartition, 0, 99} {
			_, err := assignment.ValidateChanges([]assignment.Change{{Kind: kind, Payload: good.Payload}}, nil, a.ctx, testControlPartition)
			require.ErrorIs(t, err, assignment.ErrUnsupportedChange, "kind %d", kind)
		}
	})
	t.Run("a source reference is reserved", func(t *testing.T) {
		_, err := assignment.ValidateChanges([]assignment.Change{good}, []byte{1}, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrSourceRef)
	})
	t.Run("count is bounded", func(t *testing.T) {
		many := make([]assignment.Change, assignment.MaxChanges+1)
		for i := range many {
			many[i] = good
		}
		_, err := assignment.ValidateChanges(many, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange)
	})
	t.Run("two changes for one shard", func(t *testing.T) {
		_, err := assignment.ValidateChanges([]assignment.Change{good, good}, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange)
	})
	t.Run("the EVM shard and the control partition are not targets", func(t *testing.T) {
		evm := newAggregatorFixture(t)
		evm.current.PartitionTypeID = epochtrust.EVMPartitionTypeID
		evmSucc, err := epochtrust.NewSuccessor(evm.current, []*types.NodeInfo{evm.keys[0].info})
		require.NoError(t, err)
		evm.succ = evmSucc
		_, err = assignment.ValidateChanges([]assignment.Change{evm.change(t)}, nil, evm.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange)
		control := newAggregatorFixture(t)
		control.current.PartitionID = testControlPartition
		cs, err := epochtrust.NewSuccessor(control.current, []*types.NodeInfo{control.keys[0].info})
		require.NoError(t, err)
		control.succ = cs
		_, err = assignment.ValidateChanges([]assignment.Change{control.change(t)}, nil, control.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange)
	})
	t.Run("every successor key proves possession in this context", func(t *testing.T) {
		other := a.ctx
		other.Attempt++
		_, err := assignment.ValidateChanges([]assignment.Change{good}, nil, other, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrPoP, "a proof for another attempt")
		missing := a
		ch, err := assignment.EncodeReplaceShardValidators(9, a.current.ShardID, a.current, missing.succ, nil)
		require.NoError(t, err)
		_, err = assignment.ValidateChanges([]assignment.Change{ch}, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrPoP, "a missing proof")
	})
	t.Run("payload shape", func(t *testing.T) {
		_, err := assignment.ValidateChanges([]assignment.Change{{Kind: assignment.ChangeReplaceShardValidators, Payload: append(bytes.Clone(good.Payload), 0)}}, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange, "trailing byte")
		_, err = assignment.ValidateChanges([]assignment.Change{{Kind: assignment.ChangeReplaceShardValidators, Payload: nil}}, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange, "empty")
		var r assignment.ReplaceShardValidators
		require.NoError(t, types.Cbor.Unmarshal(good.Payload, &r))
		r.Version = 2
		raw, err := types.Cbor.Marshal(r)
		require.NoError(t, err)
		_, err = assignment.ValidateChanges([]assignment.Change{{Kind: assignment.ChangeReplaceShardValidators, Payload: raw}}, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange, "unknown payload version")
		r.Version, r.Partition = 1, 10
		raw, err = types.Cbor.Marshal(r)
		require.NoError(t, err)
		_, err = assignment.ValidateChanges([]assignment.Change{{Kind: assignment.ChangeReplaceShardValidators, Payload: raw}}, nil, a.ctx, testControlPartition)
		require.ErrorIs(t, err, assignment.ErrChange, "the successor names another shard")
	})
}

// Validators only: the successor must be the installed configuration with only validators and epoch changed, so a proof_type
// (or any other parameter) change cannot ride in a handoff.
func TestVerifyChangeInstalledIsValidatorsOnly(t *testing.T) {
	a := newAggregatorFixture(t)
	decode := func(c assignment.Change) assignment.DecodedChange {
		got, err := assignment.ValidateChanges([]assignment.Change{c}, nil, a.ctx, testControlPartition)
		require.NoError(t, err)
		return got[0]
	}
	require.NoError(t, assignment.VerifyChangeInstalled(decode(a.change(t)), a.current))

	t.Run("a proof_type change is refused", func(t *testing.T) {
		b := a
		b.succ = clonePDR(t, a.succ)
		b.succ.PartitionParams["proof_type"] = "sp1"
		d := decode(b.change(t))
		require.ErrorIs(t, assignment.VerifyChangeInstalled(d, a.current), assignment.ErrConfig)
	})
	t.Run("the installed configuration must be the expected one", func(t *testing.T) {
		moved := clonePDR(t, a.current)
		moved.T2Timeout += time.Second
		require.ErrorIs(t, assignment.VerifyChangeInstalled(decode(a.change(t)), moved), handoffstate.ErrCandidateContext)
	})
	t.Run("the successor epoch is the installed one plus one", func(t *testing.T) {
		later := clonePDR(t, a.current)
		later.Epoch = 3
		d := decode(a.change(t))
		d.Replace.ExpectedOldPDRHash = mustHash(t, later)
		require.ErrorIs(t, assignment.VerifyChangeInstalled(d, later), epochtrust.ErrEpoch)
	})
	t.Run("a missing or EVM target is refused", func(t *testing.T) {
		require.ErrorIs(t, assignment.VerifyChangeInstalled(decode(a.change(t)), nil), assignment.ErrChange)
		evm := clonePDR(t, a.current)
		evm.PartitionTypeID = epochtrust.EVMPartitionTypeID
		require.ErrorIs(t, assignment.VerifyChangeInstalled(decode(a.change(t)), evm), assignment.ErrChange)
	})
}

func mustHash(t *testing.T, p *types.PartitionDescriptionRecord) []byte {
	t.Helper()
	h, err := epochtrust.PDRHash(p)
	require.NoError(t, err)
	return h[:]
}

// A root key is no entity's EVM key, whichever binding it belongs to: globally distinct across roles.
func TestCouplingKeysAreGloballyDistinctAcrossRoles(t *testing.T) {
	f := newFixture(t)
	root := rootOf("r", 2)
	bindings := bindingsFor(root, f.succ)
	require.NoError(t, epochtrust.ValidateCoupling(root, f.succ, bindings))
	// Root entity r1 uses the key of the EVM validator bound to r3: not its own pair, still refused.
	shared := append([]epochtrust.RootMember(nil), root...)
	shared[0].Key = bytes.Clone(f.succ.Validators[2].SigKey)
	require.ErrorIs(t, epochtrust.ValidateCoupling(shared, f.succ, bindings), epochtrust.ErrCoupling)
	require.ErrorContains(t, epochtrust.ValidateCoupling(shared, f.succ, bindings), "signing key of root entity")
}
