package checkpoint_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

// leaves are the fixture's shard leaves with the partition types of their configurations, as the root reads them at H.
func (f *fixture) leaves() []checkpoint.Leaf {
	var out []checkpoint.Leaf
	for key, si := range f.states.States {
		typ := types.PartitionTypeID(7)
		if key.PartitionID == evmPartition && bytes.Equal(si.IR.BlockHash, f.control.FrozenParent) {
			typ = checkpoint.EVMPartitionType
		}
		out = append(out, checkpoint.Leaf{Partition: key.PartitionID, Shard: si.ShardID, Type: typ, ConfHash: si.ShardConfHash, IR: si.IR})
	}
	return out
}

func (f *fixture) state(t *testing.T) checkpoint.State {
	t.Helper()
	s, err := checkpoint.Select(f.record, f.control.FrozenParent, f.root, f.leaves())
	require.NoError(t, err)
	return s
}

// the successor's facts as the body gives them: the state field is the body's summary, which the checkpoint profile replaces
func (f *fixture) successorFacts() utb.SuccessorFacts {
	return facts(f.members, f.epoch+1, f.active, rep(0x99))
}

func unsigned(t *testing.T, e *types.RootTrustBaseV2) []byte {
	t.Helper()
	raw, err := e.SigBytes()
	require.NoError(t, err)
	return raw
}

// The one builder derives the exact unsigned entry the outgoing committee endorsed, from the state at H, the facts of the body and the predecessor, for
// both signing schemes and unequal weights. Nothing of a certificate is an input, so any valid commit or later-seal proof of H gives the same bytes.
func TestSuccessorIsTheEndorsedEntry(t *testing.T) {
	for name, o := range map[string]options{"genesis era, scheme 1": {}, "scheme 2": {scheme2: true}, "unequal weights": {scheme2: true, weighted: true},
		"sharded partition": {sharded: true}} {
		t.Run(name, func(t *testing.T) {
			f := newFixtureOf(t, o)
			s := f.state(t)
			require.NoError(t, s.Check())
			got, err := checkpoint.Successor(checkpoint.Checkpoint, f.previous, f.successorFacts(), &s)
			require.NoError(t, err)
			require.Equal(t, unsigned(t, f.entry), unsigned(t, got))
			raw, err := f.desc.Encode()
			require.NoError(t, err)
			_, err = checkpoint.Open(checkpoint.Checkpoint, got, raw)
			require.NoError(t, err)
		})
	}
}

// On any other profile the builder is the one it always was: the body's state summary, and no state at H is needed.
func TestSuccessorOfALegacyProfileIsUnchanged(t *testing.T) {
	f := newFixture(t)
	want, err := utb.BuildUnsigned(f.previous, f.successorFacts())
	require.NoError(t, err)
	got, err := checkpoint.Successor(checkpoint.IntentSummary, f.previous, f.successorFacts(), nil)
	require.NoError(t, err)
	require.Equal(t, unsigned(t, want), unsigned(t, got))
	require.Equal(t, rep(0x99), []byte(got.StateHash))
}

func TestProfileOfConfigIsTheAmendedTupleOnly(t *testing.T) {
	g := rep32(0x11)
	require.Equal(t, checkpoint.Checkpoint, checkpoint.ProfileOfConfig(q3format.Q3ConfigCheckpointConsent(network, g)))
	for _, c := range []q3format.ProtocolConfig{q3format.Q3Config(network, g), q3format.Q3ConfigUTB(network, g), q3format.Q3ConfigUTBFinal(network, g),
		q3format.Q3ConfigDerived(network, g)} {
		require.Equal(t, checkpoint.IntentSummary, checkpoint.ProfileOfConfig(c), "revision %d, profile %s", c.Revision, c.QuorumProfile)
	}
}

func TestSuccessorRefuses(t *testing.T) {
	f := newFixture(t)
	s := f.state(t)
	build := func(prev *types.RootTrustBaseV2, facts utb.SuccessorFacts, s *checkpoint.State) error {
		_, err := checkpoint.Successor(checkpoint.Checkpoint, prev, facts, s)
		return err
	}
	require.ErrorIs(t, build(f.previous, f.successorFacts(), nil), checkpoint.ErrState, "no state at H")
	require.ErrorIs(t, build(nil, f.successorFacts(), &s), checkpoint.ErrState, "no predecessor")
	later := f.successorFacts()
	later.EpochStart++
	require.ErrorIs(t, build(f.previous, later, &s), checkpoint.ErrState, "another start than H's activation round")
	other := s
	other.Record.Epoch++
	require.ErrorIs(t, build(f.previous, f.successorFacts(), &other), checkpoint.ErrState, "a record of another epoch")
	other = s
	other.FrozenParent = rep(0x01)
	require.ErrorIs(t, build(f.previous, f.successorFacts(), &other), checkpoint.ErrState, "the input record is not of the frozen parent")
	other = s
	other.Root = rep(0)[:31]
	require.ErrorIs(t, build(f.previous, f.successorFacts(), &other), checkpoint.ErrLength, "a root of 31 bytes")
}

func TestSelectTheSoleEVMShardOfTheFrozenParent(t *testing.T) {
	f := newFixture(t)
	leaves := f.leaves()
	_, err := checkpoint.Select(f.record, rep(0x01), f.root, leaves)
	require.ErrorIs(t, err, checkpoint.ErrState, "the EVM shard does not present the frozen parent")
	var none []checkpoint.Leaf
	for _, l := range leaves {
		if l.Type != checkpoint.EVMPartitionType {
			none = append(none, l)
		}
	}
	_, err = checkpoint.Select(f.record, f.control.FrozenParent, f.root, none)
	require.ErrorIs(t, err, checkpoint.ErrState, "no EVM shard")
	two := append(append([]checkpoint.Leaf(nil), leaves...), checkpoint.Leaf{Partition: 9, Type: checkpoint.EVMPartitionType, IR: leaves[0].IR})
	_, err = checkpoint.Select(f.record, f.control.FrozenParent, f.root, two)
	require.ErrorIs(t, err, checkpoint.ErrState, "two EVM shards: this profile covers the single-EVM-shard handoff")
}

// The Prepare and Freeze check reads the state fields alone: the selected shard and a certified nonempty input record that a descriptor can name.
func TestCheckShardBeforeTheHandoffIsOrdered(t *testing.T) {
	f := newFixture(t)
	s := f.state(t)
	require.NoError(t, checkpoint.CheckShard(s.Partition, s.Shard, s.ConfHash, s.IR))
	ir := func(change func(*types.InputRecord)) *types.InputRecord {
		c := *s.IR
		change(&c)
		return &c
	}
	for name, c := range map[string]struct {
		partition types.PartitionID
		shard     types.ShardID
		conf      []byte
		ir        *types.InputRecord
		err       error
	}{
		"a quiet input record":     {evmPartition, s.Shard, s.ConfHash, ir(func(r *types.InputRecord) { r.BlockHash, r.PreviousHash = nil, r.Hash }), checkpoint.ErrLength},
		"no input record":          {evmPartition, s.Shard, s.ConfHash, nil, checkpoint.ErrValue},
		"shard round zero":         {evmPartition, s.Shard, s.ConfHash, ir(func(r *types.InputRecord) { r.RoundNumber = 0 }), checkpoint.ErrValue},
		"a certified time of zero": {evmPartition, s.Shard, s.ConfHash, ir(func(r *types.InputRecord) { r.Timestamp = 0 }), checkpoint.ErrValue},
		"a block hash of 20 bytes": {evmPartition, s.Shard, s.ConfHash, ir(func(r *types.InputRecord) { r.BlockHash = r.BlockHash[:20] }), checkpoint.ErrLength},
		"a state root of 33 bytes": {evmPartition, s.Shard, s.ConfHash, ir(func(r *types.InputRecord) { r.Hash = append(rep(1), 1) }), checkpoint.ErrLength},
		"no configuration hash":    {evmPartition, s.Shard, nil, s.IR, checkpoint.ErrLength},
		"the control partition":    {0xfffffffe, s.Shard, s.ConfHash, s.IR, checkpoint.ErrValue},
		"partition zero":           {0, s.Shard, s.ConfHash, s.IR, checkpoint.ErrValue},
	} {
		err := checkpoint.CheckShard(c.partition, c.shard, c.conf, c.ir)
		require.ErrorIs(t, err, checkpoint.ErrState, name)
		require.ErrorIs(t, err, c.err, name)
	}
}

// Repeated N: a recovery can freeze the block the previous checkpoint named. The two entries still differ: the predecessor, the record and the rounds do.
// A changed configuration at H is the one the state stores and changes the commitment.
func TestRepeatedBlockAndChangedConfiguration(t *testing.T) {
	f := newFixture(t)
	first := f.state(t)
	entry1, err := checkpoint.Successor(checkpoint.Checkpoint, f.previous, f.successorFacts(), &first)
	require.NoError(t, err)

	again := first
	again.Record.Epoch, again.Record.Attempt = 2, 0
	again.Record.OrderedRound, again.Record.ActivationRound = first.Record.OrderedRound+500, first.Record.ActivationRound+500
	facts2 := facts(f.members, 3, again.Record.ActivationRound, nil)
	entry2, err := checkpoint.Successor(checkpoint.Checkpoint, entry1, facts2, &again)
	require.NoError(t, err)
	require.NotEqual(t, entry1.StateHash, entry2.StateHash)
	id1, err := entry1.EntryID()
	require.NoError(t, err)
	d2, err := again.Descriptor(id1)
	require.NoError(t, err)
	d1, err := first.Descriptor(entryID(t, f.previous))
	require.NoError(t, err)
	require.Equal(t, d1.BlockHash, d2.BlockHash, "the same EVM block N")
	require.Equal(t, d1.Timestamp, d2.Timestamp, "and the same reference time")

	changed := first
	changed.ConfHash = rep(0x42)
	entry3, err := checkpoint.Successor(checkpoint.Checkpoint, f.previous, f.successorFacts(), &changed)
	require.NoError(t, err)
	require.NotEqual(t, entry1.StateHash, entry3.StateHash, "the configuration at H is committed")
}
