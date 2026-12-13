package vrschedule

import (
	"bytes"
	"errors"
	"maps"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	vrhandoff "github.com/unicitynetwork/bft-core/evm/registry/handoff"
	"github.com/unicitynetwork/bft-go-base/types"
)

// IntentAbsent answers true only where the committed query and VR's verified output determine that no intent is derivable before any
// source is read. A derivation that says "no intent" because the observer's own source does not match, or that cannot read its inputs,
// is not that proof.
func TestIntentAbsentRestsOnCommittedEvidenceOnly(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	q, on, err := f.store.VRQueryAt(f.parent)
	require.NoError(t, err)
	require.True(t, on)
	require.True(t, q.LatestEVMOK)
	root := q.LatestEVMRoot
	output, ok := f.intents.Outputs.At(root)
	require.True(t, ok)
	require.NotNil(t, output)

	with := func(t *testing.T, sources []SourceEntry, outputs *Outputs) *Intents {
		t.Helper()
		s, err := NewSources("")
		require.NoError(t, err)
		for _, e := range sources {
			_, err = s.Record(e)
			require.NoError(t, err)
		}
		return &Intents{Deployment: f.intents.Deployment, Pins: f.pins, Config: f.intents.Config, Sources: s, Outputs: outputs}
	}
	source, ok := f.intents.Sources.Get(output.State.ResultID)
	require.True(t, ok)
	cached := func(o *vrhandoff.Output) *Outputs {
		outs := NewOutputs()
		outs.Put(root, o)
		return outs
	}

	t.Run("a derivable intent turns on its source", func(t *testing.T) {
		_, ok, err := f.intents.Derive(q)
		require.NoError(t, err)
		require.True(t, ok)
		require.False(t, f.intents.IntentAbsent(q))
		p := with(t, nil, cached(output))
		_, _, err = p.Derive(q)
		require.ErrorIs(t, err, ErrUnavailable, "the source is missing")
		require.False(t, p.IntentAbsent(q), "a missing source is not an absent intent")
	})
	t.Run("a mismatched local source derives nothing but proves nothing", func(t *testing.T) {
		wrong := source
		wrong.OutputCommit = bytes.Clone(source.OutputCommit)
		wrong.OutputCommit[0] ^= 1
		p := with(t, []SourceEntry{wrong}, cached(output))
		_, ok, err := p.Derive(q)
		require.NoError(t, err)
		require.False(t, ok, "the derivation refuses the source")
		require.False(t, p.IntentAbsent(q), "the refusal rests on the observer's history, not on committed evidence")
	})
	t.Run("VR verifiably has no open output", func(t *testing.T) {
		p := with(t, nil, cached(nil))
		_, ok, err := p.Derive(q)
		require.NoError(t, err)
		require.False(t, ok)
		require.True(t, p.IntentAbsent(q), "no root derives an intent there, with or without the source")
	})
	t.Run("the output admits no candidate under the committed root facts", func(t *testing.T) {
		refused := *output
		refused.State.PendingPair = vrword.Word{0x01}
		p := with(t, []SourceEntry{source}, cached(&refused))
		_, ok, err := p.Derive(q)
		require.NoError(t, err)
		require.False(t, ok)
		require.True(t, p.IntentAbsent(q))
		require.True(t, with(t, nil, cached(&refused)).IntentAbsent(q), "the same answer without the source")
	})
	t.Run("an unread output is unavailable", func(t *testing.T) {
		p := with(t, []SourceEntry{source}, NewOutputs())
		require.False(t, p.IntentAbsent(q), "uncached, no reader")
		p.Fetch = func([32]byte, [32]byte) (*vrhandoff.Output, error) {
			return nil, errors.New("execution client unavailable")
		}
		require.False(t, p.IntentAbsent(q), "a failed read")
		p.Fetch = func([32]byte, [32]byte) (*vrhandoff.Output, error) { return nil, nil }
		require.True(t, p.IntentAbsent(q), "a verified read of no open output")
		o, ok := p.Outputs.At(root)
		require.True(t, ok)
		require.Nil(t, o, "the verified read is cached as the derivation would cache it")
	})
	t.Run("committed facts alone", func(t *testing.T) {
		p := with(t, nil, NewOutputs())
		closed := q
		closed.Backoff.Epoch = q.Epoch + 1
		require.True(t, p.IntentAbsent(closed), "the backoff has not opened in the query's epoch")
		uncertified := q
		uncertified.LatestEVMOK, uncertified.NoEVM = false, true
		require.True(t, p.IntentAbsent(uncertified), "the committed state designates no EVM shard")
		uncertified.NoEVM = false
		require.False(t, p.IntentAbsent(uncertified), "an EVM state the head cannot name (ambiguous or malformed) is incomplete evidence")
		freeze := q
		freeze.Candidate = []byte{0x01}
		require.False(t, with(t, nil, cached(nil)).IntentAbsent(freeze), "a Freeze's candidate is judged by its own witness")
		noContext := q
		noContext.Root = nil
		require.False(t, with(t, nil, cached(nil)).IntentAbsent(noContext))
	})
	t.Run("the same head with complete and incomplete changes", func(t *testing.T) {
		require.NotEmpty(t, output.Changes, "the fixture's output binds a change")
		require.NoError(t, vrhandoff.VerifyServed(*output))
		complete := with(t, nil, cached(output))
		require.False(t, complete.IntentAbsent(q), "complete changes: the candidate derives, and the intent turns on the source")

		incomplete := *output
		incomplete.Changes = nil
		require.ErrorIs(t, vrhandoff.VerifyServed(incomplete), vrhandoff.ErrServed)
		_, ok, err := with(t, []SourceEntry{source}, cached(&incomplete)).Derive(q)
		require.NoError(t, err)
		require.False(t, ok, "with the source, the derivation refuses the incomplete read with the same ErrIntent as a committed refusal")
		p := with(t, nil, cached(&incomplete))
		require.False(t, p.IntentAbsent(q), "an incomplete read proves nothing")
		_, cachedAgain := p.Outputs.At(root)
		require.False(t, cachedAgain, "the incomplete read is dropped so the next read fetches it again")
		p.Fetch = func([32]byte, [32]byte) (*vrhandoff.Output, error) { return output, nil }
		require.False(t, p.IntentAbsent(q), "the fresh, complete read derives a candidate")
		o, ok := p.Outputs.At(root)
		require.True(t, ok)
		require.Equal(t, output, o)

		altered := *output
		altered.Changes = slices.Clone(output.Changes)
		altered.Changes[0].Payload = append(bytes.Clone(altered.Changes[0].Payload), 0x01)
		require.ErrorIs(t, vrhandoff.VerifyServed(altered), vrhandoff.ErrServed)
		require.False(t, with(t, nil, cached(&altered)).IntentAbsent(q), "a change payload that does not hash to the proven digest")

		lost := *output
		lost.Members = output.Members[1:]
		require.ErrorIs(t, vrhandoff.VerifyServed(lost), vrhandoff.ErrServed)
		require.False(t, with(t, nil, cached(&lost)).IntentAbsent(q), "a member missing from the served roster")

		// a committed refusal on an incomplete read is still only an incomplete read
		refusedIncomplete := incomplete
		refusedIncomplete.State.PendingPair = vrword.Word{0x01}
		require.False(t, with(t, nil, cached(&refusedIncomplete)).IntentAbsent(q))
	})
}

// The committed query distinguishes a head that designates no EVM shard (proven: no intent can be derived) from one whose designated
// shard has a missing or malformed input record (incomplete evidence), and IntentAbsent answers accordingly.
func TestIntentQueryDistinguishesNoEVMShardFromIncompleteEvidence(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	p := &Intents{Deployment: f.intents.Deployment, Pins: f.pins, Config: f.intents.Config, Sources: f.intents.Sources, Outputs: NewOutputs()}
	at := func(t *testing.T, mutate func(states map[types.PartitionShardID]*storage.ShardInfo)) storage.VRIntentQuery {
		t.Helper()
		b := *f.parent
		b.ShardState.States = maps.Clone(f.parent.ShardState.States)
		mutate(b.ShardState.States)
		q, on, err := f.store.VRQueryAt(&b)
		require.NoError(t, err)
		require.True(t, on)
		return q
	}

	q := at(t, func(map[types.PartitionShardID]*storage.ShardInfo) {})
	require.True(t, q.LatestEVMOK)
	require.False(t, q.NoEVM)

	q = at(t, func(s map[types.PartitionShardID]*storage.ShardInfo) { delete(s, f.shard) })
	require.False(t, q.LatestEVMOK)
	require.True(t, q.NoEVM, "no live shard of the EVM partition type: the head designates none")
	require.True(t, p.IntentAbsent(q))

	q = at(t, func(s map[types.PartitionShardID]*storage.ShardInfo) {
		si := *s[f.shard]
		si.IR = nil
		s[f.shard] = &si
	})
	require.False(t, q.LatestEVMOK)
	require.False(t, q.NoEVM, "the designated shard without an input record is incomplete evidence")
	require.False(t, p.IntentAbsent(q))

	q = at(t, func(s map[types.PartitionShardID]*storage.ShardInfo) {
		si := *s[f.shard]
		ir := *si.IR
		ir.Hash = ir.Hash[:31]
		si.IR = &ir
		s[f.shard] = &si
	})
	require.False(t, q.LatestEVMOK)
	require.False(t, q.NoEVM, "a malformed state root is incomplete evidence")
	require.False(t, p.IntentAbsent(q))
}
