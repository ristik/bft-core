package vrschedule

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	vrhandoff "github.com/unicitynetwork/bft-core/evm/registry/handoff"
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
		uncertified.LatestEVMOK = false
		require.True(t, p.IntentAbsent(uncertified), "the head certifies no EVM state")
		freeze := q
		freeze.Candidate = []byte{0x01}
		require.False(t, with(t, nil, cached(nil)).IntentAbsent(freeze), "a Freeze's candidate is judged by its own witness")
		noContext := q
		noContext.Root = nil
		require.False(t, with(t, nil, cached(nil)).IntentAbsent(noContext))
	})
}
