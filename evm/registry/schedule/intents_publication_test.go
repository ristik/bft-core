package vrschedule

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	vrstate "github.com/unicitynetwork/bft-core/evm/registry/state"
)

// A staged result's durable first publication counts only when its output commitment equals the registry's output for that result at
// the certified EVM head. Every other case, including an unavailable or mismatched proof, establishes nothing.
func TestVerifiedPublicationComparesTheCommitmentAtTheCertifiedHead(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	root := f.world.Root()
	head := [32]byte(f.Src.EVMBlockHash)
	raw, _, err := vrstate.BuildOutputWitness(t.Context(), f.world, f.pins, f.R)
	require.NoError(t, err)
	proof, err := vrstate.VerifyOutput(raw, root, f.pins, f.R)
	require.NoError(t, err)
	commit := proof.Output.OutputCommit
	require.NotEqual(t, [32]byte{}, commit)

	var witnessCalls int
	witness := func(blockHash, stateRoot [32]byte, result vrword.Word) ([]byte, error) {
		witnessCalls++
		if blockHash != head || stateRoot != root {
			return nil, errors.New("unknown certified EVM head")
		}
		raw, _, err := vrstate.BuildOutputWitness(t.Context(), f.world, f.pins, result)
		return raw, err
	}
	entry := func(commit []byte) SourceEntry {
		e := SourceEntry{Source: f.Src, CertUCTime: 950}
		e.ResultID, e.OutputCommit, e.CertRootRound = bytes.Clone(f.R[:]), bytes.Clone(commit), 5
		return e
	}
	intentsWith := func(t *testing.T, e *SourceEntry, witness func([32]byte, [32]byte, vrword.Word) ([]byte, error)) *Intents {
		t.Helper()
		sources, err := NewSources("")
		require.NoError(t, err)
		if e != nil {
			_, err = sources.Record(*e)
			require.NoError(t, err)
		}
		return &Intents{Deployment: f.intents.Deployment, Pins: f.pins, Config: f.intents.Config, Sources: sources, Outputs: NewOutputs(),
			PublicationWitness: witness}
	}

	good := entry(commit[:])
	t.Run("matching commitment", func(t *testing.T) {
		p := intentsWith(t, &good, witness)
		source, ok := p.VerifiedPublication(f.R, root, head)
		require.True(t, ok)
		require.Equal(t, storage.VRSource{Result: f.R, AnchorRound: 5}, source)
	})
	t.Run("one changed commitment byte", func(t *testing.T) {
		bad := entry(commit[:])
		bad.OutputCommit[0] ^= 1
		p := intentsWith(t, &bad, witness)
		_, ok := p.VerifiedPublication(f.R, root, head)
		require.False(t, ok)
		// a commitment cached from an earlier verification does not admit the mismatched row either
		_, ok = p.VerifiedPublication(f.R, root, head)
		require.False(t, ok)
	})
	t.Run("cached commitment still compares", func(t *testing.T) {
		p := intentsWith(t, &good, witness)
		_, ok := p.VerifiedPublication(f.R, root, head)
		require.True(t, ok)
		calls := witnessCalls
		bad := entry(commit[:])
		bad.OutputCommit[31] ^= 0x80
		sources, err := NewSources("")
		require.NoError(t, err)
		_, err = sources.Record(bad)
		require.NoError(t, err)
		p.Sources = sources
		_, ok = p.VerifiedPublication(f.R, root, head)
		require.False(t, ok)
		require.Equal(t, calls, witnessCalls, "the second check used the cached verified commitment")
	})
	t.Run("no proof at the certified head", func(t *testing.T) {
		_, ok := intentsWith(t, &good, nil).VerifiedPublication(f.R, root, head)
		require.False(t, ok, "without a publication witness nothing is verified")
		_, ok = intentsWith(t, &good, witness).VerifiedPublication(f.R, vrword.Keccak([]byte("other root")), head)
		require.False(t, ok, "a proof the head does not serve verifies nothing")
		_, ok = intentsWith(t, &good, func([32]byte, [32]byte, vrword.Word) ([]byte, error) { return raw[:len(raw)/2], nil }).
			VerifiedPublication(f.R, root, head)
		require.False(t, ok, "a truncated proof verifies nothing")
	})
	t.Run("missing source asks the peers", func(t *testing.T) {
		p := intentsWith(t, nil, witness)
		var asked []vrword.Word
		p.MissingSource = func(r vrword.Word) { asked = append(asked, r) }
		_, ok := p.VerifiedPublication(f.R, root, head)
		require.False(t, ok)
		require.Equal(t, []vrword.Word{f.R}, asked)
	})
}

// The production intents type carries the observer's durable awaiting set to the duty check: an assertion on storage.VRIntents finds it.
func TestIntentsExposeTheDurableAwaitingSet(t *testing.T) {
	f := newRegistryExecutorFixture(t)
	var intents storage.VRIntents = f.intents
	awaiting, ok := intents.(storage.VRAwaiting)
	require.True(t, ok)
	require.Empty(t, awaiting.AwaitingResults())
	waiting := SourceEntry{Source: f.Src, CertUCTime: 950}
	waiting.ResultID, waiting.CertRootRound = bytes.Repeat([]byte{0xfa}, 32), 5
	require.NoError(t, f.intents.Sources.Await(waiting))
	require.Equal(t, [][32]byte{[32]byte(waiting.ResultID)}, awaiting.AwaitingResults())
	_, err := f.intents.Sources.Record(waiting)
	require.NoError(t, err)
	require.Empty(t, awaiting.AwaitingResults())
	require.Empty(t, (&Intents{}).AwaitingResults(), "no sources: nothing awaits")
}
