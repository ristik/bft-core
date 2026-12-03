package b1ref_test

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/evm/registry/projection"
	"github.com/unicitynetwork/bft-core/reference/sealregistry"
	"github.com/unicitynetwork/bft-core/reference/sealregistry/b1gen"
)

func entryOf(t *testing.T, w b1gen.EpochWords) b1state.Entry {
	t.Helper()
	e := b1state.Entry{Epoch: w.Epoch, BodyKind: w.BodyKind, Start: w.Start, SigningScheme: w.SigningScheme}
	e.BodyID, e.ActivationCommitID, e.SigningConfigHash = word32(t, w.BodyID), word32(t, w.ActivationCommitID), word32(t, w.SigningConfigHash)
	for _, m := range w.Members {
		k, err := hex.DecodeString(m.Key)
		require.NoError(t, err)
		mem := b1state.Member{NodeID: m.NodeID, Weight: m.Weight}
		copy(mem.Key[:], k)
		e.Members = append(e.Members, mem)
	}
	return e
}

// TestRegistryWriterMatchesReader: the corpus's multi-epoch history (b1gen.History, epochs 0..8) installed through the system writer
// (b1state.GenesisWords, then b1state.Registry.Apply with B = 2: two appends and the origin advance per update, the write-side guards
// on) yields exactly the registry words the corpus vectors carry, and b1ref verifies UCs of old, scheme 1, scheme 2 and current
// epochs against the writer's words. The writer (b1state) and the reader (b1ref) derive the layout independently.
func TestRegistryWriterMatchesReader(t *testing.T) {
	h := b1gen.NewHistory("b1-any-age-v1", 0)
	pre := h.Rendered()
	var entries []b1state.Entry
	for _, w := range pre.Epochs {
		entries = append(entries, entryOf(t, w))
	}
	p := b1state.Profile{ExecutionRevision: b1state.CurrentExecutionRevision, Network: pre.Network, RootGenesisID: entries[0].BodyID, ExecutionChainID: 2, RuntimeHash: [32]byte{3}, CompilerHash: [32]byte{4},
		MaxEpochsPerUpdate: 2, DeltaEV: 1, DeltaHold: 2, RestGas: 100, CompanionBytes: 1000000, OtherCompanionBytes: 1024, OrdinaryCapacity: 7000000, GenesisUCTime: 1000}
	p.SystemGas, _ = p.RequiredSystemGas()
	p.MaxGas = p.SystemGas + p.OrdinaryCapacity
	profileHash, err := p.Hash()
	require.NoError(t, err)
	words, err := b1state.GenesisWords(p, entries[0])
	require.NoError(t, err)
	reg, err := b1state.NewRegistry(entries[0])
	require.NoError(t, err)

	gc := word32(t, pre.GenesisCommitment)
	words[b1state.FixedSlot("genesisCommitment")] = gc
	pins := b1ref.Pins{GenesisCommitment: gc, ProfileHash: profileHash}
	check := func(epoch, round uint64, want bool) {
		t.Helper()
		claim := h.Claim(b1gen.Seal{Epoch: epoch, Round: round, Variant: "w", Signers: b1gen.DefaultSigners(epoch)}, 1, "")
		v, err := b1ref.Cert(b1gen.Request(claim), b1ref.Words(words), pins)
		require.NoError(t, err)
		require.Equal(t, want, v.Valid, "epoch %d round %d: %v", epoch, round, v.Why)
	}
	check(0, 500, true)

	// first usable origin in the genesis epoch, then two epochs per update with the origin moving to the new tip; O stays below the
	// next start (the append guard), and ends at the corpus clock
	apply := func(newEntries []b1state.Entry, epoch, round uint64) {
		var err error
		var ch *b1state.Changes
		reg, ch, err = reg.Apply(b1state.Update{PriorTipEpoch: reg.Tip, NewEntries: newEntries, OriginEpoch: epoch, OriginRound: round}, p.MaxEpochsPerUpdate)
		require.NoError(t, err)
		for s, v := range ch.Final {
			words[s] = v
		}
	}
	apply(nil, 0, 500)
	for e := uint64(1); e+1 <= b1gen.HistoryOrigin; e += 2 {
		round := b1gen.HistoryStart(e+1) + 500
		if e+1 == b1gen.HistoryOrigin {
			round = b1gen.HistoryClock
		}
		check(e, b1gen.HistoryStart(e), false)
		check(e+1, round+1, false)
		apply(entries[e:e+2], e+1, round)
		check(e-1, b1gen.HistoryStart(e), false)
		check(e, b1gen.HistoryStart(e+1)-1, true)
		check(e, b1gen.HistoryStart(e+1), false)
		check(e+1, round+1, true)
	}
	require.Equal(t, uint64(b1gen.HistoryOrigin), reg.Tip)
	require.True(t, reg.Ready)

	// every word the corpus registry carries is the writer's word; the writer's other words are operational slots outside B1
	compared := 0
	for _, sw := range pre.Storage {
		slot, want := word32(t, sw.Slot), word32(t, sw.Value)
		if slot == b1state.FixedSlot("b1.profileHash") {
			continue // the corpus pins a fixture profile hash; this registry carries the writer's profile hash
		}
		require.Equal(t, want, words[slot], "slot %s", sw.Slot)
		compared++
	}
	require.Greater(t, compared, 250)
	// every entry and member slot of the nine epochs, zero words included, is the same in the writer's state and the corpus's
	corpus := map[[32]byte][32]byte{}
	for _, sw := range pre.Storage {
		corpus[word32(t, sw.Slot)] = word32(t, sw.Value)
	}
	slots := 0
	for _, e := range pre.Epochs {
		for f := uint64(0); f < 11; f++ {
			s := b1ref.EntrySlot(e.Epoch, f)
			require.Equal(t, corpus[s], words[s], "epoch %d field %d", e.Epoch, f)
			slots++
		}
		for j := range e.Members {
			for f := uint64(0); f < 8; f++ {
				s := b1ref.MemberSlot(e.Epoch, uint64(j), f)
				require.Equal(t, corpus[s], words[s], "epoch %d member %d field %d", e.Epoch, j, f)
				slots++
			}
		}
	}
	require.Equal(t, 9*(11+4*8), slots)
	// and nothing the reader reads is missing: every nonzero B1 word the writer wrote for entries and the common state is in the corpus
	for _, name := range b1ref.CommonSlots {
		if name != "b1.profileHash" {
			require.Equal(t, words[b1state.FixedSlot(name)], words[b1ref.FixedSlot(name)], name)
		}
	}

	st := b1ref.Words(words)
	req := func(claims ...[]byte) []byte { return b1gen.Request(claims...) }
	for name, claims := range map[string][][]byte{
		"genesis epoch":       {h.Claim(b1gen.Seal{Epoch: 0, Round: 700, Variant: "w", Signers: b1gen.DefaultSigners(0)}, 1, "")},
		"old scheme 1 epoch":  {h.Claim(b1gen.Seal{Epoch: 2, Round: 2500, Variant: "w", Signers: b1gen.DefaultSigners(2)}, 1, "")},
		"scheme 2 epoch":      {h.Claim(b1gen.Seal{Epoch: 6, Round: 6500, Variant: "w", Signers: b1gen.DefaultSigners(6)}, 1, "")},
		"usable epoch at O":   {h.Claim(b1gen.Seal{Epoch: 8, Round: b1gen.HistoryClock, Variant: "w", Signers: b1gen.DefaultSigners(8)}, 1, "")},
		"three epochs, mixed": {h.Claim(b1gen.Seal{Epoch: 1, Round: 1500, Variant: "w", Signers: b1gen.DefaultSigners(1)}, 1, ""), h.Claim(b1gen.Seal{Epoch: 5, Round: 5500, Variant: "w", Signers: b1gen.DefaultSigners(5)}, 2, "0"), h.Claim(b1gen.Seal{Epoch: 8, Round: 9000, Variant: "w", Signers: b1gen.DefaultSigners(8)}, 3, "")},
	} {
		v, err := b1ref.Cert(req(claims...), st, pins)
		require.NoError(t, err, name)
		require.True(t, v.Valid, "%s: %v", name, v.Why)
	}
	v, err := b1ref.Cert(req(h.Claim(b1gen.Seal{Epoch: 8, Round: b1gen.HistoryClock + 1, Variant: "w", Signers: b1gen.DefaultSigners(8)}, 1, "")), st, pins)
	require.NoError(t, err)
	require.True(t, v.Valid, "the imported tip can certify ahead of D1: %v", v.Why)
}
