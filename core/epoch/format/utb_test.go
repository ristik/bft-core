package q3format_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/q3fixture"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The unsigned UTB chain of a real Q3 history is the same whether it is derived from the projection every installer holds or from the activated
// bodies' own facts (the root V2/V3 path), and each entry links to its predecessor's EntryID.
func TestUTBChainOfAQ3HistoryIsOneCanonicalDerivation(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	s := q3fixture.New(t, q3fixture.Options{After: f})
	h, err := q3format.NewHistory(f.Old)
	require.NoError(t, err)
	h, err = h.VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	h, err = h.VerifyEnvelope(s.Envelope)
	require.NoError(t, err)

	chain, err := h.UTBUnsigned()
	require.NoError(t, err)
	require.Len(t, chain, 3)
	require.True(t, chain[0].IsGenesis())
	for i := 1; i < len(chain); i++ {
		id, err := chain[i-1].EntryID()
		require.NoError(t, err)
		require.Equal(t, id[:], []byte(chain[i].PreviousEntryID))
		require.EqualValues(t, i+1, chain[i].Epoch)
	}

	// the independent derivation: the activated body's members and thresholds with the committed record's actual activation round
	for i := 1; i < len(chain); i++ {
		e, err := h.ForEpoch(uint64(i + 1))
		require.NoError(t, err)
		body, err := q3format.DecodeBody(e.BodyEncoding())
		require.NoError(t, err)
		viaBody, err := utb.BuildUnsigned(chain[i-1], utb.FromWeightSet(body.Network, body.Epoch, e.Start(), body.Members, body.RootThreshold, body.StateSummary, body.ChangeRecordHash))
		require.NoError(t, err)
		want, _ := viaBody.SigBytes()
		got, _ := chain[i].SigBytes()
		require.Equal(t, want, got, "epoch %d", i+1)
		require.Equal(t, e.Start(), chain[i].EpochStart, "the actual activation, not the earliest")
	}
	// deterministic
	again, err := h.UTBUnsigned()
	require.NoError(t, err)
	for i := range chain {
		a, _ := chain[i].EntryID()
		b, _ := again[i].EntryID()
		require.Equal(t, a, b)
	}
}

func TestUTBTupleIsTheOnlyOtherValidProtocolConfig(t *testing.T) {
	var g [32]byte
	g[0] = 1
	plain, utb := q3format.Q3Config(5, g), q3format.Q3ConfigUTB(5, g)
	require.NoError(t, plain.Validate())
	require.NoError(t, utb.Validate())
	require.False(t, plain.UTB())
	require.True(t, utb.UTB())
	require.EqualValues(t, 3, utb.VoteCodec)
	require.NotEqual(t, plain.Identity(), utb.Identity())

	mixed := plain
	mixed.VoteCodec = 3
	require.ErrorIs(t, mixed.Validate(), q3format.ErrConfig, "revision 2 with vote codec 3")
	mixed = utb
	mixed.VoteCodec = 2
	require.ErrorIs(t, mixed.Validate(), q3format.ErrConfig, "revision 3 with vote codec 2")
	mixed = utb
	mixed.SigningScheme = 1
	require.ErrorIs(t, mixed.Validate(), q3format.ErrConfig)
	final := q3format.Q3ConfigUTBFinal(5, g)
	require.NoError(t, final.Validate())
	require.Equal(t, "root-reputation-v1", utb.LeaderPolicy)
	for _, fresh := range []q3format.ProtocolConfig{plain, final, q3format.Q3ConfigDerived(5, g), q3format.Q3ConfigCheckpointConsent(5, g)} {
		require.Equal(t, "root-reputation-v2", fresh.LeaderPolicy)
		old := utb
		old.LeaderPolicy, fresh.LeaderPolicy = fresh.LeaderPolicy, old.LeaderPolicy
		require.ErrorIs(t, old.Validate(), q3format.ErrConfig)
		require.ErrorIs(t, fresh.Validate(), q3format.ErrConfig)
	}
	require.True(t, final.UTB())
	require.True(t, final.UTBFinal())
	require.False(t, utb.UTBFinal())
	require.Equal(t, utb.Revision, final.Revision, "the endorsement rule is gated by the vote codec alone, not by the revision")
	require.EqualValues(t, 4, final.VoteCodec)
	require.NotEqual(t, utb.Identity(), final.Identity(), "a body, a receipt and a pin name the rule")
	mixed = final
	mixed.Revision = q3format.ConfigRevision
	require.ErrorIs(t, mixed.Validate(), q3format.ErrConfig, "revision 2 with vote codec 4")
	derived := q3format.Q3ConfigDerived(5, g)
	require.NoError(t, derived.Validate())
	require.True(t, derived.UTBFinal())
	require.True(t, derived.Derived())
	require.False(t, final.Derived())
	require.Equal(t, final.Signing(), derived.Signing(), "the revision changes no message")
	require.NotEqual(t, final.Identity(), derived.Identity())
	for _, c := range []q3format.ProtocolConfig{plain, utb} {
		c.Revision = q3format.ConfigRevisionDerived
		require.ErrorIs(t, c.Validate(), q3format.ErrConfig, "revision 4 with vote codec %d", c.VoteCodec)
	}
	unknown := final
	unknown.Revision = 5
	require.ErrorIs(t, unknown.Validate(), q3format.ErrConfig)
}

// A history whose activation carries the UTB tuple signs that epoch (and only that epoch) with the version 3 envelope.
func TestHistorySigningConfigCarriesTheUTBFlag(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTB: true})
	h, err := f.NewHistory(t).VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	before, err := h.Signing(1)
	require.NoError(t, err)
	require.True(t, before.UTB, "a UTB chain's genesis epoch endorses the first handoff")
	require.EqualValues(t, 1, before.Scheme)
	after, err := h.Signing(2)
	require.NoError(t, err)
	require.True(t, after.UTB)
	require.EqualValues(t, 2, after.Scheme)

	plain := q3fixture.New(t, q3fixture.Options{})
	h, err = q3format.NewHistory(plain.Old)
	require.NoError(t, err)
	h, err = h.VerifyEnvelope(plain.Envelope)
	require.NoError(t, err)
	cfg, err := h.Signing(2)
	require.NoError(t, err)
	require.False(t, cfg.UTB)
}

// The envelope is one choice for the whole chain.
func TestUTBEnvelopeCannotChangeMidChain(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTB: true})
	plainGenesis, err := q3format.NewHistory(f.Old) // not a UTB genesis, but the activation's tuple is
	require.NoError(t, err)
	_, err = plainGenesis.VerifyEnvelope(f.Envelope)
	require.ErrorIs(t, err, q3format.ErrConfig, "a UTB epoch after a non-UTB one")

	plain := q3fixture.New(t, q3fixture.Options{})
	_, err = pinned(t, plain.Old, q3format.Q3ConfigUTB).VerifyEnvelope(plain.Envelope)
	require.ErrorIs(t, err, q3format.ErrConfig, "a non-UTB epoch after a UTB one")
	_, err = pinned(t, f.Old, q3format.Q3ConfigUTBFinal).VerifyEnvelope(f.Envelope)
	require.ErrorIs(t, err, q3format.ErrConfig, "a downgrade of the endorsement rule: vote codec 3 after an epoch of vote codec 4")
}

// pinned is the history of a genesis trust base with a pinned tuple.
func pinned(t *testing.T, genesis *types.RootTrustBaseV1, tuple func(uint64, [32]byte) q3format.ProtocolConfig) *q3format.History {
	t.Helper()
	h, err := q3format.NewHistory(genesis)
	require.NoError(t, err)
	cfg, err := q3format.ConfigOf(genesis, tuple)
	require.NoError(t, err)
	h, err = h.WithProtocol(cfg)
	require.NoError(t, err)
	return h
}

// Revisions 3 and 4 with vote codec 4 sign the same messages, so the envelope does not tell them apart. The pinned tuple does, from the first activation on:
// an activation of the one is refused on a chain of the other, in both directions.
func TestTheRevisionCannotChangeMidChain(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"revision 3": {UTBFinal: true}, "revision 4": {Derived: true}} {
		other := q3format.Q3ConfigDerived
		if o.Derived {
			other = q3format.Q3ConfigUTBFinal
		}
		f := q3fixture.New(t, o)
		_, err := pinned(t, f.Old, other).VerifyEnvelope(f.Envelope)
		require.ErrorIs(t, err, q3format.ErrConfig, "%s: the first activation", name)
		h, err := f.NewHistory(t).VerifyEnvelope(f.Envelope)
		require.NoError(t, err, name)
		second := q3fixture.New(t, q3fixture.Options{After: f})
		changed := second.Envelope
		changed.Links = append([]q3format.Link(nil), changed.Links...)
		changed.Links[len(changed.Links)-1].Body.Config = other(h.Network(), h.Genesis())
		_, err = h.VerifyEnvelope(changed)
		require.ErrorIs(t, err, q3format.ErrConfig, "%s: a later activation", name)
		next, err := h.VerifyEnvelope(second.Envelope)
		require.NoError(t, err, name)
		require.Equal(t, h.Protocol(), next.Protocol(), name)
	}

	f := q3fixture.New(t, q3fixture.Options{Derived: true})
	h, err := f.NewHistory(t).VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	_, err = h.WithProtocol(f.Protocol())
	require.ErrorIs(t, err, q3format.ErrConfig, "the tuple is pinned at the genesis only")
	foreign := f.Protocol()
	foreign.Genesis[0]++
	_, err = f.NewHistory(t).WithProtocol(foreign)
	require.ErrorIs(t, err, q3format.ErrConfig, "a tuple of another genesis")
}

// The genesis epoch of a chain of the final-handoff endorsement rule signs with the version 4 envelope; the other chains' configurations do not change.
func TestUTBFinalGenesisSigningConfig(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{})
	h, err := q3format.NewHistory(f.Old)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		h        *q3format.History
		envelope uint64
	}{"plain": {h, 0}, "committing-vote rule": {pinned(t, f.Old, q3format.Q3ConfigUTB), 3}, "final rule": {pinned(t, f.Old, q3format.Q3ConfigUTBFinal), 4},
		"revision 4": {pinned(t, f.Old, q3format.Q3ConfigDerived), 4}} {
		cfg, err := tc.h.Signing(1)
		require.NoError(t, err, name)
		require.NoError(t, cfg.Validate(), name)
		require.Equal(t, tc.envelope, cfg.Envelope(), name)
	}
}

// A UTB chain's old commit proofs are endorsed and the endorsement is the entry the history derives.
func TestUTBChainCommitProofsAreEndorsedWithTheHistorysEntry(t *testing.T) {
	f := q3fixture.New(t, q3fixture.Options{UTB: true})
	s := q3fixture.New(t, q3fixture.Options{After: f})
	require.True(t, s.UTB, "a chain stays UTB")
	h, err := f.NewHistory(t).VerifyEnvelope(f.Envelope)
	require.NoError(t, err)
	h, err = h.VerifyEnvelope(s.Envelope)
	require.NoError(t, err)
	chain, err := h.UTBUnsigned()
	require.NoError(t, err)
	require.Len(t, chain, 3)
	for i, fx := range []*q3fixture.Fixture{f, s} {
		want, err := chain[i+1].SigBytes()
		require.NoError(t, err)
		require.Equal(t, want, []byte(fx.Proof.CommitQC.UTB.Unsigned), "the endorsement of epoch %d is the entry of the history", i+2)
	}
}

// A chain that endorses final handoffs accepts an activation, new or as a reference to one it holds, only with the later endorsement certificate, and only
// when that is of the entry the history derives. The signed entry itself is the ordinary one.
func TestUTBFinalHistoryNeedsTheEndorsementOfItsOwnEntry(t *testing.T) {
	first := q3fixture.New(t, q3fixture.Options{UTBFinal: true})
	second := q3fixture.New(t, q3fixture.Options{After: first})
	require.True(t, second.UTBFinal)
	genesis := first.NewHistory(t)
	one, err := genesis.VerifyEnvelope(first.Envelope)
	require.NoError(t, err)
	two, err := one.VerifyEnvelope(second.Envelope)
	require.NoError(t, err)
	chain, err := two.UTBUnsigned()
	require.NoError(t, err)

	for _, tc := range []struct {
		f      *q3fixture.Fixture
		before *q3format.History
	}{{first, genesis}, {second, one}} {
		raw, err := utb.Signed(tc.f.Proof.Endorsement.UTB.Unsigned, tc.f.Proof.Endorsement.UTB.Signatures)
		require.NoError(t, err)
		signed := &types.RootTrustBaseV2{}
		require.NoError(t, types.Cbor.Unmarshal(raw, signed))
		require.NoError(t, signed.VerifySuccessor(chain[tc.f.Claim.Epoch-2]), "the verification of released SDKs, under the old committee")

		link := func(change func(p *handoff.OldCommitProof)) q3format.Envelope {
			var p handoff.OldCommitProof
			require.NoError(t, types.Cbor.Unmarshal(tc.f.ProofBytes, &p))
			change(&p)
			l := tc.f.Envelope.Links[len(tc.f.Envelope.Links)-1]
			l.Proof, err = types.Cbor.Marshal(p)
			require.NoError(t, err)
			e := tc.f.Envelope
			e.Links = []q3format.Link{l}
			return e
		}
		withoutE := link(func(p *handoff.OldCommitProof) { p.Endorsement = nil })
		// a real quorum of the old committee under an entry the handoff does not imply: what a history without the comparison would take
		otherEntry := link(func(p *handoff.OldCommitProof) {
			other := *chain[tc.f.Claim.Epoch-1]
			other.EpochStart++
			unsigned, err := other.SigBytes()
			require.NoError(t, err)
			p.Endorsement.UTB.Unsigned = unsigned
			for _, n := range tc.f.OldNodes {
				id := n.PeerConf.ID.String()
				if _, ok := p.Endorsement.UTB.Signatures[id]; ok {
					p.Endorsement.UTB.Signatures[id], err = n.Signer.SignBytes(unsigned)
					require.NoError(t, err)
				}
			}
		})
		for name, h := range map[string]*q3format.History{"a new activation": tc.before, "a retained one": two} {
			_, err = h.VerifyEnvelope(withoutE)
			require.ErrorIs(t, err, handoff.ErrNotEndorsed, name)
			_, err = h.VerifyEnvelope(otherEntry)
			require.ErrorIs(t, err, handoff.ErrProof, name)
			require.ErrorIs(t, err, votesig.ErrUTB, name)
			_, err = h.VerifyEnvelope(link(func(*handoff.OldCommitProof) {}))
			require.NoError(t, err, name)
		}
	}
}

// On a chain of the amended revision 4 the history holds the verified body and both proofs but no state at H. It keeps the endorsed entry as an unopened
// commitment: the 32-byte state field comes from the signed bytes, every other field is derived and compared, the predecessor link included, and the
// body's state summary never stands in for it. Two activations follow each other; a forged commitment, a wrong field or a summary is refused.
func TestCheckpointHistoryKeepsTheEndorsedCommitment(t *testing.T) {
	first := q3fixture.New(t, q3fixture.Options{Checkpoint: true})
	second := q3fixture.New(t, q3fixture.Options{After: first})
	require.True(t, second.Checkpoint)
	require.True(t, first.Protocol().Checkpoint())
	genesis := first.NewHistory(t)
	one, err := genesis.VerifyEnvelope(first.Envelope)
	require.NoError(t, err)
	two, err := one.VerifyEnvelope(second.Envelope)
	require.NoError(t, err)
	chain, err := two.UTBUnsigned()
	require.NoError(t, err)
	require.Len(t, chain, 3)
	for i, fx := range []*q3fixture.Fixture{first, second} {
		got, err := chain[i+1].SigBytes()
		require.NoError(t, err)
		require.Equal(t, []byte(fx.Proof.Endorsement.UTB.Unsigned), got, "the endorsed entry of epoch %d", i+2)
		require.Len(t, chain[i+1].StateHash, 32)
		require.NotEqual(t, fx.Body.StateSummary, []byte(chain[i+1].StateHash), "never the body's state summary")
		id, err := chain[i].EntryID()
		require.NoError(t, err)
		require.Equal(t, id[:], []byte(chain[i+1].PreviousEntryID))
	}

	// the endorsement of another entry: the other fields are derived, so only a commitment can differ, and a commitment the old committee did not sign is
	// refused by the signatures
	endorse := func(change func(e *types.RootTrustBaseV2)) q3format.Envelope {
		var p handoff.OldCommitProof
		require.NoError(t, types.Cbor.Unmarshal(first.ProofBytes, &p))
		e := *chain[1]
		change(&e)
		unsigned, err := e.SigBytes()
		require.NoError(t, err)
		utbCert := *p.Endorsement.UTB
		utbCert.Unsigned = unsigned
		endorsement := *p.Endorsement
		endorsement.UTB = &utbCert
		p.Endorsement = &endorsement
		env := first.Envelope
		env.Links = append([]q3format.Link(nil), env.Links...)
		l := env.Links[len(env.Links)-1]
		l.Proof, err = types.Cbor.Marshal(p)
		require.NoError(t, err)
		env.Links[len(env.Links)-1] = l
		return env
	}
	for name, change := range map[string]func(e *types.RootTrustBaseV2){
		"the body's state summary":   func(e *types.RootTrustBaseV2) { e.StateHash = first.Body.StateSummary },
		"another commitment":         func(e *types.RootTrustBaseV2) { e.StateHash = make([]byte, 32) },
		"no commitment":              func(e *types.RootTrustBaseV2) { e.StateHash = nil },
		"a commitment of 31 bytes":   func(e *types.RootTrustBaseV2) { e.StateHash = e.StateHash[:31] },
		"another activation round":   func(e *types.RootTrustBaseV2) { e.EpochStart++ },
		"another predecessor":        func(e *types.RootTrustBaseV2) { e.PreviousEntryID = make([]byte, 32) },
		"another change-record hash": func(e *types.RootTrustBaseV2) { e.ChangeRecordHash = make([]byte, 32) },
	} {
		_, err := genesis.VerifyEnvelope(endorse(change))
		require.ErrorIs(t, err, q3format.ErrActivation, name)
	}
}

// The entries UTBUnsigned returns are the caller's: changing the returned tip, its commitment bytes included, changes neither a later export nor the
// predecessor a genuine next activation is compared with.
func TestCheckpointHistoryExportsCopies(t *testing.T) {
	first := q3fixture.New(t, q3fixture.Options{Checkpoint: true})
	second := q3fixture.New(t, q3fixture.Options{After: first})
	one, err := first.NewHistory(t).VerifyEnvelope(first.Envelope)
	require.NoError(t, err)
	chain, err := one.UTBUnsigned()
	require.NoError(t, err)
	tip := chain[len(chain)-1]
	want, err := tip.SigBytes()
	require.NoError(t, err)
	tip.StateHash[0] ^= 0xff
	tip.PreviousEntryID[0] ^= 0xff
	tip.RootNodes[0].SigKey[0] ^= 0xff
	tip.EpochStart++
	again, err := one.UTBUnsigned()
	require.NoError(t, err)
	got, err := again[len(again)-1].SigBytes()
	require.NoError(t, err)
	require.Equal(t, want, got, "the history still exports the entry it verified")
	entry, err := one.UTBEntry(tip.Epoch)
	require.NoError(t, err)
	got, err = entry.SigBytes()
	require.NoError(t, err)
	require.Equal(t, want, got)
	entry.StateHash[0] ^= 0xff
	_, err = one.VerifyEnvelope(second.Envelope)
	require.NoError(t, err, "the next activation extends the entry the history verified")
}

// UTBEntry reads one epoch: the genesis entry built from its projection, or the entry the history kept when it minted the epoch. It is the entry
// UTBUnsigned exports for that epoch, for a chain of the checkpoint profile and for one of the final-handoff rule alike, and an unknown epoch is
// ErrUnknownEpoch.
func TestUTBEntryIsTheExportedEntryOfOneEpoch(t *testing.T) {
	for name, o := range map[string]q3fixture.Options{"amended revision 4": {Checkpoint: true}, "revision 3": {UTBFinal: true}} {
		first := q3fixture.New(t, o)
		second := q3fixture.New(t, q3fixture.Options{After: first})
		h, err := first.NewHistory(t).VerifyEnvelope(second.Envelope)
		require.NoError(t, err, name)
		chain, err := h.UTBUnsigned()
		require.NoError(t, err, name)
		require.Len(t, chain, 3, name)
		for _, want := range chain {
			got, err := h.UTBEntry(want.Epoch)
			require.NoError(t, err, name)
			require.Equal(t, want, got, "%s: epoch %d", name, want.Epoch)
		}
		_, err = h.UTBEntry(4)
		require.ErrorIs(t, err, q3format.ErrUnknownEpoch, name)
	}
}
