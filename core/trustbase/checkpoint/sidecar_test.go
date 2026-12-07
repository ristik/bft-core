package checkpoint_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
	"github.com/unicitynetwork/bft-go-base/types"
)

// deploymentOf is the auditor's own view: the pins and genesis files from its release, not from any evidence source.
func deploymentOf(t *testing.T, f *fixture) checkpoint.Deployment {
	t.Helper()
	root := rootGenesisOf(t, f.trusted)
	return checkpoint.Deployment{
		Pins:    checkpoint.Pins{GenesisEntryID: entryID(t, f.genesis), ConfigID: checkpoint.Config(uint64(network), root).Identity()},
		Genesis: f.trusted, GenesisEntry: f.genesis,
	}
}

// historyOf is the chain of entries the auditor verified from its own pin: the genesis entry, the outgoing epoch's and the successor's.
func historyOf(t *testing.T, d checkpoint.Deployment, entries ...*types.RootTrustBaseV2) *checkpoint.History {
	t.Helper()
	h, err := checkpoint.VerifyHistory(d.Pins, entries)
	require.NoError(t, err)
	return h
}

// The independent auditor: export one bounded sidecar, import it, and open it against the auditor's own pin. Nothing a source says is trusted.
func TestAnAuditorOpensASidecarAgainstItsPin(t *testing.T) {
	// the amended tuple pins signing scheme 2, so the auditor's own deployment opens a scheme-2 proof
	f := newFixtureOf(t, options{scheme2: true})
	d := deploymentOf(t, f)
	h := historyOf(t, d, f.genesis, f.previous, f.entry)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	require.Less(t, len(raw), checkpoint.DefaultLimits().MaxTotal)

	back, err := checkpoint.Import(raw, checkpoint.Limits{})
	require.NoError(t, err)
	require.Equal(t, f.evidence.Descriptor, back.Descriptor)
	require.Equal(t, f.evidence.TRHash, back.TRHash)
	require.Equal(t, f.evidence.Header, back.Header)
	// the structured parts carry cached verifiers and are compared by their encoding
	for name, pair := range map[string][2]any{
		"commit proof":  {f.evidence.Commit, back.Commit},
		"configuration": {f.evidence.Config, back.Config},
		"input record":  {f.evidence.InputRecord, back.InputRecord},
		"shard path":    {f.evidence.ShardTree, back.ShardTree},
		"Unicity path":  {f.evidence.UnicityTree, back.UnicityTree},
	} {
		want, err := types.Cbor.Marshal(pair[0])
		require.NoError(t, err)
		got, err := types.Cbor.Marshal(pair[1])
		require.NoError(t, err)
		require.Equal(t, want, got, name)
	}

	opened, err := checkpoint.OpenEvidence(d, h, raw, checkpoint.Limits{})
	require.NoError(t, err)
	require.Equal(t, f.desc, opened.Descriptor, "the opened descriptor is the one the entry names")
	require.Equal(t, entryID(t, f.entry), opened.EntryID)
	require.Equal(t, uint64(blockNumber), opened.BlockNumber)
	require.Equal(t, uint64(blockTime), opened.BlockTime)
	require.Equal(t, checkpoint.Digest(raw), opened.Digest, "the file digest is for transfer only")
	require.Equal(t, uint64(2), opened.PreviousEpoch)
	require.Equal(t, checkpoint.Checkpoint, opened.Profile)

	// a byte of the object changed: refused, and the reason names the evidence rather than a peer
	bad := bytes.Clone(raw)
	bad[len(bad)/2] ^= 1
	_, err = checkpoint.OpenEvidence(d, h, bad, checkpoint.Limits{})
	require.Error(t, err)

	// the object is for a successor epoch the authenticated history does not reach: refused before any proof is looked at
	short := historyOf(t, d, f.genesis, f.previous)
	_, err = checkpoint.OpenEvidence(d, short, raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEntry)
	require.Contains(t, err.Error(), "does not hold the successor entry")

	// a deployment the auditor did not pin: the profile cannot be derived
	foreign := deploymentOf(t, f)
	foreign.Pins.ConfigID[0] ^= 1
	_, err = checkpoint.OpenEvidence(foreign, historyOf(t, checkpoint.Deployment{Pins: foreign.Pins, Genesis: f.trusted, GenesisEntry: f.genesis},
		f.genesis, f.previous, f.entry), raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrProfile)

	// a history verified against another pin is not the auditor's, whatever it holds
	other := deploymentOf(t, f)
	other.Pins.GenesisEntryID[0] ^= 1
	_, err = checkpoint.OpenEvidence(other, h, raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEntry)
	require.Contains(t, err.Error(), "verified against another pin")

	// no history at all: the entries whose proofs are checked must come from somewhere the auditor authenticated
	_, err = checkpoint.OpenEvidence(d, nil, raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEntry)
}

// Every declared length is refused against its bound before its bytes are read, and a part that claims more than the object holds is truncated,
// not allocated.
func TestSidecarRefusesOversizedPartsBeforeReadingThem(t *testing.T) {
	f := newFixture(t)

	// a header over its own bound
	_, err := checkpoint.Export(f.evidence, checkpoint.Limits{MaxHeader: 8})
	require.ErrorIs(t, err, checkpoint.ErrBounds)
	require.Contains(t, err.Error(), "header")

	// the whole object over its bound
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	_, err = checkpoint.Import(raw, checkpoint.Limits{MaxTotal: len(raw) - 1})
	require.ErrorIs(t, err, checkpoint.ErrBounds)

	// a declared part larger than its bound, with no bytes behind it: a small object that names a huge one
	claims := sidecarClaiming(1 << 30)
	require.Less(t, len(claims), 200, "the object itself is small")
	_, err = checkpoint.Import(claims, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrBounds)
	require.Contains(t, err.Error(), "declares")

	// a declared part inside its bound but beyond the object: truncated
	_, err = checkpoint.Import(sidecarClaiming(60_000), checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEncoding)
}

// sidecarClaiming is a well-formed sidecar prefix whose last part declares n bytes and carries none.
func sidecarClaiming(n uint32) []byte {
	prefix := canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text(checkpoint.EvidenceDomain), canonicalcbor.Uint(checkpoint.EvidenceVersion),
		canonicalcbor.Bytes([]byte{1}), canonicalcbor.Bytes([]byte{1}), canonicalcbor.Bytes([]byte{1}), canonicalcbor.Bytes([]byte{1}),
		canonicalcbor.Bytes(rep(0x01)), canonicalcbor.Bytes([]byte{1}), canonicalcbor.Bytes([]byte{1}), canonicalcbor.Bytes([]byte{1})})
	// the tenth item is the one-byte placeholder 0x41 0x01 at the end: replace it with a head that declares n bytes (0x5a: 4-byte length)
	return append(prefix[:len(prefix)-2], 0x5a, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
}

// An interrupted export or import is a partial object: every truncation is refused, and nothing is accepted that is not one sidecar.
func TestSidecarRefusesEveryTruncationAndTrailingBytes(t *testing.T) {
	f := newFixture(t)
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	for n := range raw {
		_, err := checkpoint.Import(raw[:n], checkpoint.Limits{})
		require.Error(t, err, "truncated to %d of %d bytes", n, len(raw))
	}
	_, err = checkpoint.Import(append(bytes.Clone(raw), 0), checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrSidecar)
	_, err = checkpoint.Import(nil, checkpoint.Limits{})
	require.Error(t, err)

	// another domain or version is named as such, not as a malformed one
	wrong := bytes.Clone(raw)
	copy(wrong[2:], "X")
	_, err = checkpoint.Import(wrong, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrSidecar)

	// a valid object with trailing bytes inside a part is not the canonical encoding
	_, err = checkpoint.Import(sidecarClaiming(0), checkpoint.Limits{})
	require.Error(t, err)
}

func FuzzImport(f *testing.F) {
	fixture := newFixture(&testing.T{})
	raw, err := checkpoint.Export(fixture.evidence, checkpoint.Limits{})
	if err == nil {
		f.Add(raw)
	}
	f.Add(sidecarClaiming(1 << 20))
	f.Fuzz(func(t *testing.T, raw []byte) {
		e, err := checkpoint.Import(raw, checkpoint.Limits{})
		if err != nil {
			return
		}
		again, err := checkpoint.Export(e, checkpoint.Limits{})
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("accepted %x, exports as %x (%v)", raw, again, err)
		}
	})
}

// A chain that is entirely self-consistent but is not the pinned one cannot be opened. The object's proofs name the committee that signed them, so a
// forger can supply a committee of its own; what stops it is that the entries whose proofs are checked come from the auditor's verified history, which
// starts at the pinned genesis entry. Before this rule the entries were files handed over with the object, and such a chain opened.
func TestAnOpenerRefusesAChainThatIsSelfConsistentButNotThePinnedOne(t *testing.T) {
	genuine := newFixtureOf(t, options{scheme2: true})
	foreign := newFixtureOf(t, options{scheme2: true, members: utbchain.Committee(t, 10, 11, 12, 13)})
	require.NotEqual(t, entryID(t, genuine.genesis), entryID(t, foreign.genesis), "the two chains are unrelated")

	// the foreign evidence is internally sound: its own outgoing committee really did sign this handoff of its own successor
	raw, err := checkpoint.Export(foreign.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	_, err = checkpoint.Verify(checkpoint.Trust{Profile: checkpoint.Checkpoint, Previous: foreign.previous, Entry: foreign.entry, Signing: foreign.signing},
		foreign.evidence)
	require.NoError(t, err, "the proofs of a foreign chain are consistent: that is exactly why the entries must be authenticated")

	// the auditor's deployment refuses it, whether the foreign history is verified against its own pin or offered as a bare chain
	auditor := deploymentOf(t, genuine)
	foreignDeployment := deploymentOf(t, foreign)
	_, err = checkpoint.OpenEvidence(auditor, historyOf(t, foreignDeployment, foreign.genesis, foreign.previous, foreign.entry), raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEntry)
	require.Contains(t, err.Error(), "verified against another pin")

	// and against the auditor's own history the object's descriptor is not the one that chain's entry names, so no proof can make it so
	_, err = checkpoint.OpenEvidence(auditor, historyOf(t, auditor, genuine.genesis, genuine.previous, genuine.entry), raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEntry)
	require.Contains(t, err.Error(), "not what the trust-base entry names")

	// a history with a gap is refused rather than filled in from the object
	_, err = checkpoint.VerifyHistory(auditor.Pins, []*types.RootTrustBaseV2{genuine.genesis, genuine.entry})
	require.ErrorIs(t, err, checkpoint.ErrEntry)
	require.Contains(t, err.Error(), "gap")
}

// The signing rules of a proof are the pinned tuple's, not a separate argument: the amended tuple pins scheme 2, so a scheme-1 proof is refused under it
// and there is no setting a caller could pass to accept it.
func TestTheSigningRulesAreThePinnedTuples(t *testing.T) {
	amended := newFixtureOf(t, options{scheme2: true})
	d := deploymentOf(t, amended)
	signing, err := checkpoint.SigningConfig(d)
	require.NoError(t, err)
	require.Equal(t, votesig.SchemeDomainBound, signing.Scheme, "the amended revision-4 tuple pins scheme 2")
	require.Equal(t, rootGenesisOf(t, amended.trusted), signing.Genesis, "a scheme-2 signature is bound to the pinned genesis identity")

	// the profile and the signing rules come from one resolution of the pin: a pin of another tuple is refused, not silently verified with other rules
	foreign := d
	foreign.Pins.ConfigID[0] ^= 1
	_, err = checkpoint.SigningConfig(foreign)
	require.ErrorIs(t, err, checkpoint.ErrProfile)

	// a genuine scheme-1 handoff does not verify under the amended pin's rules
	legacy := newFixtureOf(t, options{})
	_, err = checkpoint.Verify(checkpoint.Trust{Profile: checkpoint.Checkpoint, Previous: legacy.previous, Entry: legacy.entry, Signing: signing},
		legacy.evidence)
	require.ErrorIs(t, err, checkpoint.ErrEvidence)

	// and the amended handoff does, with the same derived rules
	_, err = checkpoint.Verify(checkpoint.Trust{Profile: checkpoint.Checkpoint, Previous: amended.previous, Entry: amended.entry, Signing: signing},
		amended.evidence)
	require.NoError(t, err)
}

// The verified history is the auditor's own: a caller cannot change the committee a later open checks against, either through the entry it handed in or
// through one it got back. Before this the history kept the caller's pointers, so a change after verification silently became the committee of record.
func TestTheVerifiedHistoryIsTheAuditorsOwnCopy(t *testing.T) {
	f := newFixtureOf(t, options{scheme2: true})
	d := deploymentOf(t, f)
	h := historyOf(t, d, f.genesis, f.previous, f.entry)
	epoch := f.entry.Epoch

	kept, ok := h.Entry(epoch)
	require.True(t, ok)
	require.Equal(t, f.entry.RootNodes[0].NodeID, kept.RootNodes[0].NodeID)

	// changing the entry that was handed in does not change the history
	f.entry.RootNodes[0].NodeID = "another-node"
	f.entry.RootNodes[0].Stake = 99
	after, ok := h.Entry(epoch)
	require.True(t, ok)
	require.NotEqual(t, "another-node", after.RootNodes[0].NodeID)
	require.NotEqual(t, uint64(99), after.RootNodes[0].Stake)

	// and changing an entry that came back does not either
	after.RootNodes[0].NodeID = "a-third-node"
	again, ok := h.Entry(epoch)
	require.True(t, ok)
	require.NotEqual(t, "a-third-node", again.RootNodes[0].NodeID)

	// the handoff still opens against the committee that was verified, not the one the caller changed afterwards
	raw, err := checkpoint.Export(f.evidence, checkpoint.Limits{})
	require.NoError(t, err)
	_, err = checkpoint.OpenEvidence(d, h, raw, checkpoint.Limits{})
	require.NoError(t, err)
}
