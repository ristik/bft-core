package checkpoint_test

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

// deploymentOf is the auditor's own view: the pins and genesis files from its release, not from any evidence source.
func deploymentOf(t *testing.T, f *fixture) checkpoint.Deployment {
	t.Helper()
	root := rootGenesisOf(t, f.trusted)
	return checkpoint.Deployment{
		Pins:    checkpoint.Pins{GenesisEntryID: entryID(t, f.genesis), ConfigID: checkpoint.Config(uint64(network), root).Identity()},
		Genesis: f.trusted, GenesisEntry: f.genesis, Scheme: votesig.SchemeLegacy,
	}
}

// The independent auditor: export one bounded sidecar, import it, and open it against the auditor's own pin. Nothing a source says is trusted.
func TestAnAuditorOpensASidecarAgainstItsPin(t *testing.T) {
	f := newFixture(t)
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

	opened, err := checkpoint.OpenEvidence(deploymentOf(t, f), f.previous, f.entry, raw, checkpoint.Limits{})
	require.NoError(t, err)
	require.Equal(t, f.desc, opened.Descriptor, "the opened descriptor is the one the entry names")
	require.Equal(t, entryID(t, f.entry), opened.EntryID)
	require.Equal(t, uint64(blockNumber), opened.BlockNumber)
	require.Equal(t, uint64(blockTime), opened.BlockTime)
	require.Equal(t, checkpoint.Digest(raw), opened.Digest, "the file digest is for transfer only")
	require.Equal(t, uint64(1), opened.PreviousEpoch)
	require.Equal(t, checkpoint.Checkpoint, opened.Profile)

	// a byte of the object changed: refused, and the reason names the evidence rather than a peer
	bad := bytes.Clone(raw)
	bad[len(bad)/2] ^= 1
	_, err = checkpoint.OpenEvidence(deploymentOf(t, f), f.previous, f.entry, bad, checkpoint.Limits{})
	require.Error(t, err)

	// another successor entry: it does not extend the predecessor, and no evidence can make it the entry of this handoff
	other := *f.entry
	other.Epoch = f.entry.Epoch + 1
	_, err = checkpoint.OpenEvidence(deploymentOf(t, f), f.previous, &other, raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrEvidence)
	require.Contains(t, err.Error(), "does not extend the predecessor")

	// a deployment the auditor did not pin: the profile cannot be derived
	foreign := deploymentOf(t, f)
	foreign.Pins.ConfigID[0] ^= 1
	_, err = checkpoint.OpenEvidence(foreign, f.previous, f.entry, raw, checkpoint.Limits{})
	require.ErrorIs(t, err, checkpoint.ErrProfile)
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
