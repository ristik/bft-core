package cmd

import (
	"context"
	"crypto"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"
	"go.etcd.io/bbolt"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	utb "github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	testobserve "github.com/unicitynetwork/bft-core/internal/testutils/observability"
	tbutil "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
)

type custodyHomeKind int

const (
	homeIncumbent custodyHomeKind = iota // an ordinary root with signing state and its key in keys.json
	homeFollower                         // checkpoint-started, keys.json with the transport key only
)

type custodyOpts struct {
	kind   custodyHomeKind
	named  bool // the generation's genesis names the node key
	legacy bool // an incumbent store that never adopted the proposal fence
	fresh  bool // an incumbent store that never voted
	// noRegistry is a follower store of a chain without a validator registry
	noRegistry bool
}

// custodyGen is one test generation: a genesis trust base whose UTB genesis entry is the generation, written as a file every home uses.
type custodyGen struct {
	tb   *types.RootTrustBaseV1
	file string
	id   string
}

func newCustodyGen(t *testing.T, keys *KeyConf) custodyGen {
	t.Helper()
	otherKeys := testKeys(t)
	other, err := otherKeys.Signer()
	require.NoError(t, err)
	otherVerifier, err := other.Verifier()
	require.NoError(t, err)
	otherID, err := otherKeys.NodeID()
	require.NoError(t, err)
	nodeSigner, err := keys.Signer()
	require.NoError(t, err)
	nodeVerifier, err := nodeSigner.Verifier()
	require.NoError(t, err)
	id, err := keys.NodeID()
	require.NoError(t, err)
	roster := []*types.NodeInfo{tbutil.NewNodeInfoFromVerifier(t, otherID.String(), otherVerifier), tbutil.NewNodeInfoFromVerifier(t, id.String(), nodeVerifier)}
	tb, err := types.NewTrustBase(5, roster, types.WithEpoch(1), types.WithEpochStart(1))
	require.NoError(t, err)
	require.NoError(t, tb.Sign(otherID.String(), other))
	require.NoError(t, tb.Sign(id.String(), nodeSigner))
	entry, err := utb.BuildUnsigned(nil, utb.FromProjection(tb))
	require.NoError(t, err)
	raw, err := entry.MarshalCBOR()
	require.NoError(t, err)
	entryID, err := entry.EntryID()
	require.NoError(t, err)
	file := filepath.Join(t.TempDir(), "utb-genesis.cbor")
	require.NoError(t, os.WriteFile(file, raw, 0o600))
	return custodyGen{tb: tb, file: file, id: "0x" + hex.EncodeToString(entryID[:])}
}

// newCustodyHome builds a home of the generation: keys.json, the genesis trust base and a root database.
func newCustodyHome(t *testing.T, keys *KeyConf, g custodyGen, o custodyOpts) string {
	t.Helper()
	return newCustodyHomeIn(t, t.TempDir(), keys, g, o)
}

// newCustodyHomeIn is newCustodyHome in an existing directory.
func newCustodyHomeIn(t *testing.T, home string, keys *KeyConf, g custodyGen, o custodyOpts) string {
	t.Helper()
	kc := *keys
	if o.kind == homeFollower {
		kc.SigKey = Key{}
	}
	require.NoError(t, util.WriteJsonFile(filepath.Join(home, keyConfFileName), &kc))
	tbDB, err := boltdb.New(filepath.Join(home, trustBaseDBFileName))
	require.NoError(t, err)
	store, err := trustbase.NewTrustBaseStore(tbDB, logger.New(t))
	require.NoError(t, err)
	require.NoError(t, store.Store(g.tb))
	require.NoError(t, tbDB.Close())

	db, err := storage.NewBoltStorage(filepath.Join(home, rootDBFileName))
	require.NoError(t, err)
	switch o.kind {
	case homeFollower:
		// started from the generation's genesis entry: an entry of the history the home's custody is bound to
		entryID, err := parseCustodyHash("utb-genesis-id", g.id)
		require.NoError(t, err)
		require.NoError(t, db.MarkCheckpointFollower(entryID))
		// the committed state of a chain with a validator registry, which custody needs
		var pins storage.GenesisPins
		if !o.noRegistry {
			pins.Registry, err = rootregistry.GenesisRootState(1, 2).Encode()
			require.NoError(t, err)
		}
		block, err := storage.NewGenesisBlock(5, crypto.SHA256, pins, storage.ProfileHandoff)
		require.NoError(t, err)
		require.NoError(t, db.WriteBlock(block, true))
	case homeIncumbent:
		if !o.fresh {
			require.NoError(t, db.SetHighestQcRound(1, 5))
			require.NoError(t, errOf(db.RecordSignedDecision(storage.DecisionVote, 1, 5, []byte("s"), []byte("m"))))
		}
		require.NoError(t, db.FenceLegacyProposals(1))
	}
	require.NoError(t, db.Close())
	if o.legacy {
		// a store written by an executable that predates the proposal record
		raw, err := bbolt.Open(filepath.Join(home, rootDBFileName), 0o600, nil)
		require.NoError(t, err)
		require.NoError(t, raw.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("safety")).Delete([]byte("proposal")) }))
		require.NoError(t, raw.Close())
	}
	return home
}

func custody(t *testing.T, home string, args ...string) (string, error) {
	t.Helper()
	full := append([]string{"root-node", "signer-custody", args[0], "--home", home}, args[1:]...)
	return runCLI(t, full...)
}

func custodyHomeID(t *testing.T, home string) string {
	t.Helper()
	out, err := custody(t, home, "home-id")
	require.NoError(t, err)
	return strings.TrimSpace(out)
}

// custodyDest prepares a home's import and returns its destination.
func custodyDest(t *testing.T, home string) string {
	t.Helper()
	out, err := custody(t, home, "import-prepare")
	require.NoError(t, err)
	return strings.TrimSpace(out)
}

func custodyReportOf(t *testing.T, out string) map[string]any {
	t.Helper()
	var r map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &r), out)
	return r
}

func testKeys(t *testing.T) *KeyConf {
	t.Helper()
	k, err := generateKeys()
	require.NoError(t, err)
	return k
}

func export(t *testing.T, g custodyGen, home, to, out string) (string, error) {
	return custody(t, home, "export", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--to", to, "--out", out)
}

func transferredTo(t *testing.T, home string) [32]byte {
	t.Helper()
	db, err := storage.NewBoltStorage(filepath.Join(home, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	got, err := db.SignerTransferred()
	require.NoError(t, err)
	return got
}

func TestSignerCustodyHomeIDIsTheFence(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	first := custodyHomeID(t, home)
	require.Regexp(t, `^0x[0-9a-f]{64}$`, first)
	require.Equal(t, first, custodyHomeID(t, home))
	require.FileExists(t, filepath.Join(home, signerjournal.FenceFile))
	other := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	require.NotEqual(t, first, custodyHomeID(t, other))
}

// The returning path: the key leaves the ordinary home with its signing state, sealed to the destination, and keys.json no longer holds it.
func TestSignerCustodyReturningPathEndToEnd(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	dst := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	dstID := custodyDest(t, dst)
	pkg := filepath.Join(t.TempDir(), "pkg")

	out, err := export(t, g, old, dstID, pkg)
	require.NoError(t, err)
	exp := custodyReportOf(t, out)
	require.Equal(t, dstID, exp["destination"])
	require.EqualValues(t, 1, exp["decisions"])
	require.Equal(t, dstID, "0x"+hex.EncodeToString(func() []byte { d := transferredTo(t, old); return d[:] }()))
	holds, err := holdsConsensusKey(filepath.Join(old, keyConfFileName))
	require.NoError(t, err)
	require.False(t, holds, "the exported key is in no file of the source home")
	first, err := os.ReadFile(pkg)
	require.NoError(t, err)

	// a resumed export writes the same package; another destination is refused
	again := filepath.Join(t.TempDir(), "again")
	_, err = export(t, g, old, dstID, again)
	require.NoError(t, err)
	second, err := os.ReadFile(again)
	require.NoError(t, err)
	require.Equal(t, first, second)
	otherID := custodyDest(t, newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower}))
	_, err = export(t, g, old, otherID, pkg+"2")
	require.Error(t, err)
	require.NoFileExists(t, pkg+"2")

	out, err = custody(t, dst, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.NoError(t, err)
	imp := custodyReportOf(t, out)
	require.Equal(t, "returning", imp["mode"])
	require.Equal(t, false, imp["gate"])
	require.Equal(t, custodyHomeID(t, dst), imp["home"], "the home identity, not the one-time destination")

	status, err := custody(t, dst, "status")
	require.NoError(t, err)
	st := custodyReportOf(t, status)
	require.Equal(t, "holding", st["fence"].(map[string]any)["state"])
	require.Equal(t, "returning", st["journal"].(map[string]any)["mode"])

	// imported once
	_, err = custody(t, dst, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.ErrorIs(t, err, signerjournal.ErrConsumed)

	// the destination moves the key on: its journal is the source now, and the package names the next home
	next := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	nextPkg := filepath.Join(t.TempDir(), "next")
	_, err = export(t, g, dst, custodyDest(t, next), nextPkg)
	require.NoError(t, err)
	_, err = custody(t, next, "import", "--utb-genesis-id", g.id, "--package", nextPkg)
	require.NoError(t, err)
	_, err = custody(t, dst, "gate", "--utb-genesis-id", g.id, "--disable")
	require.ErrorIs(t, err, signerjournal.ErrTransferred)

	// a custody home with an uncleared signing conflict issues no journal package
	f := recordSourceFault(t, next)
	faulted := filepath.Join(t.TempDir(), "faulted")
	_, err = export(t, g, next, custodyDest(t, newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})), faulted)
	require.ErrorIs(t, err, ErrFaultedTransferSource)
	require.NoFileExists(t, faulted)
	clearSourceFault(t, next, f)
}

// recordSourceFault records a signing conflict beside a home's root store, as the running root would.
func recordSourceFault(t *testing.T, home string) rootSigningFault {
	t.Helper()
	path := filepath.Join(home, rootDBFileName)
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	defer db.Close()
	log, err := openSigningFaultLog(storage.SigningFaultsPath(path), db)
	require.NoError(t, err)
	return recordFault(t, log, rootSigningFault{Kind: "retained state", Epoch: 1, Round: 5})
}

func clearSourceFault(t *testing.T, home string, f rootSigningFault) {
	t.Helper()
	log, err := openSigningFaultLog(storage.SigningFaultsPath(filepath.Join(home, rootDBFileName)), nil)
	require.NoError(t, err)
	require.NoError(t, log.Clear(f.ID, "reviewed", time.Now()))
}

// Export checks its source before it touches anything (review P1: export can manufacture returning custody without the authoritative journal;
// P2: export can delete its authoritative input).
func TestSignerCustodyExportRefusals(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	dst := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	dstID := custodyDest(t, dst)

	t.Run("a checkpoint home without custody has nothing to transfer", func(t *testing.T) {
		follower := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
		_, err := export(t, g, follower, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorContains(t, err, "nothing to transfer")
		require.Zero(t, transferredTo(t, follower))
	})
	t.Run("the output names an input", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
		for _, in := range []string{signerjournal.FileName, signerjournal.FenceFile, rootDBFileName, keyConfFileName} {
			_, err := export(t, g, old, dstID, filepath.Join(old, in))
			require.Error(t, err, in)
		}
		require.Zero(t, transferredTo(t, old))
		holds, err := holdsConsensusKey(filepath.Join(old, keyConfFileName))
		require.NoError(t, err)
		require.True(t, holds)
	})
	t.Run("an existing output", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
		out := filepath.Join(t.TempDir(), "exists")
		require.NoError(t, os.WriteFile(out, []byte("keep"), 0o600))
		_, err := export(t, g, old, dstID, out)
		require.ErrorContains(t, err, "exists")
		kept, err := os.ReadFile(out)
		require.NoError(t, err)
		require.Equal(t, []byte("keep"), kept)
		require.Zero(t, transferredTo(t, old))
	})
	t.Run("a key the generation does not name for this identity", func(t *testing.T) {
		stranger := testKeys(t)
		home := newCustodyHome(t, stranger, g, custodyOpts{kind: homeIncumbent})
		_, err := export(t, g, home, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorContains(t, err, "names")
		require.Zero(t, transferredTo(t, home))
	})
	t.Run("another generation", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
		_, err := custody(t, old, "export", "--utb-genesis-id", "0x"+strings.Repeat("11", 32), "--utb-genesis", g.file, "--to", dstID,
			"--out", filepath.Join(t.TempDir(), "pkg"))
		require.Error(t, err)
		require.Zero(t, transferredTo(t, old))
	})
	t.Run("a fresh store that never voted", func(t *testing.T) {
		home := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent, fresh: true})
		_, err := export(t, g, home, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorIs(t, err, ErrStoreNotAuthoritative)
		require.Zero(t, transferredTo(t, home))
	})
	t.Run("a home that ran another deployment", func(t *testing.T) {
		other := newCustodyGen(t, keys) // the same key, in another generation with another roster
		home := newCustodyHome(t, keys, other, custodyOpts{kind: homeIncumbent})
		_, err := export(t, g, home, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorIs(t, err, ErrStoreNotAuthoritative)
		require.Zero(t, transferredTo(t, home))
	})
	t.Run("a source with an uncleared signing conflict", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
		f := recordSourceFault(t, old)
		_, err := export(t, g, old, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorIs(t, err, ErrFaultedTransferSource)
		require.Zero(t, transferredTo(t, old), "nothing is fenced or issued")
		holds, err := holdsConsensusKey(filepath.Join(old, keyConfFileName))
		require.NoError(t, err)
		require.True(t, holds)

		// cleared by the operator: the key may move
		clearSourceFault(t, old, f)
		_, err = export(t, g, old, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.NoError(t, err)
	})
	t.Run("a source whose record cannot be read", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
		recordSourceFault(t, old)
		require.NoError(t, os.Remove(storage.SigningFaultsPath(filepath.Join(old, rootDBFileName))))
		_, err := export(t, g, old, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorIs(t, err, ErrFaultedTransferSource, "a record the database names and that is gone is not a clearance")
		require.Zero(t, transferredTo(t, old))
	})
	t.Run("a resumed export after a conflict was recorded", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
		_, err := export(t, g, old, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.NoError(t, err)
		recordSourceFault(t, old)
		_, err = export(t, g, old, dstID, filepath.Join(t.TempDir(), "again"))
		require.ErrorIs(t, err, ErrFaultedTransferSource, "the recorded package is not issued again")
	})
	t.Run("a store that never adopted the proposal fence", func(t *testing.T) {
		old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent, legacy: true})
		_, err := export(t, g, old, dstID, filepath.Join(t.TempDir(), "pkg"))
		require.ErrorIs(t, err, storage.ErrLegacyProposalStore)
		require.Zero(t, transferredTo(t, old))
	})
}

func TestSignerCustodyImportRefusals(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	follower := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	third := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	custodyDest(t, follower)

	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err := export(t, g, old, custodyDest(t, third), pkg)
	require.NoError(t, err)

	// a package sealed to another home
	_, err = custody(t, follower, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.ErrorIs(t, err, signerjournal.ErrTransferDestination)
	require.NoFileExists(t, filepath.Join(follower, signerjournal.FileName))

	// a custody home whose keys.json holds a consensus key
	withKey := filepath.Join(third, keyConfFileName)
	require.NoError(t, util.WriteJsonFile(withKey, keys))
	_, err = custody(t, third, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.ErrorIs(t, err, ErrCustodyKeyInKeyConf)

	// a home that is not checkpoint-started
	nonFollower := newCustodyHome(t, testKeys(t), g, custodyOpts{kind: homeFollower})
	db, err := storage.NewBoltStorage(filepath.Join(nonFollower, rootDBFileName))
	require.NoError(t, err)
	require.NoError(t, db.Close())
	incumbent := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	kc := *keys
	kc.SigKey = Key{}
	require.NoError(t, util.WriteJsonFile(filepath.Join(incumbent, keyConfFileName), &kc))
	_, err = custody(t, incumbent, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.ErrorContains(t, err, "checkpoint-started")
}

// A first-use key is generated inside the fence: it exists nowhere else (review P1: an older boundary can reclassify a returning key as
// first-use).
func TestSignerCustodyInitFirstUse(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("enrollment of a new validator key"), 0o600))
	first := func(home string, extra ...string) (string, error) {
		return custody(t, home, append([]string{"init-first-use", "--utb-genesis-id", g.id, "--statement", statement}, extra...)...)
	}

	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	_, err := first(home)
	require.ErrorContains(t, err, "--utb-genesis is required")
	out, err := first(home, "--utb-genesis", g.file)
	require.NoError(t, err)
	r := custodyReportOf(t, out)
	require.Equal(t, "first-use", r["mode"])
	require.EqualValues(t, 1, r["admittedEpoch"], "checked to the tip of the pinned history")
	key, err := hex.DecodeString(strings.TrimPrefix(r["key"].(string), "0x"))
	require.NoError(t, err)
	signer, err := keys.Signer()
	require.NoError(t, err)
	v, err := signer.Verifier()
	require.NoError(t, err)
	old, err := v.MarshalPublicKey()
	require.NoError(t, err)
	require.NotEqual(t, old, key, "a new key, not the one keys.json once held")
	holds, err := holdsConsensusKey(filepath.Join(home, keyConfFileName))
	require.NoError(t, err)
	require.False(t, holds)

	bound, err := readCustodyStore(home)
	require.NoError(t, err)
	require.Equal(t, custodyStoreBound, bound.State, "the admission that failed for want of --utb-genesis is run again and binds the home")

	_, err = first(home, "--utb-genesis", g.file)
	require.ErrorIs(t, err, signerjournal.ErrExists)

	// a home whose keys.json holds a consensus key is refused: that key may have signed
	withKey := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	require.NoError(t, util.WriteJsonFile(filepath.Join(withKey, keyConfFileName), keys))
	_, err = first(withKey, "--utb-genesis", g.file)
	require.ErrorIs(t, err, ErrCustodyKeyInKeyConf)

	// not a checkpoint-started home
	incumbent := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	kc := *keys
	kc.SigKey = Key{}
	require.NoError(t, util.WriteJsonFile(filepath.Join(incumbent, keyConfFileName), &kc))
	_, err = first(incumbent, "--utb-genesis", g.file)
	require.ErrorContains(t, err, "checkpoint-started")

	// a follower home the root refuses to run is not given custody: an older binary's replay format, or an import that did not finish
	setMeta := func(home string, key, value []byte) {
		t.Helper()
		raw, err := bbolt.Open(filepath.Join(home, rootDBFileName), 0o600, nil)
		require.NoError(t, err)
		require.NoError(t, raw.Update(func(tx *bbolt.Tx) error { return tx.Bucket([]byte("metadata")).Put(key, value) }))
		require.NoError(t, raw.Close())
	}
	legacy := newCustodyHome(t, testKeys(t), g, custodyOpts{kind: homeFollower})
	setMeta(legacy, []byte("vr/replay-format"), []byte{3})
	_, err = first(legacy, "--utb-genesis", g.file)
	require.ErrorIs(t, err, storage.ErrLegacyReplay)
	require.NoFileExists(t, filepath.Join(legacy, signerjournal.FileName))
	unfinished := newCustodyHome(t, testKeys(t), g, custodyOpts{kind: homeFollower})
	setMeta(unfinished, []byte("checkpoint/import-through"), binary.BigEndian.AppendUint64(nil, 2))
	_, err = first(unfinished, "--utb-genesis", g.file)
	require.ErrorIs(t, err, storage.ErrCheckpointImportUnfinished)
	require.NoFileExists(t, filepath.Join(unfinished, signerjournal.FileName))
}

func TestSignerCustodyGate(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("new"), 0o600))
	_, err := custody(t, home, "init-first-use", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--statement", statement)
	require.NoError(t, err)

	_, err = custody(t, home, "gate", "--utb-genesis-id", g.id)
	require.ErrorContains(t, err, "exactly one")
	_, err = custody(t, home, "gate", "--utb-genesis-id", g.id, "--enable")
	require.ErrorContains(t, err, "does not permit", "production builds permit no generation")
	out, err := custody(t, home, "gate", "--utb-genesis-id", g.id, "--disable")
	require.NoError(t, err)
	require.Equal(t, false, custodyReportOf(t, out)["gate"])
}

// The development driver refuses a home whose key is in custody: it would sign readiness outside the gate (review P1).
func TestVRDriveRefusesCustodyHomes(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	custodyDest(t, home)
	_, err := homeKeys([]string{home})
	require.ErrorContains(t, err, "signer custody")
}

// Review round 2, P3-4: nor does it sign for a checkpoint-started home without custody, whatever its keys.json holds.
func TestVRDriveRefusesCheckpointHomes(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	require.NoError(t, util.WriteJsonFile(filepath.Join(home, keyConfFileName), keys))
	_, err := homeKeys([]string{home})
	require.ErrorContains(t, err, "checkpoint-started")
	ordinary := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	_, err = homeKeys([]string{ordinary})
	require.NoError(t, err)

	// a running checkpoint-started root holds its store's lock: its import's provenance file still marks it (review round 3, P3-R3-4)
	running := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	require.NoError(t, util.WriteJsonFile(filepath.Join(running, keyConfFileName), keys))
	require.NoError(t, os.WriteFile(filepath.Join(running, rootCheckpointProvenanceName), []byte("{}\n"), 0o600))
	db, err := storage.NewBoltStorage(filepath.Join(running, rootDBFileName))
	require.NoError(t, err)
	defer db.Close()
	_, err = homeKeys([]string{running})
	require.ErrorContains(t, err, "checkpoint-started")
}

// A custody root never takes its key from keys.json.
func TestOpenSignerCustodyRefusesAKeyInKeyConf(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	base := &baseFlags{HomeDir: home}
	_, err := openSignerCustody(base, "", keys, 5, g.id, false)
	require.ErrorIs(t, err, ErrCustodyKeyInKeyConf)
}

var _ = crypto.SHA256

// Review #1585 P3-2: an operator command that holds the custody files while the root starts delays the start, it does not fail it; a holder
// that keeps them is still refused once the wait is over.
func TestOpenSignerCustodyWaitsForAShortHolder(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	dst := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err := export(t, g, old, custodyDest(t, dst), pkg)
	require.NoError(t, err)
	_, err = custody(t, dst, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.NoError(t, err)
	base := &baseFlags{HomeDir: dst}
	hold := func(d time.Duration) {
		db, err := bbolt.Open(filepath.Join(dst, signerjournal.FenceFile), 0o600, nil)
		require.NoError(t, err)
		go func() { time.Sleep(d); _ = db.Close() }()
	}

	hold(1500 * time.Millisecond) // longer than the files' own one-second lock wait
	j, err := openSignerCustody(base, "", keys, 5, g.id, false)
	require.NoError(t, err)
	require.NoError(t, j.Close())

	wait := custodyOpenWait
	custodyOpenWait = 500 * time.Millisecond
	t.Cleanup(func() { custodyOpenWait = wait })
	hold(4 * time.Second)
	_, err = openSignerCustody(base, "", keys, 5, g.id, false)
	require.ErrorIs(t, err, signerjournal.ErrLocked)
}

// Review round 2, P2-B: an ordinary store is exported only when it is this generation's current store of the key.
func TestAuthoritativeStore(t *testing.T) {
	key, otherKey := []byte{1}, []byte{2}
	node := func(k []byte) []*types.NodeInfo { return []*types.NodeInfo{{NodeID: "n", SigKey: k, Stake: 1}} }
	entry := func(epoch uint64, k []byte) *types.RootTrustBaseV2 {
		return &types.RootTrustBaseV2{NetworkID: 5, Epoch: epoch, EpochStart: epoch * 100, RootNodes: node(k)}
	}
	home := func(epoch uint64, k []byte) *types.RootTrustBaseV1 {
		return &types.RootTrustBaseV1{NetworkID: 5, Epoch: epoch, EpochStart: epoch * 100, RootNodes: node(k)}
	}
	voted := func(epoch uint64) storage.SigningState {
		return storage.SigningState{Epoch: epoch, HighestVotedRound: epoch*100 + 3}
	}
	member := []*types.RootTrustBaseV2{entry(1, key), entry(2, key), entry(3, key)}
	require.NoError(t, authoritativeStore(member, home(3, key), "n", key, voted(3), 5))
	for name, err := range map[string]error{
		"a backup of an earlier epoch":  authoritativeStore(member, home(2, key), "n", key, voted(2), 5),
		"a fresh store":                 authoritativeStore(member, home(3, key), "n", key, storage.SigningState{Epoch: 3}, 5),
		"another network":               authoritativeStore(member, home(3, key), "n", key, voted(3), 6),
		"another roster at the epoch":   authoritativeStore(member, home(3, otherKey), "n", key, voted(3), 5),
		"an epoch the history lacks":    authoritativeStore(member, home(4, key), "n", key, voted(4), 5),
		"a key the history never names": authoritativeStore(member, home(3, key), "n", otherKey, voted(3), 5),
	} {
		require.ErrorIs(t, err, ErrStoreNotAuthoritative, name)
	}
	// a key that left the roster: the store must have reached the last epoch that named it
	left := []*types.RootTrustBaseV2{entry(1, key), entry(2, key), entry(3, otherKey)}
	require.NoError(t, authoritativeStore(left, home(2, key), "n", key, voted(2), 5))
	require.ErrorIs(t, authoritativeStore(left, home(1, key), "n", key, voted(1), 5), ErrStoreNotAuthoritative)
}

// errOf is the error of a record call, for an assertion about the error alone.
func errOf(_ []byte, err error) error { return err }

// A custody home exports its journal only with its own root store held (#1611 rounds 4 and 5): the checkpoint-started store it was bound to at
// admission, whose conflict record is the one that can fence the key. A store that is not found -- moved away, or a --root-db left out -- one of
// another generation, an ordinary root store, and another home's store of the same checkpoint are refused before anything is transferred, first
// and resumed export alike; a custody home that records no store is refused with what to do.
func TestSignerCustodyJournalExportNeedsItsOwnRootStore(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err := export(t, g, old, custodyDest(t, home), pkg)
	require.NoError(t, err)
	_, err = custody(t, home, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.NoError(t, err)

	dst := custodyDest(t, newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower}))
	exportWith := func(extra ...string) error {
		t.Helper()
		args := []string{"export", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--to", dst, "--out", filepath.Join(t.TempDir(), "out")}
		_, err := custody(t, home, append(args, extra...)...)
		return err
	}
	holding := func(what string) {
		t.Helper()
		status, err := custody(t, home, "status")
		require.NoError(t, err)
		require.Equal(t, "holding", custodyReportOf(t, status)["fence"].(map[string]any)["state"], what)
	}

	// the store and its companion files (signing database, conflict record) live elsewhere, as with a --root-db the operator left out
	elsewhere := t.TempDir()
	companions, err := filepath.Glob(filepath.Join(home, rootDBFileName+"*"))
	require.NoError(t, err)
	for _, f := range companions {
		require.NoError(t, os.Rename(f, filepath.Join(elsewhere, filepath.Base(f))))
	}
	moved := filepath.Join(elsewhere, rootDBFileName)
	require.ErrorIs(t, exportWith(), ErrFaultedTransferSource, "no root store where the home names it")
	holding("a store that is not found refuses the export before anything is transferred")

	other := newCustodyHome(t, keys, newCustodyGen(t, keys), custodyOpts{kind: homeFollower})
	require.ErrorIs(t, exportWith("--root-db", filepath.Join(other, rootDBFileName)), ErrFaultedTransferSource)
	holding("a store of another generation is not this home's")

	require.ErrorIs(t, exportWith("--root-db", filepath.Join(old, rootDBFileName)), ErrFaultedTransferSource)
	holding("an ordinary root store is not a custody home's")

	// another home imported from the same checkpoint: the same generation and entry, another store and conflict record, which holds nothing
	twin := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	twinDB := filepath.Join(twin, rootDBFileName)
	ran, err := storage.OpenRootBoltStorage(twinDB) // it ran: its store has its own signing identity
	require.NoError(t, err)
	require.NoError(t, ran.Close())
	out := filepath.Join(t.TempDir(), "twin-pkg")
	_, err = custody(t, home, "export", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--to", dst, "--out", out, "--root-db", twinDB)
	require.ErrorIs(t, err, ErrFaultedTransferSource)
	require.ErrorIs(t, err, ErrCustodyStoreBinding, "the other home's store is not this home's, whatever checkpoint it started from")
	require.NoFileExists(t, out, "no package")
	holding("another home's store refuses the export before anything is transferred")
	// and it does not become this home's by being offered at admission either
	db, err := storage.NewBoltStorage(twinDB)
	require.NoError(t, err)
	_, _, err = beginCustodyAdmission(home, db)
	require.ErrorIs(t, err, ErrCustodyStoreBinding)
	require.NoError(t, db.Close())

	// a custody home that records no store is refused with what to do, not guessed, and an admission does not bind it: whatever store it names,
	// the home already holds custody (#1611 round 6)
	binding := filepath.Join(home, custodyStoreFile)
	kept, err := os.ReadFile(binding)
	require.NoError(t, err)
	require.NoError(t, os.Remove(binding))
	err = exportWith("--root-db", moved)
	require.ErrorIs(t, err, ErrCustodyStoreBinding)
	require.ErrorContains(t, err, "records no root store")
	holding("an unbound custody home refuses the export")
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("enrollment"), 0o600))
	junk := filepath.Join(t.TempDir(), "junk-pkg")
	require.NoError(t, os.WriteFile(junk, []byte("not a package"), 0o600))
	for _, store := range []string{moved, twinDB} {
		_, err = custody(t, home, "import", "--utb-genesis-id", g.id, "--package", junk, "--root-db", store)
		require.ErrorContains(t, err, "records no root store")
		_, err = custody(t, home, "init-first-use", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--statement", statement, "--root-db", store)
		require.ErrorContains(t, err, "records no root store")
		require.NoFileExists(t, binding, "a failed admission leaves the home unbound")
		require.ErrorContains(t, exportWith("--root-db", store), "records no root store", "and unable to export")
	}
	holding("refused admissions take nothing from the home")
	require.NoError(t, os.WriteFile(binding, kept, 0o600))

	require.NoError(t, exportWith("--root-db", moved), "its own store, where it is")
	// a resumed export needs the same store
	err = exportWith("--root-db", twinDB)
	require.ErrorIs(t, err, ErrCustodyStoreBinding, "a resumed export is refused with another home's store")
	require.NoError(t, exportWith("--root-db", moved), "and resumes with its own")
}

// ownSigningStore is the signing identity of the root store at path.
func ownSigningStore(t *testing.T, path string) string {
	t.Helper()
	db, err := storage.NewBoltStorage(path)
	require.NoError(t, err)
	defer db.Close()
	id, err := signingStoreID(db)
	require.NoError(t, err)
	return id
}

// A custody home is bound to its root store only by a fresh admission (#1611 round 6). An admission marks the home as admitting before it creates
// custody and bound once it has: one that failed before the key fence took a key is run again; one interrupted after it is refused everywhere, as
// is a home that records no binding, and nothing a later admission does binds it.
func TestACustodyHomeIsBoundOnlyByAFreshAdmission(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	own := filepath.Join(home, rootDBFileName)
	dest := custodyDest(t, home)
	requireStore := func() error {
		t.Helper()
		db, err := storage.NewBoltStorage(own)
		require.NoError(t, err)
		defer db.Close()
		return requireCustodyStore(home, db, own)
	}

	// an admission that fails before custody exists leaves the home admitting: nothing signs or exports through it, and it can be run again
	junk := filepath.Join(t.TempDir(), "junk-pkg")
	require.NoError(t, os.WriteFile(junk, []byte("not a package"), 0o600))
	_, err := custody(t, home, "import", "--utb-genesis-id", g.id, "--package", junk)
	require.Error(t, err)
	b, err := readCustodyStore(home)
	require.NoError(t, err)
	require.Equal(t, custodyStoreBinding{SigningStore: ownSigningStore(t, own), State: custodyStoreAdmitting}, b)
	require.ErrorContains(t, requireStore(), "did not finish")

	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err = export(t, g, old, dest, pkg)
	require.NoError(t, err)
	_, err = custody(t, home, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.NoError(t, err)
	b, err = readCustodyStore(home)
	require.NoError(t, err)
	require.Equal(t, custodyStoreBinding{SigningStore: ownSigningStore(t, own), State: custodyStoreBound}, b)
	require.NoError(t, requireStore())

	// an admission interrupted after the key fence took the key: refused until the home is re-provisioned, and another admission changes nothing
	require.NoError(t, writeCustodyStore(home, custodyStoreBinding{SigningStore: b.SigningStore, State: custodyStoreAdmitting}))
	require.ErrorContains(t, requireStore(), "did not finish")
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("enrollment"), 0o600))
	_, err = custody(t, home, "init-first-use", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--statement", statement)
	require.ErrorIs(t, err, ErrCustodyStoreBinding)
	require.ErrorContains(t, err, "did not finish")
	after, err := readCustodyStore(home)
	require.NoError(t, err)
	require.Equal(t, custodyStoreAdmitting, after.State)
	dst := custodyDest(t, newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower}))
	out := filepath.Join(t.TempDir(), "out")
	_, err = custody(t, home, "export", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--to", dst, "--out", out)
	require.ErrorIs(t, err, ErrCustodyStoreBinding)
	require.NoFileExists(t, out)
}

// A custody root starts only on the root store its admission bound the home to (#1611 round 6): another home's store of the same checkpoint, and
// a home with no finished binding, are refused before the store's conflict record is read or the journal opened.
func TestACustodyRootStartsOnlyOnItsOwnStore(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err := export(t, g, old, custodyDest(t, home), pkg)
	require.NoError(t, err)
	_, err = custody(t, home, "import", "--utb-genesis-id", g.id, "--package", pkg)
	require.NoError(t, err)
	// the home's UTB history, as a root of the generation has it
	_, closeHistory, err := (&signerCustodyFlags{base: &baseFlags{HomeDir: home}, UTBGenesisFile: g.file, UTBGenesisID: g.id}).history()
	require.NoError(t, err)
	closeHistory()
	// the store's conflict record is unusable: a start that gets past the binding reads it and holds, here until its (canceled) context ends
	own := filepath.Join(home, rootDBFileName)
	require.NoError(t, os.WriteFile(storage.SigningFaultsPath(own), []byte("unusable"), 0o600))
	sources := []string{"http://127.0.0.1:1"} // asked only after a jump
	start := func(rootDB string, batched bool) error {
		t.Helper()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return rootNodeRun(ctx, &rootNodeRunFlags{baseFlags: &baseFlags{HomeDir: home, observe: testobserve.Default(t)}, RootDBFile: rootDB,
			HandoffProfile: true, Q3Lane: true, InProcessSwitch: true, UTBGenesisFile: g.file, UTBGenesisID: g.id, SignerCustody: true, CheckpointSuffixSources: sources,
			NoSigningSync: batched})
	}
	for _, batched := range []bool{false, true} {
		err = start("", batched)
		require.ErrorIs(t, err, context.Canceled, "its own store: the start reads the store's conflict record")
		require.NotErrorIs(t, err, ErrCustodyStoreBinding)
	}

	twin := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower})
	twinDB := filepath.Join(twin, rootDBFileName)
	ran, err := storage.OpenRootBoltStorage(twinDB)
	require.NoError(t, err)
	require.NoError(t, ran.Close())
	for _, batched := range []bool{false, true} {
		require.ErrorIs(t, start(twinDB, batched), ErrCustodyStoreBinding, "another home's store of the same checkpoint")
	}

	// a voting root without a source for the rounds of a jump is refused before its custody is opened
	configured := sources
	sources = nil
	require.ErrorContains(t, start("", false), "--signer-custody needs --checkpoint-suffix-source")
	sources = configured

	binding := filepath.Join(home, custodyStoreFile)
	kept, err := os.ReadFile(binding)
	require.NoError(t, err)
	require.NoError(t, os.Remove(binding))
	err = start("", false)
	require.ErrorIs(t, err, ErrCustodyStoreBinding)
	require.ErrorContains(t, err, "records no root store")

	b, err := readCustodyStore(t.TempDir())
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Zero(t, b)
	var bound custodyStoreBinding
	require.NoError(t, json.Unmarshal(kept, &bound))
	require.NoError(t, writeCustodyStore(home, custodyStoreBinding{SigningStore: bound.SigningStore, State: custodyStoreAdmitting}))
	require.ErrorContains(t, start("", false), "did not finish", "an unfinished admission")
	require.NoError(t, os.WriteFile(binding, kept, 0o600))
	require.ErrorIs(t, start("", false), context.Canceled)
}

// A home on a chain without a validator registry follows and never votes: custody is refused before the home takes a key, and a root that was
// given custody anyway does not start.
func TestSignerCustodyNeedsAValidatorRegistry(t *testing.T) {
	keys := testKeys(t)
	g := newCustodyGen(t, keys)
	old := newCustodyHome(t, keys, g, custodyOpts{kind: homeIncumbent})
	home := newCustodyHome(t, keys, g, custodyOpts{kind: homeFollower, noRegistry: true})
	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err := export(t, g, old, custodyDest(t, home), pkg)
	require.NoError(t, err)
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("enrollment"), 0o600))
	for _, args := range [][]string{
		{"import", "--utb-genesis-id", g.id, "--package", pkg},
		{"init-first-use", "--utb-genesis-id", g.id, "--utb-genesis", g.file, "--statement", statement},
	} {
		_, err = custody(t, home, args...)
		require.ErrorIs(t, err, ErrCustodyNeedsRegistry, args[0])
		require.NoFileExists(t, filepath.Join(home, custodyStoreFile), "the refused %s admits nothing", args[0])
		fence, err := signerjournal.ReadFence(home)
		require.NoError(t, err)
		require.Equal(t, signerjournal.FenceEmpty.String(), fence.State, "the refused %s takes no key", args[0])
	}

	// a home bound by an older binary
	own := filepath.Join(home, rootDBFileName)
	db, err := storage.OpenRootBoltStorage(own)
	require.NoError(t, err)
	bound, release, err := beginCustodyAdmission(home, db)
	require.NoError(t, err)
	require.NoError(t, bound())
	release()
	require.NoError(t, db.Close())
	_, closeHistory, err := (&signerCustodyFlags{base: &baseFlags{HomeDir: home}, UTBGenesisFile: g.file, UTBGenesisID: g.id}).history()
	require.NoError(t, err)
	closeHistory()
	start := func(custody bool) error {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return rootNodeRun(ctx, &rootNodeRunFlags{baseFlags: &baseFlags{HomeDir: home, observe: testobserve.Default(t)}, HandoffProfile: true,
			Q3Lane: true, InProcessSwitch: true, UTBGenesisFile: g.file, UTBGenesisID: g.id, SignerCustody: custody,
			CheckpointSuffixSources: []string{"http://127.0.0.1:1"}})
	}
	require.ErrorIs(t, start(true), ErrCustodyNeedsRegistry)
	require.NotErrorIs(t, start(false), ErrCustodyNeedsRegistry, "a root that only follows is not refused for it")
}
