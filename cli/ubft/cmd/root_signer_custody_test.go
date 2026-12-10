package cmd

import (
	"crypto"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/util"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/internal/testutils/logger"
	tbutil "github.com/unicitynetwork/bft-core/internal/testutils/trustbase"
)

const custodyGeneration = "0x1111111111111111111111111111111111111111111111111111111111111111"

type custodyHomeKind int

const (
	homeIncumbent custodyHomeKind = iota // not marked, with signing state
	homeFollower                         // checkpoint-started
)

type custodyOpts struct {
	kind         custodyHomeKind
	named        bool // the genesis roster names the node key
	epoch2Anchor bool // a verified epoch 2 trust base is stored and the epoch anchor installed
}

// newCustodyHome builds a home with the given key file, a genesis trust base, and a root database; DBs are closed on return.
func newCustodyHome(t *testing.T, keys *KeyConf, o custodyOpts) string {
	t.Helper()
	home := t.TempDir()
	require.NoError(t, util.WriteJsonFile(filepath.Join(home, keyConfFileName), keys))

	nodeSigner, err := keys.Signer()
	require.NoError(t, err)
	nodeVerifier, err := nodeSigner.Verifier()
	require.NoError(t, err)
	other, err := abcrypto.NewInMemorySecp256K1Signer()
	require.NoError(t, err)
	otherVerifier, err := other.Verifier()
	require.NoError(t, err)

	roster := []*types.NodeInfo{tbutil.NewNodeInfoFromVerifier(t, "other", otherVerifier)}
	signer, signerID := other, "other"
	if o.named {
		id, err := keys.NodeID()
		require.NoError(t, err)
		roster = append(roster, tbutil.NewNodeInfoFromVerifier(t, id.String(), nodeVerifier))
	}
	genesis, err := types.NewTrustBase(5, roster)
	require.NoError(t, err)
	require.NoError(t, genesis.Sign(signerID, signer))
	if o.named { // two members: the quorum needs both
		id, _ := keys.NodeID()
		require.NoError(t, genesis.Sign(id.String(), nodeSigner))
	}

	tbDB, err := boltdb.New(filepath.Join(home, trustBaseDBFileName))
	require.NoError(t, err)
	store, err := trustbase.NewTrustBaseStore(tbDB, logger.New(t))
	require.NoError(t, err)
	require.NoError(t, store.Store(genesis))
	if o.epoch2Anchor {
		prev, err := genesis.Hash(crypto.SHA256)
		require.NoError(t, err)
		tb2, err := types.NewTrustBase(5, roster, types.WithEpoch(2), types.WithEpochStart(10), types.WithPreviousTrustBaseHash(prev))
		require.NoError(t, err)
		require.NoError(t, tb2.Sign(signerID, signer))
		if o.named {
			id, _ := keys.NodeID()
			require.NoError(t, tb2.Sign(id.String(), nodeSigner))
		}
		require.NoError(t, store.Store(tb2))
	}
	require.NoError(t, tbDB.Close())

	db, err := storage.NewBoltStorage(filepath.Join(home, rootDBFileName))
	require.NoError(t, err)
	switch o.kind {
	case homeFollower:
		require.NoError(t, db.MarkCheckpointFollower([32]byte{1}))
		if o.epoch2Anchor {
			require.NoError(t, db.InstallEpochAnchorSafety(&rctypes.EpochAnchor{GenesisID: bytes32(2), Epoch: 2, Slot: 7, StateRoot: bytes32(3)}))
		}
	case homeIncumbent:
		require.NoError(t, db.SetHighestQcRound(1, 1))
		require.NoError(t, db.RecordSignedDecision(storage.DecisionVote, 1, 5, []byte("s"), []byte("m")))
	}
	require.NoError(t, db.Close())
	return home
}

func bytes32(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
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

func TestSignerCustodyHomeIDIsStable(t *testing.T) {
	home := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeFollower})
	first := custodyHomeID(t, home)
	require.Regexp(t, `^0x[0-9a-f]{64}$`, first)
	require.Equal(t, first, custodyHomeID(t, home))
	other := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeFollower})
	require.NotEqual(t, first, custodyHomeID(t, other))
}

func TestSignerCustodyReturningPathEndToEnd(t *testing.T) {
	keys := testKeys(t)
	old := newCustodyHome(t, keys, custodyOpts{kind: homeIncumbent})
	dst := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	dstID := custodyHomeID(t, dst)
	pkg := filepath.Join(t.TempDir(), "pkg")

	out, err := custody(t, old, "export", "--utb-genesis-id", custodyGeneration, "--to", dstID, "--out", pkg)
	require.NoError(t, err)
	exp := custodyReportOf(t, out)
	require.Equal(t, dstID, exp["destination"])
	require.Equal(t, pkg, exp["package"])
	require.FileExists(t, pkg)

	db, err := storage.NewBoltStorage(filepath.Join(old, rootDBFileName))
	require.NoError(t, err)
	got, err := db.SignerTransferred()
	require.NoError(t, err)
	require.Equal(t, dstID, "0x"+custodyHex(got))
	require.NoError(t, db.Close())

	// resume to the same destination, another destination is refused
	_, err = custody(t, old, "export", "--utb-genesis-id", custodyGeneration, "--to", dstID, "--out", pkg)
	require.NoError(t, err)
	otherID := custodyHomeID(t, newCustodyHome(t, keys, custodyOpts{kind: homeFollower}))
	_, err = custody(t, old, "export", "--utb-genesis-id", custodyGeneration, "--to", otherID, "--out", pkg+"2")
	require.Error(t, err)
	require.NoFileExists(t, pkg+"2")

	// import into the destination
	out, err = custody(t, dst, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg)
	require.NoError(t, err)
	imp := custodyReportOf(t, out)
	require.Equal(t, "returning", imp["mode"])
	require.Equal(t, false, imp["gate"])
	require.Equal(t, dstID, imp["home"])

	status, err := custody(t, dst, "status")
	require.NoError(t, err)
	require.Equal(t, imp, custodyReportOf(t, status))

	_, err = custody(t, dst, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg)
	require.Error(t, err)
}

func custodyHex(b [32]byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 64)
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

func TestSignerCustodyImportRefusals(t *testing.T) {
	keys := testKeys(t)
	dir := t.TempDir()
	follower := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	third := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	nonFollower := newCustodyHome(t, keys, custodyOpts{kind: homeIncumbent})

	// a package naming another home
	old := newCustodyHome(t, keys, custodyOpts{kind: homeIncumbent})
	pkg := filepath.Join(dir, "pkg")
	_, err := custody(t, old, "export", "--utb-genesis-id", custodyGeneration, "--to", custodyHomeID(t, third), "--out", pkg)
	require.NoError(t, err)
	_, err = custody(t, follower, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg)
	require.Error(t, err)
	require.NoFileExists(t, filepath.Join(follower, "signer-journal.db"))

	// a non-follower home
	old2 := newCustodyHome(t, keys, custodyOpts{kind: homeIncumbent})
	pkg2 := filepath.Join(dir, "pkg2")
	_, err = custody(t, old2, "export", "--utb-genesis-id", custodyGeneration, "--to", custodyHomeID(t, nonFollower), "--out", pkg2)
	require.NoError(t, err)
	_, err = custody(t, nonFollower, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg2)
	require.ErrorContains(t, err, "checkpoint-started home")

	// the right home imports; its active journal copy is not a transfer package
	_, err = custody(t, third, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg)
	require.NoError(t, err)
	journal := filepath.Join(third, journalFileName(t))
	raw, err := os.ReadFile(journal)
	require.NoError(t, err)
	copied := filepath.Join(dir, "copied")
	require.NoError(t, os.WriteFile(copied, raw, 0o600))
	fresh := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	_, err = custody(t, fresh, "import", "--utb-genesis-id", custodyGeneration, "--package", copied)
	require.Error(t, err)
}

func journalFileName(t *testing.T) string {
	t.Helper()
	return "signer-journal.db"
}

func TestSignerCustodyExportFromJournalHome(t *testing.T) {
	keys := testKeys(t)
	old := newCustodyHome(t, keys, custodyOpts{kind: homeIncumbent})
	second := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	third := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	dir := t.TempDir()
	pkg1, pkg2 := filepath.Join(dir, "p1"), filepath.Join(dir, "p2")

	_, err := custody(t, old, "export", "--utb-genesis-id", custodyGeneration, "--to", custodyHomeID(t, second), "--out", pkg1)
	require.NoError(t, err)
	_, err = custody(t, second, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg1)
	require.NoError(t, err)

	thirdID := custodyHomeID(t, third)
	out, err := custody(t, second, "export", "--utb-genesis-id", custodyGeneration, "--to", thirdID, "--out", pkg2)
	require.NoError(t, err)
	require.Equal(t, thirdID, custodyReportOf(t, out)["destination"])

	status, err := custody(t, second, "status")
	require.NoError(t, err)
	st := custodyReportOf(t, status)
	require.Equal(t, "transferred", st["state"])
	require.Equal(t, thirdID, st["transferredTo"])

	_, err = custody(t, third, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg2)
	require.NoError(t, err)
}

func TestSignerCustodyInitFirstUse(t *testing.T) {
	statement := filepath.Join(t.TempDir(), "statement.txt")
	require.NoError(t, os.WriteFile(statement, []byte("newly generated, held exclusively"), 0o600))

	t.Run("no installed epoch", func(t *testing.T) {
		home := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeFollower})
		_, err := custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration, "--statement", statement)
		require.ErrorContains(t, err, "no installed epoch")
	})
	t.Run("missing statement flag", func(t *testing.T) {
		home := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeFollower, epoch2Anchor: true})
		_, err := custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration)
		require.Error(t, err)
		_, err = custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration, "--statement", filepath.Join(t.TempDir(), "absent"))
		require.Error(t, err)
	})
	t.Run("key named by a roster", func(t *testing.T) {
		home := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeFollower, named: true, epoch2Anchor: true})
		_, err := custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration, "--statement", statement)
		require.ErrorIs(t, err, consensus.ErrKeyPreviouslyActive)
		require.NoFileExists(t, filepath.Join(home, "signer-journal.db"))
	})
	t.Run("key not named", func(t *testing.T) {
		home := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeFollower, epoch2Anchor: true})
		out, err := custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration, "--statement", statement)
		require.NoError(t, err)
		r := custodyReportOf(t, out)
		require.Equal(t, "first-use", r["mode"])
		require.Equal(t, false, r["gate"])
		_, err = custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration, "--statement", statement)
		require.Error(t, err)
	})
	t.Run("non-follower home", func(t *testing.T) {
		home := newCustodyHome(t, testKeys(t), custodyOpts{kind: homeIncumbent})
		_, err := custody(t, home, "init-first-use", "--utb-genesis-id", custodyGeneration, "--statement", statement)
		require.ErrorContains(t, err, "checkpoint-started home")
	})
}

func TestSignerCustodyGate(t *testing.T) {
	keys := testKeys(t)
	old := newCustodyHome(t, keys, custodyOpts{kind: homeIncumbent})
	dst := newCustodyHome(t, keys, custodyOpts{kind: homeFollower})
	pkg := filepath.Join(t.TempDir(), "pkg")
	_, err := custody(t, old, "export", "--utb-genesis-id", custodyGeneration, "--to", custodyHomeID(t, dst), "--out", pkg)
	require.NoError(t, err)
	_, err = custody(t, dst, "import", "--utb-genesis-id", custodyGeneration, "--package", pkg)
	require.NoError(t, err)

	_, err = custody(t, dst, "gate", "--utb-genesis-id", custodyGeneration, "--enable")
	require.ErrorContains(t, err, "this build does not permit")

	out, err := custody(t, dst, "gate", "--utb-genesis-id", custodyGeneration, "--disable")
	require.NoError(t, err)
	require.Equal(t, false, custodyReportOf(t, out)["gate"])

	_, err = custody(t, dst, "gate", "--utb-genesis-id", custodyGeneration, "--enable", "--disable")
	require.ErrorContains(t, err, "exactly one")
	_, err = custody(t, dst, "gate", "--utb-genesis-id", custodyGeneration)
	require.ErrorContains(t, err, "exactly one")
}
