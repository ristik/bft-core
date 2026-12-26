package cmd

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/keyvaluedb/memorydb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
	vrclient "github.com/unicitynetwork/bft-core/evm/registry/client"
	vrschedule "github.com/unicitynetwork/bft-core/evm/registry/schedule"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Signer custody is the operator side of the design's section 2. A custody home keeps its consensus key only in its key fence
// (signerjournal): the key is generated there (first use) or arrives sealed to the home in a transfer package (returning), keys.json holds the
// transport key only, and nothing but the root process's typed operations signs with it. The files of a home are fixed: the fence and the
// journal live in $UBFT_HOME.

// signerCustodyFlags are the flags every signer-custody command shares: the home's databases, the node key and the generation.
type signerCustodyFlags struct {
	keyConfFlags
	base             *baseFlags
	RootDBFile       string
	protocolID       string
	q3Journal        string
	TrustBaseDB      string
	UTBGenesisFile   string
	UTBGenesisID     string
	UTBEntriesDBFile string
	destination      string
	out              string
	pkg              string
	statement        string
	request          string
	enable, disable  bool
}

func (f *signerCustodyFlags) add(cmd *cobra.Command, generation, history bool) {
	f.addKeyConfFlags(cmd, false)
	cmd.Flags().StringVar(&f.RootDBFile, "root-db", "", "path to the root database (default: $UBFT_HOME/"+rootDBFileName+")")
	cmd.Flags().StringVar(&f.TrustBaseDB, "trust-base-db", "", "path to the trust base database (default: $UBFT_HOME/"+trustBaseDBFileName+")")
	if generation {
		cmd.Flags().StringVar(&f.UTBGenesisID, "utb-genesis-id", "", "the generation: the EntryID of its UTB genesis entry (0x-prefixed SHA-256)")
		_ = cmd.MarkFlagRequired("utb-genesis-id")
	}
	if history {
		cmd.Flags().StringVar(&f.UTBGenesisFile, "utb-genesis", "", "the generation's UTB genesis entry file: the pinned history is opened from it")
		cmd.Flags().StringVar(&f.UTBEntriesDBFile, "utb-entries-db", "", "the home's UTB finalized entries database (default: $UBFT_HOME/"+rootUTBEntriesDBFileName+")")
	}
}

// dir is the custody home: the fence and the journal are in $UBFT_HOME.
func (f *signerCustodyFlags) dir() string {
	return filepath.Dir(f.base.PathWithDefault("", signerjournal.FileName))
}

// openRoot opens the home's root store. It fails while a root process holds it: a store is changed only by a quiesced home.
func (f *signerCustodyFlags) openRoot() (storage.BoltDB, error) {
	path := f.base.PathWithDefault(f.RootDBFile, rootDBFileName)
	if _, err := os.Stat(path); err != nil {
		return storage.BoltDB{}, fmt.Errorf("the root database %s: %w", path, err)
	}
	db, err := storage.NewBoltStorage(path)
	if err != nil {
		return db, fmt.Errorf("opening the root database (stop the root first): %w", err)
	}
	return db, nil
}

// holdBoundCustody is the check of a command that opens the journal outside start, export and admission (sign-enrollment, gate --enable): the
// custody home finished its admission and is bound to the home's root store (#1611). The binding's shared lock and the store stay held until
// release, so no admission rewrites the binding and no root starts on the store while the command uses the custody.
func (f *signerCustodyFlags) holdBoundCustody() (release func(), err error) {
	db, err := f.openRoot()
	if err != nil {
		return nil, err
	}
	unlock, err := holdCustodyStore(f.dir(), db, f.base.PathWithDefault(f.RootDBFile, rootDBFileName))
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return func() { unlock(); _ = db.Close() }, nil
}

func (f *signerCustodyFlags) network() (types.NetworkID, error) {
	db, err := boltdb.New(f.base.PathWithDefault(f.TrustBaseDB, trustBaseDBFileName))
	if err != nil {
		return 0, err
	}
	defer db.Close()
	store, err := trustbase.NewTrustBaseStore(db, f.base.observe.Logger())
	if err != nil {
		return 0, err
	}
	genesis, err := store.LoadFirst()
	if err != nil {
		return 0, fmt.Errorf("the home's genesis trust base: %w", err)
	}
	return genesis.NetworkID, nil
}

// history opens the generation's pinned UTB history of the home: the genesis entry file is authenticated by --utb-genesis-id, and every
// entry after it by the chain of signatures from it.
func (f *signerCustodyFlags) history() (*utbstore.Store, func(), error) {
	if f.UTBGenesisFile == "" {
		return nil, nil, errors.New("--utb-genesis is required: the generation's pinned history is checked")
	}
	store, closeStore, err := openUTBEntryStore(f.base, f.UTBGenesisFile, f.UTBGenesisID, f.UTBEntriesDBFile, rootUTBEntriesDBFileName, nil)
	if err != nil {
		return nil, nil, err
	}
	generation, err := consensus.GenerationOf(store)
	if err != nil || hex.EncodeToString(generation[:]) != strings.TrimPrefix(strings.ToLower(f.UTBGenesisID), "0x") {
		closeStore()
		return nil, nil, errors.New("the home's UTB history is not of the generation --utb-genesis-id names")
	}
	return store, closeStore, nil
}

func parseCustodyHash(name, value string) ([32]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(value), "0x"))
	if err != nil || len(raw) != 32 {
		return [32]byte{}, fmt.Errorf("--%s: a 32-byte hex value is required", name)
	}
	return [32]byte(raw), nil
}

func (f *signerCustodyFlags) keyConfPath() string {
	return f.base.PathWithDefault(f.KeyConfFile, keyConfFileName)
}

// binding is this home's custody binding without the key: the network of the home's genesis trust base, the generation, and the node
// identity of its transport key. The key is the one the fence holds.
func (f *signerCustodyFlags) binding() (signerjournal.Binding, error) {
	generation, err := parseCustodyHash("utb-genesis-id", f.UTBGenesisID)
	if err != nil {
		return signerjournal.Binding{}, err
	}
	keyConf, err := readTransportKeyConf(f.keyConfPath())
	if err != nil {
		return signerjournal.Binding{}, err
	}
	nodeID, err := keyConf.NodeID()
	if err != nil {
		return signerjournal.Binding{}, err
	}
	network, err := f.network()
	if err != nil {
		return signerjournal.Binding{}, err
	}
	return signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID.String()}, nil
}

// holdsConsensusKey reports whether a keys.json carries a consensus (signing) key.
func holdsConsensusKey(path string) (bool, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return false, err
	}
	var conf struct {
		SigKey Key `json:"sigKey"`
	}
	if err := json.Unmarshal(raw, &conf); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	return len(conf.SigKey.PrivateKey) != 0, nil
}

// ErrCustodyKeyInKeyConf refuses a custody home whose keys.json carries a consensus key: the fence is the key's only holder.
var ErrCustodyKeyInKeyConf = errors.New("a signer custody home's keys.json must not hold a consensus key (sigKey): the key fence is its only holder")

func (f *signerCustodyFlags) requireTransportOnly() error {
	holds, err := holdsConsensusKey(f.keyConfPath())
	if err != nil {
		return err
	}
	if holds {
		return ErrCustodyKeyInKeyConf
	}
	return nil
}

// stripConsensusKey rewrites keys.json without its consensus key, atomically: after a transfer out the key is in no file of this home.
func stripConsensusKey(path string) error {
	raw, err := os.ReadFile(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return err
	}
	var kc KeyConf
	if err := json.Unmarshal(raw, &kc); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	clear(kc.SigKey.PrivateKey)
	kc.SigKey = Key{}
	out, err := json.MarshalIndent(kc, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, out, true)
}

// writeFileAtomic writes data to path through an exclusive temporary file in its directory; with replace false the path must not exist (a
// link that fails when it does), with replace true it is replaced by rename.
func writeFileAtomic(path string, data []byte, replace bool) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if replace {
		err = os.Rename(name, path)
	} else {
		err = os.Link(name, path)
	}
	if err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func printJSON(cmd *cobra.Command, v any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// rootSignerCustodyCmd is the operator side of the design's section 2: a returning key moves with its authoritative signing state, a
// first-use key is generated inside the home's key fence, and the persistent checkpoint-voting gate is turned on or off per generation.
func rootSignerCustodyCmd(base *baseFlags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "signer-custody",
		Short: "Establish, move and gate the signer custody of a checkpoint-started root",
	}
	cmd.AddCommand(signerCustodyHomeIDCmd(base), signerCustodyImportPrepareCmd(base), signerCustodyExportCmd(base), signerCustodyImportCmd(base), signerCustodyFirstUseCmd(base),
		signerCustodyGateCmd(base), signerCustodyStatusCmd(base), signerCustodySignEnrollmentCmd(base))
	return cmd
}

func signerCustodyImportPrepareCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "import-prepare",
		Short: "Make the one-time receiving key of this home's next import and print its destination (the export's --to)",
		Long: "Creates the home's key fence if needed. The receiving key is kept in the fence until the import uses it, and printed again on a " +
			"second call. A package sealed to it opens only here, once: a copy of this home taken before this call cannot open it. A custody home " +
			"is key material from its creation on: never copy it or keep it in a snapshot.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, err := signerjournal.InitHome(f.dir()); err != nil {
				return err
			}
			dest, err := signerjournal.PrepareImport(f.dir())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "0x%x\n", dest)
			return err
		},
	}
	return cmd
}

func signerCustodyHomeIDCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "home-id",
		Short: "Create this home's key fence if needed and print its identity",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			id, err := signerjournal.InitHome(f.dir())
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "0x%x\n", id)
			return err
		},
	}
	return cmd
}

// outPath checks the package's output path before anything is touched: it must not exist and must not name any input of the home.
func (f *signerCustodyFlags) outPath() (string, error) {
	if f.out == "" {
		return "", errors.New("--out is required")
	}
	out, err := filepath.Abs(f.out)
	if err != nil {
		return "", err
	}
	if _, err := os.Lstat(out); err == nil {
		return "", fmt.Errorf("--out %s exists: a package is never written over a file", f.out)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	inputs := []string{filepath.Join(f.dir(), signerjournal.FileName), filepath.Join(f.dir(), signerjournal.FenceFile), f.keyConfPath(),
		f.base.PathWithDefault(f.RootDBFile, rootDBFileName), f.base.PathWithDefault(f.TrustBaseDB, trustBaseDBFileName),
		f.base.PathWithDefault(f.UTBEntriesDBFile, rootUTBEntriesDBFileName), f.base.PathWithDefault("", vrMemberFileName)}
	for _, in := range inputs {
		abs, err := filepath.Abs(in)
		if err == nil && abs == out {
			return "", fmt.Errorf("--out %s names an input of the home", f.out)
		}
	}
	return out, nil
}

func signerCustodyExportCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Transfer this home's signing custody to one destination home and write the transfer package",
		Long: "The root must be stopped. A custody home transfers its key fence and journal; an ordinary root home transfers its root store's " +
			"signing state (and its handoff member's readiness records) with the key from keys.json, after checking that the key and the store are " +
			"this identity's in this generation and current: the pinned history names the key, the home ran the store's epoch with the history's " +
			"trust base, the store reached the key's last epoch and holds signing history. Only the store of the host that signed last is " +
			"authoritative: a backup or a copy of a store is not, even when it passes these checks, and exporting one can make the key sign twice. " +
			"Either way the source is fenced first and signs nothing afterwards, the key is sealed to the " +
			"destination and erased here, and the package can be imported once, by the destination only. Run again with the same destination to " +
			"resume an interrupted export; another destination is refused. A checkpoint-started home without custody has no signing history and " +
			"is refused.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dest, err := parseCustodyHash("to", f.destination)
			if err != nil {
				return err
			}
			out, err := f.outPath()
			if err != nil {
				return err
			}
			var pkg []byte
			if signerjournal.IsCustodyHome(f.dir()) {
				// the key in custody signs through this home's root store as well: a conflict recorded there travels with the key or not at all.
				// The store is held open, exclusively, until the package is out: no root can start on it and record a conflict meanwhile.
				release, err := f.holdCheckpointSource()
				if err != nil {
					return err
				}
				defer release()
				binding, err := f.binding()
				if err != nil {
					return err
				}
				if pkg, err = signerjournal.ExportTransfer(f.dir(), binding, dest); err != nil {
					return err
				}
			} else if pkg, err = f.exportRootStore(dest); err != nil {
				return err
			}
			p, err := signerjournal.ReadPackage(pkg)
			if err != nil {
				return err
			}
			if err := writeFileAtomic(out, pkg, false); err != nil {
				return err
			}
			c := signerjournal.Commitment(pkg)
			return printJSON(cmd, map[string]any{"package": f.out, "destination": fmt.Sprintf("0x%x", p.Transfer.Destination),
				"fencedSession": p.Transfer.Session, "transfer": fmt.Sprintf("0x%x", p.Transfer.Nonce), "commitment": fmt.Sprintf("0x%x", c[:]),
				"key": fmt.Sprintf("0x%x", p.Binding.Key), "decisions": len(p.Decisions), "views": len(p.Views)})
		},
	}
	f.add(cmd, true, true)
	cmd.Flags().StringVar(&f.destination, "to", "", "the destination of the receiving home's prepared import (`signer-custody import-prepare` there)")
	cmd.Flags().StringVar(&f.out, "out", "", "the transfer package to write (must not exist)")
	return cmd
}

// exportRootStore transfers an ordinary root home's signing state. The store is checked before it is fenced: it is not a checkpoint-started
// store, and the key of keys.json is named for this identity by the generation's pinned history.
func (f *signerCustodyFlags) exportRootStore(dest [32]byte) ([]byte, error) {
	db, err := f.openRoot()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if entry, err := db.CheckpointFollowerEntry(); err != nil {
		return nil, err
	} else if entry != ([32]byte{}) {
		return nil, errors.New("a checkpoint-started home without signer custody holds no signing history: there is nothing to transfer")
	}
	// a resumed export as well: no package is issued, again or for the first time, while the source carries an unresolved signing conflict
	if err := f.refuseFaultedSource(db); err != nil {
		return nil, err
	}
	if pkg, err := db.SignerPackage(); err != nil {
		return nil, err
	} else if pkg != nil {
		// a resumed export: the store is fenced for exactly this destination and the package was recorded before the key was erased
		if _, err := db.FenceSignerTransfer(dest); err != nil {
			return nil, err
		}
		return pkg, stripConsensusKeyIfPresent(f.keyConfPath())
	}
	keyConf, err := f.loadKeyConf(f.base, false)
	if err != nil {
		return nil, err
	}
	nodeID, err := keyConf.NodeID()
	if err != nil {
		return nil, err
	}
	signer, err := keyConf.Signer()
	if err != nil {
		return nil, err
	}
	verifier, err := signer.Verifier()
	if err != nil {
		return nil, err
	}
	key, err := verifier.MarshalPublicKey()
	if err != nil {
		return nil, err
	}
	network, err := f.network()
	if err != nil {
		return nil, err
	}
	history, closeHistory, err := f.history()
	if err != nil {
		return nil, err
	}
	generation, err := consensus.GenerationOf(history)
	var entries []*types.RootTrustBaseV2
	if err == nil {
		entries, err = historyEntries(history)
	}
	closeHistory()
	if err != nil {
		return nil, err
	}
	peek, err := db.PeekSigningState()
	if err != nil {
		return nil, err
	}
	homeTrustBase, err := f.homeTrustBase(peek.Epoch)
	if err != nil {
		return nil, err
	}
	if err := authoritativeStore(entries, homeTrustBase, nodeID.String(), key, peek, network); err != nil {
		return nil, err
	}
	views, err := vrschedule.ReadinessRecords(f.base.PathWithDefault("", vrMemberFileName))
	if err != nil {
		return nil, err
	}
	state, err := db.FenceSignerTransfer(dest)
	if err != nil {
		return nil, err
	}
	st := consensus.TransferSigningState(state)
	for _, v := range views {
		st.Views = append(st.Views, signerjournal.ViewEntry{Intent: v.Intent, View: v.View,
			Record: signerjournal.ViewRecord{CandidateDigest: v.CandidateDigest, Readiness: v.Readiness, Support: v.Support}})
	}
	binding := signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID.String(), Key: key}
	pkg, err := signerjournal.BuildTransfer(binding, signer, st, dest)
	if err != nil {
		return nil, err
	}
	if err := db.RecordSignerPackage(dest, pkg); err != nil {
		return nil, err
	}
	return pkg, stripConsensusKey(f.keyConfPath())
}

// ErrFaultedTransferSource is an export refused because the source's signing conflict record carries an uncleared conflict, cannot be read, or is
// not the one its signing database is bound to (#1611): the key would move without the fact that fences it.
var ErrFaultedTransferSource = errors.New("the source's signing conflict record does not allow a transfer")

// refuseFaultedSource reads the signing conflict record of the home's root store, bound to db: any uncleared conflict, an unreadable record or one
// that is not the database's refuses the export before anything is fenced or issued.
func (f *signerCustodyFlags) refuseFaultedSource(db signingFaultBinding) error {
	path := storage.SigningFaultsPath(f.base.PathWithDefault(f.RootDBFile, rootDBFileName))
	log, err := openSigningFaultLog(path, db)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFaultedTransferSource, err)
	}
	active, err := log.ActiveAll()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrFaultedTransferSource, err)
	}
	if len(active) > 0 {
		return fmt.Errorf("%w: conflict %s (epoch %d round %d) is not cleared; see %s", ErrFaultedTransferSource, active[0].ID, active[0].Epoch,
			active[0].Round, path)
	}
	return nil
}

// holdCheckpointSource opens the authoritative root store of a custody home for its journal export and keeps it open -- the database's exclusive
// lock -- until release (#1611). The store must be there: a custody home signs through its checkpoint-started root store, and an export that does
// not find it (a --root-db left out, a store moved away) cannot tell whether a conflict is recorded beside it. It must be this home's: a finished
// checkpoint import, the store the custody home was bound to at admission (another home's import of the same checkpoint is not), and of the
// generation the journal is bound to. Its conflict record must hold no uncleared conflict, be readable and be the one the database names.
func (f *signerCustodyFlags) holdCheckpointSource() (release func(), err error) {
	db, err := f.openRoot()
	if err != nil {
		return nil, fmt.Errorf("%w: the custody home's root store: %w", ErrFaultedTransferSource, err)
	}
	defer func() {
		if err != nil {
			_ = db.Close()
		}
	}()
	if err := checkpointHome(db); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFaultedTransferSource, err)
	}
	// the store must be this home's own: another home's store of the same checkpoint is as valid and holds another conflict record
	if err := requireCustodyStore(f.dir(), db, f.base.PathWithDefault(f.RootDBFile, rootDBFileName)); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrFaultedTransferSource, err)
	}
	entry, err := db.CheckpointFollowerEntry()
	if err != nil {
		return nil, err
	}
	history, closeHistory, err := f.history()
	if err != nil {
		return nil, err
	}
	entries, err := historyEntries(history)
	closeHistory()
	if err != nil {
		return nil, err
	}
	ofGeneration := false
	for _, e := range entries {
		id, idErr := e.EntryID()
		if idErr != nil {
			return nil, idErr
		}
		ofGeneration = ofGeneration || id == entry
	}
	if !ofGeneration {
		return nil, fmt.Errorf("%w: the root store started from checkpoint entry %x, which is not in the history of generation %s: it is not this home's",
			ErrFaultedTransferSource, entry, f.UTBGenesisID)
	}
	if err := f.refuseFaultedSource(db); err != nil {
		return nil, err
	}
	return func() { _ = db.Close() }, nil
}

func stripConsensusKeyIfPresent(path string) error {
	holds, err := holdsConsensusKey(path)
	if err != nil || !holds {
		return err
	}
	return stripConsensusKey(path)
}

func historyEntries(history *utbstore.Store) ([]*types.RootTrustBaseV2, error) {
	var out []*types.RootTrustBaseV2
	for epoch := history.GenesisEpoch(); epoch <= history.Tip().Epoch; epoch++ {
		e, err := history.Entry(epoch)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// homeTrustBase is the trust base the home's root ran its store's epoch with.
func (f *signerCustodyFlags) homeTrustBase(epoch uint64) (*types.RootTrustBaseV1, error) {
	db, err := boltdb.New(f.base.PathWithDefault(f.TrustBaseDB, trustBaseDBFileName))
	if err != nil {
		return nil, err
	}
	defer db.Close()
	store, err := trustbase.NewTrustBaseStore(db, f.base.observe.Logger())
	if err != nil {
		return nil, err
	}
	tb, err := store.GetByEpoch(epoch)
	if err != nil {
		return nil, fmt.Errorf("the home's trust base of its store's epoch %d: %w", epoch, err)
	}
	return tb, nil
}

func namesKey(nodes []*types.NodeInfo, nodeID string, key []byte) bool {
	for _, n := range nodes {
		if n != nil && n.NodeID == nodeID && bytes.Equal(n.SigKey, key) {
			return true
		}
	}
	return false
}

// ErrStoreNotAuthoritative refuses a root store that cannot be the authoritative signing state of this identity's key in this generation.
var ErrStoreNotAuthoritative = errors.New("the root store is not the authoritative signing state of this key")

// authoritativeStore judges an ordinary root store before it is fenced: it must be this generation's store of this identity's key, and
// current. The generation's pinned history names the identity with the key; the trust base the home ran the store's epoch with is the
// history's entry of that epoch (network, epoch start and roster: a store of another deployment or generation is refused); the store
// reached the last epoch that named the key, and the tip when the tip names it (a backup from an earlier epoch is refused); and it holds
// signing history (a fresh store, which never voted in its epoch, is refused). A backup of the current epoch passes these checks: a backup is never
// the authoritative store, and only the store of the host that signed last may be exported.
func authoritativeStore(entries []*types.RootTrustBaseV2, home *types.RootTrustBaseV1, nodeID string, key []byte, st storage.SigningState, network types.NetworkID) error {
	if len(entries) == 0 {
		return fmt.Errorf("%w: the generation's history is empty", ErrStoreNotAuthoritative)
	}
	var lastNamed uint64
	var stEntry *types.RootTrustBaseV2
	for _, e := range entries {
		if namesKey(e.RootNodes, nodeID, key) {
			lastNamed = e.Epoch
		}
		if e.Epoch == st.Epoch {
			stEntry = e
		}
	}
	tip := entries[len(entries)-1]
	switch {
	case lastNamed == 0:
		return fmt.Errorf("%w: no entry of the generation's history names %s with this key", ErrStoreNotAuthoritative, nodeID)
	case tip.NetworkID != network:
		return fmt.Errorf("%w: the home's network %d is not the history's %d", ErrStoreNotAuthoritative, network, tip.NetworkID)
	case stEntry == nil:
		return fmt.Errorf("%w: the store's epoch %d is not in the generation's history (epochs %d..%d)", ErrStoreNotAuthoritative, st.Epoch,
			entries[0].Epoch, tip.Epoch)
	case st.Epoch < lastNamed:
		return fmt.Errorf("%w: the store is at epoch %d, but the history names the key up to epoch %d: an earlier store or a backup", ErrStoreNotAuthoritative,
			st.Epoch, lastNamed)
	case lastNamed == tip.Epoch && st.Epoch != tip.Epoch:
		return fmt.Errorf("%w: the key is a member at the tip epoch %d and the store is at epoch %d", ErrStoreNotAuthoritative, tip.Epoch, st.Epoch)
	case st.HighestVotedRound <= st.FirstRound && len(st.Decisions) == 0:
		return fmt.Errorf("%w: the store holds no signing history (a fresh store)", ErrStoreNotAuthoritative)
	}
	if home == nil || home.NetworkID != stEntry.NetworkID || home.Epoch != stEntry.Epoch || home.EpochStart != stEntry.EpochStart ||
		len(home.RootNodes) != len(stEntry.RootNodes) {
		return fmt.Errorf("%w: the home ran epoch %d with another trust base than the generation's history: another deployment or generation", ErrStoreNotAuthoritative, st.Epoch)
	}
	for _, n := range stEntry.RootNodes {
		var found bool
		for _, h := range home.RootNodes {
			found = found || h != nil && n != nil && h.NodeID == n.NodeID && bytes.Equal(h.SigKey, n.SigKey) && h.Stake == n.Stake
		}
		if !found {
			return fmt.Errorf("%w: the home ran epoch %d with another roster than the generation's history", ErrStoreNotAuthoritative, st.Epoch)
		}
	}
	return nil
}

func signerCustodyImportCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Install a transfer package as this checkpoint-started home's signer custody",
		Long: "Accepts only a complete package signed by its key, sealed to this home's prepared import (`signer-custody import-prepare`) and " +
			"not imported here before. keys.json must hold the transport key only. The voting gate starts off.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := f.requireTransportOnly(); err != nil {
				return err
			}
			binding, err := f.binding()
			if err != nil {
				return err
			}
			raw, err := os.ReadFile(f.pkg) // #nosec G304 -- operator supplied local file
			if err != nil {
				return err
			}
			bound, release, err := f.admitCheckpointHome()
			if err != nil {
				return err
			}
			defer release()
			j, err := signerjournal.ImportWithRoundTC(f.dir(), raw, binding, func(tc *rctypes.TimeoutCert) error {
				return f.verifyTransferRoundTC(tc, binding.Generation)
			})
			if err != nil {
				return err
			}
			defer j.Close()
			if err := bound(); err != nil {
				return err
			}
			h, err := j.Header()
			if err != nil {
				return err
			}
			return printJSON(cmd, custodyReport(h))
		},
	}
	f.add(cmd, true, false)
	cmd.Flags().StringVar(&f.protocolID, "utb-protocol-config-id", "", "the pinned protocolConfigId from the deployment's checked UTB manifest. Always supply it for import")
	cmd.Flags().StringVar(&f.q3Journal, "q3-journal-db", "", "the verified epoch history (default: $UBFT_HOME/"+q3JournalDBFileName+")")
	cmd.Flags().StringVar(&f.pkg, "package", "", "the transfer package")
	_ = cmd.MarkFlagRequired("package")
	return cmd
}

// Use the pinned protocol and the verified bundles, including epochs ahead of
// the local root store, to select the committee and signing rules.
func (f *signerCustodyFlags) verifyTransferRoundTC(tc *rctypes.TimeoutCert, generation [32]byte) error {
	if f.protocolID == "" {
		return errors.New("the package carries a timeout certificate. Add --utb-protocol-config-id with the protocolConfigId from the network's checked UTB manifest and retry the import.")
	}
	genesis, err := f.homeTrustBase(1)
	if err != nil {
		return err
	}
	protocol, err := pinnedProtocol(genesis, true, true, f.protocolID)
	if err != nil {
		return err
	}
	path := f.base.PathWithDefault(f.q3Journal, q3JournalDBFileName)
	if _, err := os.Stat(path); err != nil {
		return err
	}
	db, err := boltdb.New(path)
	if err != nil {
		return err
	}
	defer db.Close()
	rt, err := newRootQ3Runtime(db, genesis, protocol)
	if err != nil {
		return err
	}
	history := rt.History()
	first, err := history.UTBEntry(history.FirstEpoch())
	if err != nil {
		return err
	}
	id, err := first.EntryID()
	if err != nil || id != generation {
		return errors.New("the verified history is of another generation")
	}
	entry, err := history.ForEpoch(tc.Timeout.Epoch)
	if err != nil {
		return err
	}
	trust, err := trustbase.NewTrustBaseStore(memorydb.New(), f.base.observe.Logger())
	if err != nil {
		return err
	}
	if err := trust.BindSigningAuthority(rt); err != nil {
		return err
	}
	if err := trust.Store(genesis); err != nil {
		return err
	}
	var anchor *rctypes.EpochAnchor
	for epoch := history.FirstEpoch() + 1; epoch <= entry.Epoch(); epoch++ {
		e, err := history.ForEpoch(epoch)
		if err != nil {
			return err
		}
		projection := e.Projection()
		// The runtime store links projections by the hash of the previous
		// trust base, as it does when installing a verified epoch.
		projection.PreviousEntryHash, err = genesis.Hash(crypto.SHA256)
		if err != nil {
			return err
		}
		genesis, err = trust.InstallV2Projection(projection)
		if err != nil {
			return err
		}
	}
	if v, g, ok := entry.Handoff(); ok {
		anchor = &rctypes.EpochAnchor{GenesisID: g.ID(), Epoch: g.Epoch, Slot: g.Start - 1, StateRoot: v.Root}
	}
	return consensus.VerifyTransferRoundTC(tc, trust, anchor)
}

// admitCheckpointHome is the root store side of custody admission (import, first use): the home's store is a checkpoint-started store this binary
// runs, and the custody home is bound to it by the store's signing identity (#1611) -- only a fresh home, or one bound to this store, is admitted
// (beginCustodyAdmission). The store stays open, so no root runs on it, and the binding's lock stays held until release. bound records the binding
// once the admission created custody.
func (f *signerCustodyFlags) admitCheckpointHome() (bound func() error, release func(), err error) {
	path := f.base.PathWithDefault(f.RootDBFile, rootDBFileName)
	if _, err := os.Stat(path); err != nil {
		return nil, nil, fmt.Errorf("the root database %s: %w", path, err)
	}
	// opened as the root opens it: a store the root never ran gets its separate signing database here, and with it the identity the custody
	// home is bound to
	db, err := storage.OpenRootBoltStorage(path)
	if err != nil {
		return nil, nil, fmt.Errorf("opening the root database (stop the root first): %w", err)
	}
	if err := checkpointHome(db); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	if err := requireRegistryChain(db); err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	bound, unlock, err := beginCustodyAdmission(f.dir(), db)
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return bound, func() { unlock(); _ = db.Close() }, nil
}

// checkpointHome checks an open root store is a checkpoint-started store this binary runs: its replay format, and a finished import.
func checkpointHome(db storage.BoltDB) error {
	entry, err := db.CheckpointFollowerEntry()
	if err != nil {
		return err
	}
	if entry == ([32]byte{}) {
		return errors.New("signer custody is for a checkpoint-started home")
	}
	// custody is committed only to a home the root will run: one whose replay format this binary wrote and whose import finished
	if err := db.CheckReplayFormat(); err != nil {
		return err
	}
	if through, unfinished, err := db.CheckpointImportPending(); err != nil {
		return err
	} else if unfinished {
		return fmt.Errorf("%w (through epoch %d)", storage.ErrCheckpointImportUnfinished, through)
	}
	return nil
}

func signerCustodyFirstUseCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "init-first-use",
		Short: "Generate a new consensus key inside this home's key fence and create its signer journal",
		Long: "The key is generated here and exists nowhere else, so no instance can have signed with it; the statement is the operator's record " +
			"of the enrollment it is for. The generation's pinned UTB history is checked to its tip: no entry names the key, and the key signs only " +
			"in a later epoch. Enroll the printed key through the normal membership process. Refused over existing custody.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			statement, err := os.ReadFile(f.statement) // #nosec G304 -- operator supplied local file
			if err != nil {
				return err
			}
			if err := f.requireTransportOnly(); err != nil {
				return err
			}
			binding, err := f.binding()
			if err != nil {
				return err
			}
			bound, release, err := f.admitCheckpointHome()
			if err != nil {
				return err
			}
			defer release()
			history, closeHistory, err := f.history()
			if err != nil {
				return err
			}
			defer closeHistory()
			tip := history.Tip().Epoch
			if _, err := signerjournal.InitHome(f.dir()); err != nil {
				return err
			}
			j, err := signerjournal.CreateFirstUse(f.dir(), binding, signerjournal.FirstUse{Statement: statement, Epoch: tip})
			if err != nil {
				return err
			}
			defer j.Close()
			if err := bound(); err != nil {
				return err
			}
			if _, err := consensus.FirstUseEpoch(history, j.PublicKey()); err != nil {
				_ = j.Fault(err.Error())
				return err
			}
			h, err := j.Header()
			if err != nil {
				return err
			}
			r := custodyReport(h)
			r["key"] = fmt.Sprintf("0x%x", j.PublicKey())
			return printJSON(cmd, r)
		},
	}
	f.add(cmd, true, true)
	cmd.Flags().StringVar(&f.statement, "statement", "", "the operator's first-use statement")
	_ = cmd.MarkFlagRequired("statement")
	return cmd
}

func signerCustodyGateCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "gate",
		Short: "Turn the persistent checkpoint-voting gate of this home's generation on or off",
		Long: "The root must be stopped. --enable needs a build that permits checkpoint-started signing in the generation (production packages " +
			"permit none). --disable fences every later signature and keeps the journal.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if f.enable == f.disable {
				return errors.New("exactly one of --enable and --disable")
			}
			binding, err := f.binding()
			if err != nil {
				return err
			}
			// opening the gate needs a finished admission bound to this home's store; closing it fences more and is never refused for that
			if f.enable {
				release, err := f.holdBoundCustody()
				if err != nil {
					return err
				}
				defer release()
			}
			if f.enable && !consensus.CheckpointVotingPermitted(binding.Generation) {
				return fmt.Errorf("this build does not permit checkpoint-started signing in generation 0x%x", binding.Generation)
			}
			j, err := signerjournal.Open(f.dir(), binding)
			if err != nil {
				return err
			}
			defer j.Close()
			if err := j.SetGate(f.enable, binding.Generation); err != nil {
				return err
			}
			h, err := j.Header()
			if err != nil {
				return err
			}
			return printJSON(cmd, custodyReport(h))
		},
	}
	f.add(cmd, true, false)
	cmd.Flags().BoolVar(&f.enable, "enable", false, "turn the gate on for the generation")
	cmd.Flags().BoolVar(&f.disable, "disable", false, "turn the gate off")
	return cmd
}

func signerCustodyStatusCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	var decisions bool
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Print this home's key fence and signer journal (fails while a root holds them)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			fence, err := signerjournal.ReadFence(f.dir())
			if err != nil {
				return err
			}
			r := map[string]any{"fence": fence}
			if h, err := signerjournal.ReadHeader(f.dir()); err == nil {
				r["journal"] = custodyReport(h)
				if decisions {
					if r["decisions"], err = signerjournal.ReadDecisions(f.dir()); err != nil {
						return err
					}
				}
			} else if !errors.Is(err, signerjournal.ErrNoJournal) {
				return err
			}
			return printJSON(cmd, r)
		},
	}
	cmd.Flags().BoolVar(&decisions, "decisions", false, "also list every recorded decision: kind, epoch, round and the SHA-256 of its statement")
	return cmd
}

func custodyReport(h signerjournal.Header) map[string]any {
	r := map[string]any{"mode": h.Mode.String(), "state": h.State.String(), "session": h.Session, "admittedEpoch": h.AdmittedEpoch,
		"maxEpoch": h.MaxEpoch, "nodeId": h.Binding.NodeID, "generation": fmt.Sprintf("0x%x", h.Binding.Generation), "network": h.Binding.Network,
		"home": fmt.Sprintf("0x%x", h.Home), "gate": h.GateOpen(), "buildPermitsGeneration": consensus.CheckpointVotingPermitted(h.Binding.Generation)}
	if h.Fault != "" {
		r["fault"] = h.Fault
	}
	if h.Transfer != nil {
		r["transferredTo"] = fmt.Sprintf("0x%x", h.Transfer.Destination)
	}
	if h.ImportedFrom != nil {
		r["importedFromSession"] = h.ImportedFrom.Session
	}
	return r
}

// openSignerCustody opens the custody a checkpoint-started root signs through, bound to this node and the generation; the key is the one the
// home's fence holds. keys.json must carry the transport key only.
func openSignerCustody(base *baseFlags, keyConfFile string, keyConf *KeyConf, network types.NetworkID, utbGenesisID string, batchWrites bool) (*signerjournal.Journal, error) {
	holds, err := holdsConsensusKey(base.PathWithDefault(keyConfFile, keyConfFileName))
	if err != nil {
		return nil, err
	}
	if holds {
		return nil, ErrCustodyKeyInKeyConf
	}
	generation, err := parseCustodyHash("utb-genesis-id", utbGenesisID)
	if err != nil {
		return nil, err
	}
	nodeID, err := keyConf.NodeID()
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(base.PathWithDefault("", signerjournal.FileName))
	binding := signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID.String()}
	// an operator command (status, gate) holds the files for a moment: a root that starts meanwhile waits for it, within custodyOpenWait. A
	// root that holds them is still refused, once the wait is over.
	deadline := time.Now().Add(custodyOpenWait)
	for {
		j, err := signerjournal.OpenWithSigningBatch(dir, binding, batchWrites)
		if !errors.Is(err, signerjournal.ErrLocked) || !time.Now().Before(deadline) {
			return j, err
		}
		time.Sleep(custodyOpenRetry)
	}
}

// custodyOpenWait bounds how long a starting root waits for an operator command that holds its signer custody files.
var custodyOpenWait, custodyOpenRetry = 15 * time.Second, 250 * time.Millisecond

func signerCustodySignEnrollmentCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "sign-enrollment",
		Short: "Sign an enrollment statement (standing, VR registration, custody registration) with this home's fenced key",
		Long: "The request is the file `ubft validator apply --root-proof/--custody-pop` writes. The statement is decoded as its typed fields and " +
			"checked against this home's custody (its root node, key and network); the contract digest is rebuilt from those fields, and the " +
			"request's digest must be that one. The signature is a journal decision at the statement's on-chain slot (the identity's binding " +
			"version, the registration or custody nonce): recorded before it is written out, the same again for the same statement, refused for " +
			"another statement at the same slot. The voting gate is not needed; transferred or faulted custody signs nothing, nor does a custody home " +
			"whose admission did not finish or that is not bound to its root store (--root-db). The root must be stopped.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			raw, err := os.ReadFile(f.request) // #nosec G304 -- operator supplied local file
			if err != nil {
				return err
			}
			var req enrollmentFile
			if err := json.Unmarshal(raw, &req); err != nil {
				return fmt.Errorf("%s: %w", f.request, err)
			}
			kind, err := signerjournal.ParseEnrollmentKind(req.Kind)
			if err != nil {
				return err
			}
			e, err := signerjournal.DecodeEnrollment(kind, req.Statement)
			if err != nil {
				return err
			}
			if err := f.requireTransportOnly(); err != nil {
				return err
			}
			binding, err := f.binding()
			if err != nil {
				return err
			}
			// the key signs only for a custody home whose admission finished, bound to this home's store (#1611); the voting gate is not needed
			release, err := f.holdBoundCustody()
			if err != nil {
				return err
			}
			defer release()
			j, err := signerjournal.Open(f.dir(), binding)
			if err != nil {
				return err
			}
			defer j.Close()
			b := binding
			b.Key = j.PublicKey()
			digest, err := signerjournal.EnrollmentDigest(b, e)
			if err != nil {
				return err
			}
			if !bytes.Equal(req.Digest, digest[:]) || !bytes.Equal(req.Key, b.Key) {
				return fmt.Errorf("%w: the request's digest or key is not the one its statement gives for this custody", signerjournal.ErrEnrollment)
			}
			sig, err := j.SignEnrollment(e)
			if err != nil {
				return err
			}
			if err := vrclient.VerifyProof(digest, b.Key, sig); err != nil {
				return err
			}
			out := enrollmentFile{Kind: kind.String(), Statement: req.Statement, Digest: digest[:], Key: b.Key, Signature: sig, Summary: enrollmentSummary(e)}
			data, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return err
			}
			if err := writeFileAtomic(f.out, append(data, '\n'), true); err != nil {
				return err
			}
			return printJSON(cmd, map[string]any{"kind": out.Kind, "proof": f.out, "statement": out.Summary})
		},
	}
	f.add(cmd, true, false)
	cmd.Flags().StringVar(&f.request, "request", "", "the enrollment request file")
	cmd.Flags().StringVar(&f.out, "out", "", "the proof file to write")
	_ = cmd.MarkFlagRequired("request")
	_ = cmd.MarkFlagRequired("out")
	return cmd
}
