package cmd

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	utbstore "github.com/unicitynetwork/bft-core/core/trustbase/store"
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
	TrustBaseDB      string
	UTBGenesisFile   string
	UTBGenesisID     string
	UTBEntriesDBFile string
	destination      string
	out              string
	pkg              string
	statement        string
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
	cmd.AddCommand(signerCustodyHomeIDCmd(base), signerCustodyExportCmd(base), signerCustodyImportCmd(base), signerCustodyFirstUseCmd(base),
		signerCustodyGateCmd(base), signerCustodyStatusCmd(base))
	return cmd
}

func signerCustodyHomeIDCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "home-id",
		Short: "Create this home's key fence if needed and print its identity: the destination a transfer package is sealed to",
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
			"signing state (and its handoff member's readiness records) with the key from keys.json, after checking that the store and the key are " +
			"this generation's and this identity's. Either way the source is fenced first and signs nothing afterwards, the key is sealed to the " +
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
	cmd.Flags().StringVar(&f.destination, "to", "", "the destination home's identity (`signer-custody home-id` there)")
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
	if err == nil {
		err = namedByHistory(history, nodeID.String(), key)
	}
	closeHistory()
	if err != nil {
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

func stripConsensusKeyIfPresent(path string) error {
	holds, err := holdsConsensusKey(path)
	if err != nil || !holds {
		return err
	}
	return stripConsensusKey(path)
}

// namedByHistory checks that some entry of the generation's pinned history names this identity with this key: the store's signing state is
// of a key this generation knew under this identity.
func namedByHistory(history *utbstore.Store, nodeID string, key []byte) error {
	for epoch := history.GenesisEpoch(); epoch <= history.Tip().Epoch; epoch++ {
		e, err := history.Entry(epoch)
		if err != nil {
			return err
		}
		for _, n := range e.RootNodes {
			if n != nil && n.NodeID == nodeID && bytes.Equal(n.SigKey, key) {
				return nil
			}
		}
	}
	return fmt.Errorf("no entry of the generation's history names %s with this key: the store is not this identity's signing state", nodeID)
}

func signerCustodyImportCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Install a transfer package as this checkpoint-started home's signer custody",
		Long: "Accepts only a complete package signed by its key, sealed to this home's key fence (`signer-custody home-id`) and not imported " +
			"here before. keys.json must hold the transport key only. The voting gate starts off.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := f.requireTransportOnly(); err != nil {
				return err
			}
			binding, err := f.binding()
			if err != nil {
				return err
			}
			if err := f.requireCheckpointHome(); err != nil {
				return err
			}
			raw, err := os.ReadFile(f.pkg) // #nosec G304 -- operator supplied local file
			if err != nil {
				return err
			}
			j, err := signerjournal.Import(f.dir(), raw, binding)
			if err != nil {
				return err
			}
			defer j.Close()
			h, err := j.Header()
			if err != nil {
				return err
			}
			return printJSON(cmd, custodyReport(h))
		},
	}
	f.add(cmd, true, false)
	cmd.Flags().StringVar(&f.pkg, "package", "", "the transfer package")
	_ = cmd.MarkFlagRequired("package")
	return cmd
}

func (f *signerCustodyFlags) requireCheckpointHome() error {
	db, err := f.openRoot()
	if err != nil {
		return err
	}
	defer db.Close()
	entry, err := db.CheckpointFollowerEntry()
	if err != nil {
		return err
	}
	if entry == ([32]byte{}) {
		return errors.New("signer custody is for a checkpoint-started home")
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
			if err := f.requireCheckpointHome(); err != nil {
				return err
			}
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
			} else if !errors.Is(err, signerjournal.ErrNoJournal) {
				return err
			}
			return printJSON(cmd, r)
		},
	}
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
func openSignerCustody(base *baseFlags, keyConfFile string, keyConf *KeyConf, network types.NetworkID, utbGenesisID string) (*signerjournal.Journal, error) {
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
	return signerjournal.Open(dir, signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID.String()})
}
