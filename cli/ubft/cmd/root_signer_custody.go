package cmd

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/trustbase"
	"github.com/unicitynetwork/bft-core/core/rootchain/signerjournal"
	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

// signerCustodyFlags are the flags every signer-custody command shares: the home's root store and trust base, the node key and the
// generation the journal is bound to.
type signerCustodyFlags struct {
	keyConfFlags
	base           *baseFlags
	RootDBFile     string
	TrustBaseDB    string
	JournalFile    string
	UTBGenesisID   string
	destination    string
	out            string
	pkg            string
	statement      string
	enable, disble bool
}

func (f *signerCustodyFlags) add(cmd *cobra.Command, generation bool) {
	f.addKeyConfFlags(cmd, false)
	cmd.Flags().StringVar(&f.RootDBFile, "root-db", "", "path to the root database (default: $UBFT_HOME/"+rootDBFileName+")")
	cmd.Flags().StringVar(&f.TrustBaseDB, "trust-base-db", "", "path to the trust base database (default: $UBFT_HOME/"+trustBaseDBFileName+")")
	cmd.Flags().StringVar(&f.JournalFile, "signer-journal", "", "path to the signer journal (default: $UBFT_HOME/"+signerjournal.FileName+")")
	if generation {
		cmd.Flags().StringVar(&f.UTBGenesisID, "utb-genesis-id", "", "the generation: the EntryID of its UTB genesis entry (0x-prefixed SHA-256)")
		_ = cmd.MarkFlagRequired("utb-genesis-id")
	}
}

func (f *signerCustodyFlags) journalPath() string {
	return f.base.PathWithDefault(f.JournalFile, signerjournal.FileName)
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

func (f *signerCustodyFlags) trust() (*trustbase.TrustBaseStore, func(), error) {
	db, err := boltdb.New(f.base.PathWithDefault(f.TrustBaseDB, trustBaseDBFileName))
	if err != nil {
		return nil, nil, err
	}
	store, err := trustbase.NewTrustBaseStore(db, f.base.observe.Logger())
	if err != nil {
		_ = db.Close()
		return nil, nil, err
	}
	return store, func() { _ = db.Close() }, nil
}

func parseCustodyHash(name, value string) ([32]byte, error) {
	raw, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(value), "0x"))
	if err != nil || len(raw) != 32 {
		return [32]byte{}, fmt.Errorf("--%s: a 32-byte hex value is required", name)
	}
	return [32]byte(raw), nil
}

// binding is this node's journal binding: the generation, the network of the home's genesis trust base, the node identity and its key.
func (f *signerCustodyFlags) binding() (signerjournal.Binding, abcrypto.Signer, error) {
	generation, err := parseCustodyHash("utb-genesis-id", f.UTBGenesisID)
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	keyConf, err := f.loadKeyConf(f.base, false)
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	nodeID, err := keyConf.NodeID()
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	signer, err := keyConf.Signer()
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	verifier, err := signer.Verifier()
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	key, err := verifier.MarshalPublicKey()
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	trust, closeTrust, err := f.trust()
	if err != nil {
		return signerjournal.Binding{}, nil, err
	}
	defer closeTrust()
	genesis, err := trust.LoadFirst()
	if err != nil {
		return signerjournal.Binding{}, nil, fmt.Errorf("the home's genesis trust base: %w", err)
	}
	return signerjournal.Binding{Network: genesis.NetworkID, Generation: generation, NodeID: nodeID.String(), Key: key}, signer, nil
}

func printJSON(cmd *cobra.Command, v any) error {
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// rootSignerCustodyCmd is the operator side of the design's section 2: a returning key moves with its authoritative signing store, a first-use
// key gets a fresh journal only while no verified roster names it, and the persistent checkpoint-voting gate is turned on or off per generation.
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
		Short: "Print this home's identity: the destination a transfer package must name",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			db, err := f.openRoot()
			if err != nil {
				return err
			}
			defer db.Close()
			id, err := db.HomeID()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "0x%x\n", id)
			return err
		},
	}
	f.add(cmd, false)
	return cmd
}

func signerCustodyExportCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "export",
		Short: "Fence this home's signing state and write the transfer package for one destination home",
		Long: "The root must be stopped. The signing state (the signer journal, or the root store of a root without one) is fenced first: " +
			"afterwards this home signs nothing, and the package can be imported only by the destination home. Run again with the same " +
			"destination to resume an interrupted export; another destination is refused.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			dest, err := parseCustodyHash("to", f.destination)
			if err != nil {
				return err
			}
			if f.out == "" {
				return errors.New("--out is required")
			}
			binding, _, err := f.binding()
			if err != nil {
				return err
			}
			db, err := f.openRoot()
			if err != nil {
				return err
			}
			defer db.Close()
			home, err := db.HomeID()
			if err != nil {
				return err
			}
			_ = os.Remove(f.out) // the package is derived from the fenced state; a resumed export writes it again
			var transfer signerjournal.Transfer
			if _, statErr := os.Stat(f.journalPath()); statErr == nil {
				out, err := os.OpenFile(f.out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- operator supplied local file
				if err != nil {
					return err
				}
				transfer, err = signerjournal.ExportTransfer(f.journalPath(), binding, home, dest, out)
				if cerr := out.Close(); err == nil {
					err = cerr
				}
				if err != nil {
					_ = os.Remove(f.out)
					return err
				}
			} else {
				state, err := db.FenceSignerTransfer(dest)
				if err != nil {
					return err
				}
				if transfer, err = signerjournal.BuildTransfer(f.out, binding, home, consensus.TransferSigningState(state), dest); err != nil {
					return err
				}
			}
			return printJSON(cmd, map[string]any{"package": f.out, "destination": fmt.Sprintf("0x%x", transfer.Destination),
				"fencedSession": transfer.Session, "transfer": fmt.Sprintf("0x%x", transfer.Nonce)})
		},
	}
	f.add(cmd, true)
	cmd.Flags().StringVar(&f.destination, "to", "", "the destination home's identity (`signer-custody home-id` there)")
	cmd.Flags().StringVar(&f.out, "out", "", "the transfer package to write")
	return cmd
}

func signerCustodyImportCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "import",
		Short: "Install a transfer package as this checkpoint-started home's signer journal",
		Long: "Accepts only a package that an export fenced for this home. A copied or backed-up journal is refused. The journal's voting gate " +
			"starts off.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			binding, _, err := f.binding()
			if err != nil {
				return err
			}
			db, err := f.openRoot()
			if err != nil {
				return err
			}
			defer db.Close()
			if entry, err := db.CheckpointFollowerEntry(); err != nil {
				return err
			} else if entry == ([32]byte{}) {
				return errors.New("signer custody is for a checkpoint-started home")
			}
			home, err := db.HomeID()
			if err != nil {
				return err
			}
			j, err := signerjournal.Import(f.pkg, f.journalPath(), binding, home)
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
	f.add(cmd, true)
	cmd.Flags().StringVar(&f.pkg, "package", "", "the transfer package")
	_ = cmd.MarkFlagRequired("package")
	return cmd
}

func signerCustodyFirstUseCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "init-first-use",
		Short: "Create the signer journal of a newly generated key that no verified roster names",
		Long: "The statement is the operator's evidence that the consensus key was newly generated, is held exclusively and was never enabled for " +
			"voting. It is refused for a key that any verified roster up to the installed epoch names, under any identity, and over an existing " +
			"journal: a key whose journal was lost takes the returning path or a fresh binding.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			statement, err := os.ReadFile(f.statement) // #nosec G304 -- operator supplied local file
			if err != nil {
				return err
			}
			binding, _, err := f.binding()
			if err != nil {
				return err
			}
			db, err := f.openRoot()
			if err != nil {
				return err
			}
			defer db.Close()
			if entry, err := db.CheckpointFollowerEntry(); err != nil {
				return err
			} else if entry == ([32]byte{}) {
				return errors.New("signer custody is for a checkpoint-started home")
			}
			anchor, err := db.ReadEpochAnchorSafety()
			if err != nil {
				return err
			}
			if anchor == nil {
				return errors.New("the home has no installed epoch: import a boundary first")
			}
			trust, closeTrust, err := f.trust()
			if err != nil {
				return err
			}
			defer closeTrust()
			if err := consensus.FirstUseAdmissible(trust, binding.Key, anchor.Epoch); err != nil {
				return err
			}
			home, err := db.HomeID()
			if err != nil {
				return err
			}
			j, err := signerjournal.CreateFirstUse(f.journalPath(), binding, home, signerjournal.FirstUse{Statement: statement, Epoch: anchor.Epoch})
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
	f.add(cmd, true)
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
			if f.enable == f.disble {
				return errors.New("exactly one of --enable and --disable")
			}
			binding, _, err := f.binding()
			if err != nil {
				return err
			}
			if f.enable && !consensus.CheckpointVotingPermitted(binding.Generation) {
				return fmt.Errorf("this build does not permit checkpoint-started signing in generation 0x%x", binding.Generation)
			}
			db, err := f.openRoot()
			if err != nil {
				return err
			}
			home, err := db.HomeID()
			_ = db.Close()
			if err != nil {
				return err
			}
			j, err := signerjournal.Open(f.journalPath(), binding, home)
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
	f.add(cmd, true)
	cmd.Flags().BoolVar(&f.enable, "enable", false, "turn the gate on for the generation")
	cmd.Flags().BoolVar(&f.disble, "disable", false, "turn the gate off")
	return cmd
}

func signerCustodyStatusCmd(base *baseFlags) *cobra.Command {
	f := &signerCustodyFlags{base: base}
	cmd := &cobra.Command{
		Use:   "status",
		Short: "Print the signer journal's custody record (fails while a root holds the journal)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			h, err := signerjournal.ReadHeader(f.journalPath())
			if err != nil {
				return err
			}
			return printJSON(cmd, custodyReport(h))
		},
	}
	f.add(cmd, false)
	return cmd
}

func custodyReport(h signerjournal.Header) map[string]any {
	r := map[string]any{"mode": h.Mode.String(), "state": h.State.String(), "session": h.Session, "admittedEpoch": h.AdmittedEpoch,
		"nodeId": h.Binding.NodeID, "generation": fmt.Sprintf("0x%x", h.Binding.Generation), "network": h.Binding.Network,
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

// openSignerCustody opens the journal a checkpoint-started root signs through, bound to this node, the generation and the home.
func openSignerCustody(base *baseFlags, journalFile string, keyConf *KeyConf, network types.NetworkID, utbGenesisID string,
	rootStore storage.BoltDB,
) (*signerjournal.Journal, abcrypto.Signer, error) {
	generation, err := parseCustodyHash("utb-genesis-id", utbGenesisID)
	if err != nil {
		return nil, nil, err
	}
	nodeID, err := keyConf.NodeID()
	if err != nil {
		return nil, nil, err
	}
	signer, err := keyConf.Signer()
	if err != nil {
		return nil, nil, err
	}
	verifier, err := signer.Verifier()
	if err != nil {
		return nil, nil, err
	}
	key, err := verifier.MarshalPublicKey()
	if err != nil {
		return nil, nil, err
	}
	home, err := rootStore.HomeID()
	if err != nil {
		return nil, nil, err
	}
	j, err := signerjournal.Open(base.PathWithDefault(journalFile, signerjournal.FileName),
		signerjournal.Binding{Network: network, Generation: generation, NodeID: nodeID.String(), Key: key}, home)
	if err != nil {
		return nil, nil, err
	}
	return j, signer, nil
}
