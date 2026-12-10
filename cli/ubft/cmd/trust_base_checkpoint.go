package cmd

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	ethereum "github.com/ethereum/go-ethereum/core/types"
	"github.com/spf13/cobra"

	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

// Operator and auditor tools for the opt-in checkpoint evidence (design §3). Every object is bounded before it is decoded, and none of these
// commands sends anything, changes a signed entry, a standard page, an SDK download or an activation-history answer.

// checkpointFileBudget bounds one evidence or entry file read from disk. The sidecar limits bound the object itself; this only keeps a wrong
// path (a disk image, a log) from being read into memory.
const checkpointFileBudget = 4 << 20

// checkpointDirBudget bounds one sidecar-directory scan: the per-file bound stops one bad path, and this stops a directory of them. It is charged with
// the bytes actually read, so a symlinked object counts for its target.
var checkpointDirBudget int64 = 256 << 20

// readBoundedFile reads at most max bytes and refuses a larger file instead of truncating it.
func readBoundedFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 -- operator supplied local file
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > max {
		return nil, fmt.Errorf("%s is %d bytes, at most %d", path, info.Size(), max)
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, max)
	}
	return raw, nil
}

// writeAtomic writes a file through a temporary in the same directory: an interrupted export leaves the previous file, not half of a new one.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no part file survives a failure
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Chmod(f.Name(), mode); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// readRootTrustBase and readEntry are the two genesis/reference files, decoded with their own bounds: a wrong path (a disk image, a log) is refused
// before it is read into memory.
func readRootTrustBase(path string) (*types.RootTrustBaseV1, error) {
	raw, err := readBoundedFile(path, checkpointFileBudget)
	if err != nil {
		return nil, err
	}
	tb := &types.RootTrustBaseV1{}
	if err := json.Unmarshal(raw, tb); err != nil {
		return nil, fmt.Errorf("reading trust base %q: %w", path, err)
	}
	return tb, nil
}

// readHistory reads the entry files an operator has from its own store, oldest file first when a directory is given. It is bounded in files as well
// as in bytes: an entry history is a handful of small CBOR files, and a wrong directory must not be walked into memory.
//
// A file may also hold a page of entries, a CBOR array of entry byte strings, which is how an archive carries a lineage too deep for one file
// per epoch: a boundary at epoch 1,025 has 1,025 signed entries. Both forms are accepted in one list and in one directory, and the result is the
// same history either way.
func readHistory(list string) ([]*types.RootTrustBaseV2, error) {
	const maxEntries = rootArchiveHistoryEntries
	var out []*types.RootTrustBaseV2
	add := func(path string) error {
		// A page of entries is bounded like an archive's history page, not like a single entry file.
		raw, err := readBoundedFile(path, rootArchiveHistoryLimit)
		if err != nil {
			return err
		}
		entries := [][]byte{raw}
		if entry, err := types.DecodeRootTrustBaseV2(raw); err != nil || entry == nil {
			// Not a single entry: it must then be a page of them. A page that does not decode is refused here, naming the file, rather than
			// failing later against a history it was never part of.
			var page [][]byte
			if pageErr := types.Cbor.Unmarshal(raw, &page); pageErr != nil || len(page) == 0 {
				return fmt.Errorf("decoding entry %q: %w", path, err)
			}
			entries = page
		}
		for _, encoded := range entries {
			if len(out) >= maxEntries {
				return fmt.Errorf("the history has more than %d entries", maxEntries)
			}
			e, err := types.DecodeRootTrustBaseV2(encoded)
			if err != nil {
				return fmt.Errorf("decoding entry %q: %w", path, err)
			}
			out = append(out, e)
		}
		return nil
	}
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		info, err := os.Stat(item)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			if err := add(item); err != nil {
				return nil, err
			}
			continue
		}
		entries, err := os.ReadDir(item) // sorted by name, which is how an operator numbers its epochs
		if err != nil {
			return nil, err
		}
		for _, de := range entries {
			if de.IsDir() || strings.HasPrefix(de.Name(), ".") {
				continue
			}
			if err := add(filepath.Join(item, de.Name())); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("the entry history is empty")
	}
	return out, nil
}

func readEntry(path string) (*types.RootTrustBaseV2, error) {
	raw, err := readBoundedFile(path, checkpointFileBudget)
	if err != nil {
		return nil, err
	}
	entry, err := types.DecodeRootTrustBaseV2(raw)
	if err != nil {
		return nil, fmt.Errorf("decoding entry %q: %w", path, err)
	}
	return entry, nil
}

func parseCheckpointPin(name, value string) ([32]byte, error) {
	var out [32]byte
	raw, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	if err != nil || len(raw) != len(out) {
		return out, fmt.Errorf("--%s must be a 0x-prefixed %d-byte hex string", name, len(out))
	}
	copy(out[:], raw)
	return out, nil
}

// openInput is the auditor's own inputs: the two pins and release files it obtained itself, and the entry history it verified from them. Neither the
// sidecar nor its source contributes an entry, a signing rule or a pin.
type openInput struct {
	pins         checkpoint.Pins
	genesis      string
	genesisEntry string
	history      string
	entry        string
	genesisID    string
	configID     string
}

func (in *openInput) flags(cmd *cobra.Command) {
	cmd.Flags().StringVar(&in.genesis, "genesis", "", "the chain's genesis trust base (JSON), from the operator's own release")
	cmd.Flags().StringVar(&in.genesisEntry, "genesis-entry", "", "the genesis entry (CBOR) the genesis trust base gives")
	cmd.Flags().StringVar(&in.history, "history", "", "the entry files from the genesis entry to the successor (files or a directory, comma separated)")
	cmd.Flags().StringVar(&in.genesisID, "utb-genesis-id", "", "the pinned genesis EntryID (0x-prefixed SHA-256)")
	cmd.Flags().StringVar(&in.configID, "config-id", "", "the pinned protocol tuple identity (0x-prefixed SHA-256)")
}

// required makes every input mandatory: opening an object with fewer of them would mean trusting the object for the rest.
func (in *openInput) required(cmd *cobra.Command) error {
	for _, flag := range []string{"genesis", "genesis-entry", "history", "utb-genesis-id", "config-id"} {
		if err := cmd.MarkFlagRequired(flag); err != nil {
			return err
		}
	}
	return nil
}

// load derives the deployment and verifies the entry chain: the successor entry is the history's tip, and the history starts at the pinned genesis
// entry. The signing scheme and the profile come from the pinned tuple (SigningConfig/ProfileOf), never from a flag.
func (in *openInput) load() (checkpoint.Deployment, *checkpoint.History, *types.RootTrustBaseV2, error) {
	var err error
	if in.pins.GenesisEntryID, err = parseCheckpointPin("utb-genesis-id", in.genesisID); err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	if in.pins.ConfigID, err = parseCheckpointPin("config-id", in.configID); err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	genesis, err := readRootTrustBase(in.genesis)
	if err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	genesisEntry, err := readEntry(in.genesisEntry)
	if err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	d := checkpoint.Deployment{Pins: in.pins, Genesis: genesis, GenesisEntry: genesisEntry}
	if _, err := checkpoint.ProfileOf(genesis, genesisEntry, in.pins); err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	chain, err := readHistory(in.history)
	if err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	h, err := checkpoint.VerifyHistory(in.pins, chain)
	if err != nil {
		return checkpoint.Deployment{}, nil, nil, err
	}
	successor, ok := h.Entry(h.Tip())
	if !ok {
		return checkpoint.Deployment{}, nil, nil, fmt.Errorf("%w: the history has no entry", checkpoint.ErrEntry)
	}
	if in.entry != "" {
		named, err := readEntry(in.entry)
		if err != nil {
			return checkpoint.Deployment{}, nil, nil, err
		}
		want, err := named.EntryID()
		if err != nil {
			return checkpoint.Deployment{}, nil, nil, err
		}
		got, err := successor.EntryID()
		if err != nil {
			return checkpoint.Deployment{}, nil, nil, err
		}
		if got != want {
			return checkpoint.Deployment{}, nil, nil, fmt.Errorf("%w: --entry is 0x%x, the history ends at the entry 0x%x (epoch %d)",
				checkpoint.ErrEntry, want, got, h.Tip())
		}
	}
	return d, h, successor, nil
}

// checkpointOpenCmd opens one evidence sidecar against the auditor's own deployment: the genesis files, the two pins it obtained itself, and the entry
// history it verified from that pin.
func checkpointOpenCmd() *cobra.Command {
	var sidecar string
	var in openInput
	var asJSON bool
	cmd := &cobra.Command{Use: "checkpoint-open", Short: "Open one evidence sidecar offline against the operator's own pin",
		Long: `Checks, offline and without asking the node that produced the object, that a sidecar is the evidence of one handoff: the descriptor is
the one the successor entry names, the outgoing committee committed H and endorsed the entry, the state at H certifies the frozen block, and the
RLP header is that block with the certified state root.

The entries whose proofs are checked are the operator's own verified history, not files handed over with the object: the history starts at the pinned
genesis entry and every later entry is signed by the quorum of the epoch before it, so a self-consistent chain of another history is refused. The
signing scheme and the profile are the pinned tuple's fields; there is no flag that could set them differently.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			d, h, successor, err := in.load()
			if err != nil {
				return err
			}
			raw, err := readBoundedFile(sidecar, int64(checkpoint.DefaultLimits().MaxTotal))
			if err != nil {
				return err
			}
			opened, err := checkpoint.OpenEvidence(d, h, raw, checkpoint.Limits{})
			if err != nil {
				return err
			}
			if id, err := successor.EntryID(); err != nil || id != opened.EntryID {
				return fmt.Errorf("%w: the sidecar is for the entry 0x%x, the history ends at 0x%x", checkpoint.ErrEntry, opened.EntryID, id)
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(w).Encode(struct {
					EntryID       string `json:"entryId"`
					Digest        string `json:"sidecarDigest"`
					Bytes         int    `json:"sidecarBytes"`
					Profile       uint8  `json:"profile"`
					Network       uint64 `json:"network"`
					Epoch         uint64 `json:"epoch"`
					PreviousEpoch uint64 `json:"previousEpoch"`
					OrderedRound  uint64 `json:"orderedRound"`
					Activation    uint64 `json:"activationRound"`
					ShardRound    uint64 `json:"shardRound"`
					SealRound     uint64 `json:"commitSealRound"`
					Block         uint64 `json:"blockNumber"`
					BlockTime     uint64 `json:"blockTime"`
					ReferenceTime uint64 `json:"referenceTime"`
				}{fmt.Sprintf("0x%x", opened.EntryID), fmt.Sprintf("0x%x", opened.Digest), opened.Size, uint8(opened.Profile), opened.Network,
					opened.Descriptor.NextEpoch, opened.PreviousEpoch, opened.Descriptor.OrderedRound, opened.Descriptor.ActivationRound,
					opened.Descriptor.ShardRound, opened.CommitSealRound, opened.BlockNumber, opened.BlockTime,
					opened.Descriptor.Timestamp})
			}
			_, err = fmt.Fprintf(w, "checkpoint of epoch %d is opened: handoff record of root round %d of epoch %d, frozen block %d at shard round %d,\n"+
				"certified reference time %d, header time %d, state root %x; sidecar %d bytes, digest 0x%x (transfer only).\n",
				opened.Descriptor.NextEpoch, opened.Descriptor.OrderedRound, opened.PreviousEpoch, opened.BlockNumber, opened.Descriptor.ShardRound,
				opened.Descriptor.Timestamp, opened.BlockTime, opened.Descriptor.StateRoot, opened.Size, opened.Digest)
			return err
		}}
	cmd.Flags().StringVar(&sidecar, "sidecar", "", "the evidence object to open")
	in.flags(cmd)
	cmd.Flags().StringVar(&in.entry, "entry", "", "the successor entry the sidecar is for (CBOR, optional: the history's tip is checked)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the opened checkpoint as JSON")
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		_ = cmd.MarkFlagRequired("sidecar")
		return in.required(cmd)
	}
	return cmd
}

// checkpointExportCmd frames native evidence into one bounded sidecar, for an archive or an operator to publish as an independent object.
func checkpointExportCmd() *cobra.Command {
	var descriptor, body, proof, conf, ir, trHash, shardPath, unicityPath, header, entry, out string
	var limits checkpoint.Limits
	cmd := &cobra.Command{Use: "checkpoint-export", Short: "Frame native handoff evidence into one bounded sidecar object",
		Long: `Writes one canonical, size-bounded evidence object from the parts an archive already holds: the descriptor, the successor body the handoff
record commits, the record's commit proof, the frozen shard's configuration, input record and tree paths, and the RLP header. The successor entry
names the descriptor and derives from the body, so its EntryID is printed for the catalogue. Nothing is verified here: open the object with
checkpoint-open before you rely on it.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var e checkpoint.Evidence
			var err error
			if e.Descriptor, err = readBoundedFile(descriptor, int64(checkpoint.DefaultLimits().MaxDescriptor)); err != nil {
				return err
			}
			d, err := checkpoint.Decode(e.Descriptor)
			if err != nil {
				return fmt.Errorf("descriptor: %w", err)
			}
			if e.Body, err = readBoundedFile(body, int64(checkpoint.DefaultLimits().MaxBody)); err != nil {
				return err
			}
			if _, err := q3format.DecodeBodyUnchecked(e.Body); err != nil {
				return fmt.Errorf("successor body: %w", err)
			}
			if raw, err := readBoundedFile(proof, int64(checkpoint.DefaultLimits().MaxCommitProof)); err != nil {
				return err
			} else if err := types.Cbor.Unmarshal(raw, &e.Commit); err != nil {
				return fmt.Errorf("commit proof: %w", err)
			}
			var config types.PartitionDescriptionRecord
			if raw, err := readBoundedFile(conf, int64(checkpoint.DefaultLimits().MaxConfig)); err != nil {
				return err
			} else if err := types.Cbor.Unmarshal(raw, &config); err != nil {
				return fmt.Errorf("shard configuration: %w", err)
			}
			e.Config = &config
			var inputRecord types.InputRecord
			if raw, err := readBoundedFile(ir, int64(checkpoint.DefaultLimits().MaxInputRecord)); err != nil {
				return err
			} else if err := types.Cbor.Unmarshal(raw, &inputRecord); err != nil {
				return fmt.Errorf("input record: %w", err)
			}
			e.InputRecord = &inputRecord
			tr, err := parseCheckpointPin("tr-hash", trHash)
			if err != nil {
				return err
			}
			e.TRHash = tr[:]
			if raw, err := readBoundedFile(shardPath, int64(checkpoint.DefaultLimits().MaxTree)); err != nil {
				return err
			} else if err := types.Cbor.Unmarshal(raw, &e.ShardTree); err != nil {
				return fmt.Errorf("shard path: %w", err)
			}
			if raw, err := readBoundedFile(unicityPath, int64(checkpoint.DefaultLimits().MaxTree)); err != nil {
				return err
			} else if err := types.Cbor.Unmarshal(raw, &e.UnicityTree); err != nil {
				return fmt.Errorf("Unicity path: %w", err)
			}
			if e.Header, err = readBoundedFile(header, int64(checkpoint.DefaultLimits().MaxHeader)); err != nil {
				return err
			}
			raw, err := checkpoint.Export(e, limits)
			if err != nil {
				return err
			}
			// the entry names the descriptor: an entry that does not is refused before the output is replaced, so a failed export leaves the previous
			// file rather than a new object of an unknown handoff
			successor, err := readEntry(entry)
			if err != nil {
				return err
			}
			if _, err := checkpoint.Open(checkpoint.Checkpoint, successor, e.Descriptor); err != nil {
				return fmt.Errorf("--entry does not name this descriptor: %w", err)
			}
			id, err := successor.EntryID()
			if err != nil {
				return err
			}
			if err := writeAtomic(out, raw, 0o644); err != nil {
				return err
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote %s: %d bytes, digest 0x%x, of the entry 0x%x (epoch %d, frozen block %x).\n",
				out, len(raw), checkpoint.Digest(raw), id, d.NextEpoch, d.BlockHash)
			return err
		}}
	cmd.Flags().StringVar(&descriptor, "descriptor", "", "the canonical descriptor bytes (CBOR)")
	cmd.Flags().StringVar(&body, "body", "", "the canonical V3 successor body the handoff record commits (CBOR)")
	cmd.Flags().StringVar(&proof, "commit-proof", "", "the handoff record's commit proof (CBOR): the finality QC and the entry's endorsement")
	cmd.Flags().StringVar(&conf, "shard-conf", "", "the frozen shard's configuration (CBOR)")
	cmd.Flags().StringVar(&ir, "input-record", "", "the frozen block's resulting input record (CBOR)")
	cmd.Flags().StringVar(&trHash, "tr-hash", "", "the hash of the technical record in the frozen shard's leaf that the handoff root commits (0x-prefixed 32 bytes): the leaf of the "+
		"outgoing epoch's snapshot (the activation bundle), which is the source of truth. A UC sealed after the handoff, such as an EVM node's seal companion "+
		"of the child block, may carry a different technical record (the first successor's, the record's SuccessorTRHash, or a later one when a timeout "+
		"recertifies the same block), and with it the shard path misses the handoff root")
	cmd.Flags().StringVar(&shardPath, "shard-path", "", "the shard leaf and its path (CBOR)")
	cmd.Flags().StringVar(&unicityPath, "unicity-path", "", "the partition's Unicity tree path (CBOR)")
	cmd.Flags().StringVar(&header, "header", "", "the frozen block's RLP header")
	cmd.Flags().StringVar(&entry, "entry", "", "the successor entry the descriptor belongs to (CBOR): its EntryID is printed")
	cmd.Flags().StringVar(&out, "out", "", "where to write the sidecar (written atomically)")
	cmd.Flags().IntVar(&limits.MaxTotal, "max-total", 0, "the object's size bound (default: the package's "+strconv.Itoa(checkpoint.DefaultLimits().MaxTotal)+")")
	for _, flag := range []string{"descriptor", "body", "commit-proof", "shard-conf", "input-record", "tr-hash", "shard-path", "unicity-path", "header",
		"entry", "out"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

// parseHeaderEndpoint reads "<0xblockhash>:<height>".
func parseHeaderEndpoint(name, value string) (checkpoint.Header, error) {
	hashPart, numberPart, ok := strings.Cut(value, ":")
	if !ok {
		return checkpoint.Header{}, fmt.Errorf("--%s is \"<0xblockhash>:<height>\"", name)
	}
	var hash [32]byte
	raw, err := hex.DecodeString(strings.TrimPrefix(hashPart, "0x"))
	if err != nil || len(raw) != len(hash) {
		return checkpoint.Header{}, fmt.Errorf("--%s: the block hash must be 0x-prefixed and 32 bytes", name)
	}
	copy(hash[:], raw)
	number, err := strconv.ParseUint(numberPart, 10, 64)
	if err != nil {
		return checkpoint.Header{}, fmt.Errorf("--%s: the height must be a decimal number: %w", name, err)
	}
	return checkpoint.Header{Hash: hash, Number: number}, nil
}

// rpcHeaders is the ancestry source: headers by height from the auditor's own execution endpoint. The hash and parent hash are computed from the
// header's own fields, not read from the response's "hash" / "parentHash": an endpoint that answered with a self-consistent pair for another block
// could otherwise make the walk link. A missing block is ErrMissing, which the check reports as missing bytes rather than as a fork.
func rpcHeaders(rpc ethExecution) checkpoint.HeaderSource {
	return checkpoint.HeaderSourceFunc(func(ctx context.Context, number uint64) (checkpoint.Header, error) {
		var raw json.RawMessage
		if err := rpc.call(ctx, "eth_getBlockByNumber", []any{hexutil.EncodeUint64(number), false}, &raw); err != nil {
			return checkpoint.Header{}, err
		}
		if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
			return checkpoint.Header{}, fmt.Errorf("%w: height %d", checkpoint.ErrMissing, number)
		}
		var header ethereum.Header
		if err := json.Unmarshal(raw, &header); err != nil {
			return checkpoint.Header{}, fmt.Errorf("the execution endpoint's block %d: %w", number, err)
		}
		if header.Number == nil {
			return checkpoint.Header{}, fmt.Errorf("%w: height %d", checkpoint.ErrMissing, number)
		}
		if header.Number.Uint64() != number {
			return checkpoint.Header{}, fmt.Errorf("the execution endpoint answered height %d for %d", header.Number.Uint64(), number)
		}
		hash := header.Hash() // Keccak-256 of the canonical RLP header, the same hash the descriptor's BlockHash is
		return checkpoint.Header{Hash: hash, Number: number, Parent: header.ParentHash}, nil
	})
}

// checkpointAncestryCmd checks that a recent certified block descends from an opened boundary checkpoint.
func checkpointAncestryCmd() *cobra.Command {
	var boundary, boundaryHeader, sidecar, recent, execution string
	var in openInput
	var maxHeaders uint64
	var timeout time.Duration
	var asJSON bool
	cmd := &cobra.Command{Use: "checkpoint-ancestry", Short: "Check that a certified block M links back to an opened boundary N, header by header",
		Long: `Reads the headers between M and N from the auditor's own execution endpoint and checks consecutive heights and parent hashes, never a
number comparison. Every header's hash is computed from the header itself, including M's, so an endpoint cannot make the walk link by naming a
different block's parent.

The boundary N is either a sidecar opened against the operator's pin (--sidecar and the open inputs), or an RLP header the operator supplies with
--boundary-header; a header supplied that way is hashed here and is not certified by this command, which the report says. A same-height fork, a wrong
branch or a gap fails; a pruned or sparse source ends the check as unverified because bytes are missing, which is reported as such and is not a fault
of the chain.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
			defer cancel()
			var n checkpoint.Header
			var boundarySource string
			switch {
			case sidecar != "" && boundaryHeader != "":
				return errors.New("give --sidecar or --boundary-header, not both")
			case sidecar != "":
				d, h, _, err := in.load()
				if err != nil {
					return err
				}
				raw, err := readBoundedFile(sidecar, int64(checkpoint.DefaultLimits().MaxTotal))
				if err != nil {
					return err
				}
				opened, err := checkpoint.OpenEvidence(d, h, raw, checkpoint.Limits{})
				if err != nil {
					return err
				}
				n = checkpoint.Header{Hash: opened.Descriptor.BlockHash, Number: opened.BlockNumber}
				boundarySource = "opened against the operator's pin"
			case boundaryHeader != "":
				if boundary == "" {
					return errors.New("--boundary-header needs --boundary, so the header is checked against the block that was asked for")
				}
				want, err := parseHeaderEndpoint("boundary", boundary)
				if err != nil {
					return err
				}
				raw, err := readBoundedFile(boundaryHeader, int64(checkpoint.DefaultLimits().MaxHeader))
				if err != nil {
					return err
				}
				got, err := checkpoint.HeaderFromRLP(raw)
				if err != nil {
					return fmt.Errorf("--boundary-header: %w", err)
				}
				if got.Hash != want.Hash || got.Number != want.Number {
					return fmt.Errorf("--boundary-header is block %d (0x%x), not the 0x%x:%d that was asked for", got.Number, got.Hash,
						want.Hash, want.Number)
				}
				n = got
				boundarySource = "hashed from the header the operator supplied; this command did not certify it"
			default:
				return errors.New("give --sidecar and its open inputs, or --boundary-header with --boundary")
			}
			m, err := parseHeaderEndpoint("recent", recent)
			if err != nil {
				return err
			}
			src := rpcHeaders(ethExecution{url: execution, client: &http.Client{Timeout: 10 * time.Second}})
			// the segment's own upper header: read it from the same source and check that its computed hash is the block that was asked for, so the
			// parent link the walk starts from is one the source answered and hashed, not one the flags claim.
			head, err := src.Header(ctx, m.Number)
			if err != nil {
				return fmt.Errorf("the recent block %d: %w", m.Number, err)
			}
			if head.Hash != m.Hash {
				return fmt.Errorf("the execution endpoint's block %d is 0x%x, not the 0x%x that was asked for", m.Number, head.Hash, m.Hash)
			}
			got, err := checkpoint.CheckSegment(ctx, head, n, src, checkpoint.SegmentLimits{MaxHeaders: maxHeaders})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				a := struct {
					Linked         bool   `json:"linked"`
					Incomplete     bool   `json:"incomplete"`
					Reason         string `json:"reason,omitempty"`
					Scanned        uint64 `json:"headersRead"`
					Boundary       string `json:"boundary"`
					BoundarySource string `json:"boundarySource"`
					Recent         string `json:"recent"`
				}{got.Linked, got.Incomplete, got.Reason, got.Scanned, fmt.Sprintf("0x%x:%d", n.Hash, n.Number), boundarySource,
					fmt.Sprintf("0x%x:%d", m.Hash, m.Number)}
				if err := json.NewEncoder(w).Encode(a); err != nil {
					return err
				}
			} else if got.Linked {
				if _, err := fmt.Fprintf(w, "linked: block %d (0x%x) descends from the boundary block %d (0x%x) through %d headers; the boundary was %s.\n",
					m.Number, m.Hash, n.Number, n.Hash, got.Scanned, boundarySource); err != nil {
					return err
				}
			} else if _, err := fmt.Fprintf(w, "not linked: %s (read %d headers between block %d and %d; the boundary was %s).\n", got.Reason,
				got.Scanned, m.Number, n.Number, boundarySource); err != nil {
				return err
			}
			if !got.Linked {
				return fmt.Errorf("%w: the link is not verified: %s", checkpoint.ErrAncestry, got.Reason)
			}
			return nil
		}}
	cmd.Flags().StringVar(&sidecar, "sidecar", "", "an evidence sidecar whose frozen block is the boundary, opened against the operator's pin")
	cmd.Flags().StringVar(&boundaryHeader, "boundary-header", "", "the boundary block's RLP header (used instead of --sidecar, hashed here)")
	cmd.Flags().StringVar(&boundary, "boundary", "", "the boundary block as \"<0xblockhash>:<height>\", checked against --boundary-header")
	cmd.Flags().StringVar(&recent, "recent", "", "the recent certified block as \"<0xblockhash>:<height>\"")
	cmd.Flags().StringVar(&execution, "execution", "", "the auditor's own execution JSON-RPC endpoint, for the headers in between")
	in.flags(cmd)
	cmd.Flags().Uint64Var(&maxHeaders, "max-headers", 4096, "bound on the headers one check reads")
	cmd.Flags().DurationVar(&timeout, "timeout", 5*time.Minute, "bound on the whole check")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the answer as JSON")
	cmd.PreRunE = func(cmd *cobra.Command, _ []string) error {
		for _, flag := range []string{"recent", "execution"} {
			if err := cmd.MarkFlagRequired(flag); err != nil {
				return err
			}
		}
		if sidecar != "" && boundaryHeader != "" {
			return errors.New("give --sidecar or --boundary-header, not both")
		}
		if sidecar != "" {
			return in.required(cmd)
		}
		return nil
	}
	return cmd
}

// catalogManifest is the operator's recovery catalogue as a file: the boundaries it exported and what it can restore.
type catalogManifest struct {
	Boundaries []catalogEntry `json:"boundaries"`
}

type catalogEntry struct {
	Epoch         uint64 `json:"epoch"`
	BlockNumber   uint64 `json:"blockNumber"`
	BlockHash     string `json:"blockHash"`
	ReferenceTime uint64 `json:"referenceTime"`
	Storage       string `json:"storage"`
	Recoverable   bool   `json:"recoverable"`
	Restored      bool   `json:"restored"`
}

// checkpointCatalogCmd reports which exported boundaries the retention policy keeps, and which an operator may prune.
func checkpointCatalogCmd() *cobra.Command {
	var manifest, dir, storage string
	var keep int
	var horizon uint64
	var recoverable, restored, asJSON bool
	cmd := &cobra.Command{Use: "checkpoint-catalog", Short: "Report which boundary evidence the recovery policy keeps, and what may be pruned",
		Long: `Reads the operator's catalogue (a JSON manifest of exported boundaries and, optionally, a directory of exported sidecars) and applies the
retention policy: the latest distinct recoverable boundaries, everything inside the advertised horizon, and the base at or before its cutoff are
kept. An older base is dropped only when a newer kept boundary is itself recoverable and was restored from an independent copy, so the plan never
recommends dropping the only copy that restores. The span the plan reports is a block-number span, not a verified continuous suffix: only an
ancestry check over the headers can report continuity. Nothing is deleted: the command reports a plan.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var boundaries []checkpoint.Boundary
			if manifest != "" {
				raw, err := readBoundedFile(manifest, 4<<20)
				if err != nil {
					return err
				}
				var m catalogManifest
				dec := json.NewDecoder(strings.NewReader(string(raw)))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&m); err != nil {
					return fmt.Errorf("the catalogue: %w", err)
				}
				for _, b := range m.Boundaries {
					hash, err := parseCheckpointPin("blockHash", b.BlockHash)
					if err != nil {
						return fmt.Errorf("the catalogue: %w", err)
					}
					boundaries = append(boundaries, checkpoint.Boundary{Epoch: b.Epoch, BlockNumber: b.BlockNumber, BlockHash: hash,
						ReferenceTime: b.ReferenceTime, Digest: hash, Storage: b.Storage, Recoverable: b.Recoverable, Restored: b.Restored})
				}
			}
			if dir != "" {
				entries, err := os.ReadDir(dir)
				if err != nil {
					return err
				}
				var scanned int64
				for _, de := range entries {
					if de.IsDir() || strings.HasPrefix(de.Name(), ".") {
						continue
					}
					path := filepath.Join(dir, de.Name())
					// what is read is what is charged, and the read is capped at what the allowance has left: a symlink counts for its target's bytes,
					// and an object that cannot fit is refused before it is read
					remaining := checkpointDirBudget - scanned
					info, err := os.Stat(path) // follows a symlink: the target is the object
					if err != nil {
						return err
					}
					if info.Size() > remaining || info.Size() > int64(checkpoint.DefaultLimits().MaxTotal) {
						return fmt.Errorf("%s holds more than %d bytes of sidecars", dir, checkpointDirBudget)
					}
					raw, err := readBoundedFile(path, min(remaining, int64(checkpoint.DefaultLimits().MaxTotal)))
					if err != nil {
						return err
					}
					scanned += int64(len(raw))
					if scanned > checkpointDirBudget { // an object that grew between the check and the read
						return fmt.Errorf("%s holds more than %d bytes of sidecars", dir, checkpointDirBudget)
					}
					e, err := checkpoint.Import(raw, checkpoint.Limits{})
					if err != nil {
						return fmt.Errorf("%s: %w", path, err)
					}
					label := storage
					if label == "" {
						label = path
					}
					b, err := checkpoint.BoundaryOf(raw, e, label, recoverable, restored)
					if err != nil {
						return fmt.Errorf("%s: %w", path, err)
					}
					boundaries = append(boundaries, b)
				}
			}
			plan, err := checkpoint.PlanCatalog(boundaries, checkpoint.Retention{Distinct: keep, Horizon: horizon})
			if err != nil {
				return err
			}
			w := cmd.OutOrStdout()
			if asJSON {
				return json.NewEncoder(w).Encode(struct {
					Keep          []catalogLine `json:"keep"`
					Drop          []catalogLine `json:"drop"`
					Distinct      int           `json:"distinctBlocks"`
					Suffix        uint64        `json:"spanBlocks"`
					SuffixChecked bool          `json:"spanVerified"`
					Problems      []string      `json:"problems,omitempty"`
				}{catalogLines(plan.Keep), catalogLines(plan.Drop), plan.Distinct, plan.Suffix, plan.SuffixChecked, plan.Problems})
			}
			for _, e := range plan.Keep {
				fmt.Fprintf(w, "KEEP epoch %d block %d %s: %s\n", e.Epoch, e.BlockNumber, e.Storage, e.Reason)
			}
			for _, e := range plan.Drop {
				fmt.Fprintf(w, "DROP epoch %d block %d %s: %s\n", e.Epoch, e.BlockNumber, e.Storage, e.Reason)
			}
			fmt.Fprintf(w, "%d recoverable boundaries kept; the kept boundaries span %d blocks, which this plan has not verified link by link "+
				"(check the links with checkpoint-ancestry).\n", plan.Distinct, plan.Suffix)
			for _, p := range plan.Problems {
				fmt.Fprintf(w, "PROBLEM %s\n", p)
			}
			return nil
		}}
	cmd.Flags().StringVar(&manifest, "catalog", "", "the operator's catalogue (JSON) of exported boundaries")
	cmd.Flags().StringVar(&dir, "sidecar-dir", "", "a directory of exported sidecars to add to the catalogue")
	cmd.Flags().StringVar(&storage, "storage", "", "the storage name reported for the --sidecar-dir entries (default: the path)")
	cmd.Flags().BoolVar(&recoverable, "recoverable", false, "every --sidecar-dir boundary has a verified state export")
	cmd.Flags().BoolVar(&restored, "restored", false, "every --sidecar-dir boundary was restored from an independent copy")
	cmd.Flags().IntVar(&keep, "keep", checkpoint.DefaultRetention().Distinct, "distinct recoverable boundary blocks to keep")
	cmd.Flags().Uint64Var(&horizon, "horizon", checkpoint.DefaultRetention().Horizon, "continuous certified suffix, in blocks, the oldest kept base must serve")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the plan as JSON")
	return cmd
}

type catalogLine struct {
	Epoch       uint64 `json:"epoch"`
	BlockNumber uint64 `json:"blockNumber"`
	BlockHash   string `json:"blockHash"`
	Storage     string `json:"storage"`
	Reason      string `json:"reason"`
}

func catalogLines(entries []checkpoint.CatalogEntry) []catalogLine {
	out := make([]catalogLine, 0, len(entries))
	for _, e := range entries {
		out = append(out, catalogLine{Epoch: e.Epoch, BlockNumber: e.BlockNumber, BlockHash: fmt.Sprintf("0x%x", e.BlockHash), Storage: e.Storage,
			Reason: e.Reason})
	}
	return out
}
