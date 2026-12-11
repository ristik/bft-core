// checkpoint-archive writes the operator-supplied files of a root boundary archive that `root-node checkpoint-export` does not write itself: the
// record pages of the boundary's prefix and the signed trust-base history of the epochs it spans. It reads a copy of a root's stores and changes
// nothing. Everything it writes is verified again by `root-node checkpoint-import` against the boundary the archive names.
//
//	go build -o checkpoint-archive ./deploy/testnet/checkpoint-archive
//	checkpoint-archive pos --bundle proof-envelope-2.cbor
//	checkpoint-archive records --db rootchain.db --bundle proof-envelope-3.cbor --out pages/
//	checkpoint-archive records --db rootchain.db --bundle proof-envelope-3.cbor --out records-000.cbor
//	checkpoint-archive history --entries entries --out history.cbor
//	checkpoint-archive history --entries entries --per-page 4096 --out history
//	checkpoint-archive activations --dir parts --pattern proof-envelope-%d.cbor --from 2 --to 1024 --out activations
//	checkpoint-archive duty-input --in observations.cbor --out duty-input.cbor
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/unicitynetwork/bft-go-base/types"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	checkpointpkg "github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
)

// recordPage is the archive's bound on one record page (rootArchiveRecordPage in the CLI).
const recordPage = 256

func main() {
	if len(os.Args) < 2 {
		fail("usage: checkpoint-archive pos|records|history ...")
	}
	args := os.Args[2:]
	switch os.Args[1] {
	case "pos":
		fs := flag.NewFlagSet("pos", flag.ExitOnError)
		bundle := fs.String("bundle", "", "the boundary's activation bundle (proof envelope, checkpoint, candidate)")
		_ = fs.Parse(args)
		pos(*bundle)
	case "records":
		fs := flag.NewFlagSet("records", flag.ExitOnError)
		db, bundle := fs.String("db", "", "a copy of the root's rootchain.db"), fs.String("bundle", "", "the boundary's activation bundle (proof envelope): its Control.Pos fixes the record count and tip")
		count, out := fs.Uint64("count", 0, "optional cross-check: must equal the boundary's record count"), fs.String("out", "", "the page file to write, or a directory for records-000.cbor onwards")
		_ = fs.Parse(args)
		records(*db, *bundle, *count, *out)
	case "history":
		fs := flag.NewFlagSet("history", flag.ExitOnError)
		entries, out := fs.String("entries", "", "the directory of signed trust-base entries, e<NN>.cbor in epoch order"), fs.String("out", "", "the history file to write")
		perPage := fs.Uint("per-page", 0, "write bounded history pages of this many entries, named <out>-<NNN>.cbor (0: one file)")
		_ = fs.Parse(args)
		history(*entries, *out, *perPage)
	case "activations":
		fs := flag.NewFlagSet("activations", flag.ExitOnError)
		dir := fs.String("dir", "", "the directory of per-epoch activation bundles")
		pattern := fs.String("pattern", "%d.cbor", "the bundle file name of an epoch, with one %d")
		from, to := fs.Uint64("from", 2, "the first activation epoch"), fs.Uint64("to", 0, "the last activation epoch (the boundary's)")
		out := fs.String("out", "", "the page prefix to write, <out>-<NNN>.cbor")
		perPage := fs.Uint("per-page", 0, "the bundles one page carries (default and bound: 256)")
		_ = fs.Parse(args)
		activations(*dir, *pattern, *from, *to, *out, *perPage)
	case "duty-input":
		fs := flag.NewFlagSet("duty-input", flag.ExitOnError)
		in, out := fs.String("in", "", "the replay input set (CBOR: epoch, round, certified observations)"), fs.String("out", "", "the archive object to write")
		_ = fs.Parse(args)
		dutyInput(*in, *out)
	default:
		fail("unknown subcommand " + os.Args[1])
	}
}

// dutyInput validates a replay input set and writes it as the archive's duty-input object. The set is what a checkpoint-started root feeds
// its observer before the live suffix: every certified EVM block of the boundary's parent chain, in commit order, repeats included. A set
// with a gap, an out-of-order round or two state roots for one block is refused here, and again by the importer.
func dutyInput(in, out string) {
	if in == "" || out == "" {
		fail("duty-input needs --in and --out")
	}
	raw, err := os.ReadFile(in)
	must(err, "read replay inputs")
	replay, err := storage.DecodeReplayInputs(raw)
	must(err, "decode replay inputs")
	encoded, err := replay.Encode()
	must(err, "encode replay inputs")
	must(os.WriteFile(out, encoded, 0o644), "write duty-input")
	var first, last = replay.Inputs[0], replay.Inputs[len(replay.Inputs)-1]
	fmt.Printf("duty-input: %d certified observations, (%d,%d) to (%d,%d)\n", len(replay.Inputs),
		first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound)
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func must(err error, what string) {
	if err != nil {
		fail("%s: %v", what, err)
	}
}

// pos prints the boundary's record position: the count and tip of the prefix the archive must carry through it.
func pos(bundlePath string) {
	raw, err := os.ReadFile(bundlePath)
	must(err, "read bundle")
	bundle, _, err := q3active.DecodeBundle(raw)
	must(err, "decode bundle")
	snap := bundle.Snapshot
	position, err := positionOf(snap)
	must(err, "the boundary's record position")
	fmt.Printf("boundary epoch %d round %d attempt %d; records epoch %d firstRound %d count %d tip %x\n",
		snap.Block.Epoch, snap.Block.Round, controlAttempt(snap.Control), position.Epoch, position.First, position.Count, position.Tip)
}

// positionOf is the record position a boundary commits: its Control.Pos, or none for a generation that projects no records. Count is the
// length of the exact prefix the archive must carry (records 0..Count-1) and Tip is the identifier the last of them must have; First is
// the first round of the boundary's epoch and is not a record index.
func positionOf(snapshot *abdrc.CommittedBlock) (rootrecords.State, error) {
	if snapshot == nil {
		return rootrecords.State{}, fmt.Errorf("the bundle carries no snapshot")
	}
	if snapshot.Control == nil || len(snapshot.Control.Pos) == 0 {
		return rootrecords.State{}, nil
	}
	return rootrecords.DecodeState(snapshot.Control.Pos)
}

func controlAttempt(c *state.ControlState) uint64 {
	if c == nil {
		return 0
	}
	return c.Attempt
}

// records writes the exact record prefix of the boundary the bundle names: the Control.Pos count records from index 0. The store must
// retain them and their last identifier must be the boundary's tip; a short store, another history at the same length, or a log that does
// not verify from index 0 is refused rather than written short. A boundary that commits no records writes no page. The importer verifies
// every page again, so this command only refuses early.
func records(dbPath, bundlePath string, claimed uint64, out string) {
	if out == "" || dbPath == "" || bundlePath == "" {
		fail("records needs --db, --bundle and --out")
	}
	raw, err := os.ReadFile(bundlePath)
	must(err, "read bundle")
	bundle, _, err := q3active.DecodeBundle(raw)
	must(err, "decode bundle")
	position, err := positionOf(bundle.Snapshot)
	must(err, "the boundary's record position")
	db, err := storage.OpenBoltStorageReadOnly(dbPath)
	must(err, "open root store")
	defer db.Close()
	must(recordsFromPosition(db, position, claimed, out), "write the record prefix")
}

// recordReader is the read-only part of a root store the prefix is taken from.
type recordReader interface {
	RecordCount() (uint64, error)
	Records(from uint64, max int) ([]rootrecords.Record, error)
}

// recordsFromPosition checks the store against the boundary's position and writes the prefix. The store may be ahead of the boundary (the
// usual case: the copy and the bundle are taken at different moments); it may not be behind, and it may not carry another history.
func recordsFromPosition(db recordReader, position rootrecords.State, claimed uint64, out string) error {
	if claimed != 0 && claimed != position.Count {
		return fmt.Errorf("--count %d is not the boundary's %d", claimed, position.Count)
	}
	if position.Count == 0 {
		fmt.Printf("the boundary commits no records; no page written\n")
		return nil
	}
	have, err := db.RecordCount()
	if err != nil {
		return fmt.Errorf("read the record count: %w", err)
	}
	if have < position.Count {
		return fmt.Errorf("the store retains %d records, fewer than the boundary's %d", have, position.Count)
	}
	all, err := db.Records(0, int(position.Count))
	if err != nil {
		return fmt.Errorf("read records: %w", err)
	}
	if uint64(len(all)) != position.Count {
		return fmt.Errorf("read %d records of the boundary's %d", len(all), position.Count)
	}
	if err := rootrecords.Verify(all); err != nil {
		return fmt.Errorf("the store's prefix does not verify: %w", err)
	}
	if all[len(all)-1].ID != position.Tip {
		return fmt.Errorf("the store's prefix ends at %x, the boundary commits %x", all[len(all)-1].ID, position.Tip)
	}
	return writeRecordPages(all, out)
}

// writeRecordPages writes records as pages of at most recordPage. An existing directory always gets named pages, records-000.cbor
// onwards, even for one page; any other name gets one page when the prefix fits in one, and otherwise becomes the page directory.
func writeRecordPages(all []rootrecords.Record, out string) error {
	pages := (len(all) + recordPage - 1) / recordPage
	if info, err := os.Stat(out); err != nil || !info.IsDir() {
		if pages <= 1 {
			raw, err := types.Cbor.Marshal(all)
			if err != nil {
				return fmt.Errorf("encode page: %w", err)
			}
			if err := os.WriteFile(out, raw, 0o644); err != nil {
				return fmt.Errorf("write page: %w", err)
			}
			fmt.Printf("wrote %d records (%d bytes) to %s\n", len(all), len(raw), out)
			return nil
		}
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return fmt.Errorf("create the page directory: %w", err)
	}
	for i := 0; i < pages; i++ {
		page := all[i*recordPage : min((i+1)*recordPage, len(all))]
		raw, err := types.Cbor.Marshal(page)
		if err != nil {
			return fmt.Errorf("encode page %d: %w", i, err)
		}
		path := filepath.Join(out, fmt.Sprintf("records-%03d.cbor", i))
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			return fmt.Errorf("write page %d: %w", i, err)
		}
		fmt.Printf("wrote %d records (%d bytes) to %s\n", len(page), len(raw), path)
	}
	return nil
}

// history writes the signed trust-base entries of the archive's epochs as entry arrays, genesis first: one file, or bounded pages of perPage
// entries named <out>-<NNN>.cbor when perPage is set.
func history(dir, out string, perPage uint) {
	entries := readEntries(dir)
	if len(entries) == 0 {
		fail("no entries in %s", dir)
	}
	if perPage == 0 {
		raw, err := types.Cbor.Marshal(entries)
		must(err, "encode history")
		must(os.WriteFile(out, raw, 0o644), "write history")
		fmt.Printf("wrote %d entries (%d bytes) to %s\n", len(entries), len(raw), out)
		return
	}
	writePages(entries, int(perPage), out, "entries")
}

// activations packs the per-epoch activation bundles of a boundary into bounded pages: epoch 1,024 needs 1,023 bundles, which the manifest
// cannot hold as single files.
func activations(dir, pattern string, from, to uint64, out string, perPage uint) {
	if out == "" || dir == "" || to < from {
		fail("activations needs --dir, --out and --from <= --to")
	}
	if perPage == 0 {
		perPage = pageLimit
	}
	bundles := make([][]byte, 0, to-from+1)
	for epoch := from; epoch <= to; epoch++ {
		raw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf(pattern, epoch)))
		if err != nil {
			fail("activation bundle of epoch %d: %v", epoch, err)
		}
		bundles = append(bundles, raw)
	}
	writePages(bundles, int(perPage), out, "activations")
}

// pageLimit is the activation page size the importer accepts.
const pageLimit = 256

// writePages writes items as CBOR arrays of at most perPage, named <out>-<NNN>.cbor.
func writePages(items [][]byte, perPage int, out, what string) {
	if perPage <= 0 {
		fail("page size %d", perPage)
	}
	pages, err := checkpointpkg.SplitArchivePages(items, perPage)
	must(err, "split pages")
	for i, raw := range pages {
		path := fmt.Sprintf("%s-%03d.cbor", out, i)
		must(os.WriteFile(path, raw, 0o644), "write page")
		fmt.Printf("wrote %d %s (%d bytes) to %s\n", min(perPage, len(items)-i*perPage), what, len(raw), path)
	}
}

// readEntries reads e01.cbor, e02.cbor, ... in epoch order until the first gap.
func readEntries(dir string) [][]byte {
	var out [][]byte
	for i := 1; ; i++ {
		raw, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("e%02d.cbor", i)))
		if err != nil {
			return out
		}
		out = append(out, raw)
	}
}
