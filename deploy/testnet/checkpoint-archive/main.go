// checkpoint-archive writes the operator-supplied files of a root boundary archive that `root-node checkpoint-export` does not write itself: the
// record pages of the boundary's prefix and the signed trust-base history of the epochs it spans. It reads a copy of a root's stores and changes
// nothing. Everything it writes is verified again by `root-node checkpoint-import` against the boundary the archive names.
//
//	go build -o checkpoint-archive ./deploy/testnet/checkpoint-archive
//	checkpoint-archive pos --bundle proof-envelope-2.cbor
//	checkpoint-archive records --db rootchain.db --count 3 --out records-000.cbor
//	checkpoint-archive history --entries entries --out history.cbor
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/unicitynetwork/bft-go-base/types"

	q3active "github.com/unicitynetwork/bft-core/core/epoch/runtime"
	"github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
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
		db, count, out := fs.String("db", "", "a copy of the root's rootchain.db"), fs.Uint64("count", 0, "the record count of the boundary's Control.Pos"), fs.String("out", "", "the page file to write")
		_ = fs.Parse(args)
		records(*db, *count, *out)
	case "history":
		fs := flag.NewFlagSet("history", flag.ExitOnError)
		entries, out := fs.String("entries", "", "the directory of signed trust-base entries, e<NN>.cbor in epoch order"), fs.String("out", "", "the history file to write")
		_ = fs.Parse(args)
		history(*entries, *out)
	default:
		fail("unknown subcommand " + os.Args[1])
	}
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
	position := rootrecords.State{}
	if snap.Control != nil && len(snap.Control.Pos) != 0 {
		position, err = rootrecords.DecodeState(snap.Control.Pos)
		must(err, "decode the boundary's record position")
	}
	fmt.Printf("boundary epoch %d round %d attempt %d; records epoch %d first %d count %d tip %x\n",
		snap.Block.Epoch, snap.Block.Round, controlAttempt(snap.Control), position.Epoch, position.First, position.Count, position.Tip)
}

func controlAttempt(c *state.ControlState) uint64 {
	if c == nil {
		return 0
	}
	return c.Attempt
}

// records writes one page of the root's record prefix through a boundary: the first count records, which must all be retained.
func records(dbPath string, count uint64, out string) {
	if out == "" || dbPath == "" {
		fail("records needs --db and --out")
	}
	if count > recordPage {
		fail("nodes write the prefix in pages of at most %d records, not %d", recordPage, count)
	}
	db, err := storage.NewBoltStorage(dbPath)
	must(err, "open root store")
	defer db.Close()
	have, err := db.RecordCount()
	must(err, "read the record count")
	if have < count {
		fail("the store retains %d records, fewer than the boundary's %d", have, count)
	}
	page, err := db.Records(0, int(count))
	must(err, "read records")
	if uint64(len(page)) != count {
		fail("read %d records of the boundary's %d", len(page), count)
	}
	raw, err := types.Cbor.Marshal(page)
	must(err, "encode page")
	must(os.WriteFile(out, raw, 0o644), "write page")
	fmt.Printf("wrote %d records (%d bytes) to %s\n", count, len(raw), out)
}

// history writes the signed trust-base entries of the archive's epochs as one CBOR array of the entry files, genesis first.
func history(dir, out string) {
	entries := readEntries(dir)
	if len(entries) == 0 {
		fail("no entries in %s", dir)
	}
	raw, err := types.Cbor.Marshal(entries)
	must(err, "encode history")
	must(os.WriteFile(out, raw, 0o644), "write history")
	fmt.Printf("wrote %d entries (%d bytes) to %s\n", len(entries), len(raw), out)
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
