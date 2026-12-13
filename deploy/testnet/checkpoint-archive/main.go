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
//	checkpoint-archive observations --rpc http://127.0.0.1:8002 --from 1:1 --to 2:449 --out duty-input.cbor
//	checkpoint-archive duty-input --in observations.cbor --out duty-input.cbor
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	case "observations":
		fs := flag.NewFlagSet("observations", flag.ExitOnError)
		rpc, from, to, out := fs.String("rpc", "", "the root's operator RPC, the root that observed the range"), fs.String("from", "", "the first root position to export, epoch:round"), fs.String("to", "", "the last root position to export, epoch:round"), fs.String("out", "", "the duty-input object to write")
		_ = fs.Parse(args)
		observations(*rpc, *from, *to, *out)
	case "duty-input":
		fs := flag.NewFlagSet("duty-input", flag.ExitOnError)
		in, out := fs.String("in", "", "the replay input set (CBOR: epoch, round, certified observations)"), fs.String("out", "", "the archive object to write")
		_ = fs.Parse(args)
		dutyInput(*in, *out)
	default:
		fail("unknown subcommand " + os.Args[1])
	}
}

// observations writes the duty replay inputs of a root position range: every certified EVM observation the root committed between the two
// positions, in commit order and with repeats, as one bounded set. The root serves it (POST /api/v1/checkpoint/observations) from the
// observations it retained, so nothing has to be stopped or copied; the set is validated here again, and again by the importer.
func observations(rpc, from, to, out string) {
	if rpc == "" || from == "" || to == "" || out == "" {
		fail("observations needs --rpc, --from, --to and --out")
	}
	fromEpoch, fromRound, err := parsePosition(from)
	must(err, "parse --from")
	toEpoch, toRound, err := parsePosition(to)
	must(err, "parse --to")
	replay, err := exportObservations(rpc, fromEpoch, fromRound, toEpoch, toRound)
	must(err, "export the duty replay inputs")
	raw, err := replay.Encode()
	must(err, "encode the duty replay inputs")
	must(os.WriteFile(out, raw, 0o644), "write the duty-input object")
	first, last := replay.Inputs[0], replay.Inputs[len(replay.Inputs)-1]
	fmt.Printf("%s: %d observations, (%d,%d) to (%d,%d), %d bytes\n", out, len(replay.Inputs),
		first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound, len(raw))
	if unproven := replay.Unproven(); unproven > 0 {
		fmt.Printf("  %d of them carry no shard certificate: the importer will report them unsupported and not stage them\n", unproven)
	}
}

// parsePosition reads an epoch:round pair.
func parsePosition(s string) (epoch, round uint64, err error) {
	parts := strings.Split(s, ":")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("%q is not epoch:round", s)
	}
	if epoch, err = strconv.ParseUint(parts[0], 10, 64); err != nil {
		return 0, 0, fmt.Errorf("%q: %w", s, err)
	}
	if round, err = strconv.ParseUint(parts[1], 10, 64); err != nil {
		return 0, 0, fmt.Errorf("%q: %w", s, err)
	}
	return epoch, round, nil
}

// exportObservations asks a root for one range and returns the set it served, validated. The root answers with the archive object itself
// (base64 CBOR), so what is validated here is exactly what an importer will read.
func exportObservations(rpc string, fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	var out storage.ReplayInputs
	body, err := json.Marshal(map[string]uint64{"fromEpoch": fromEpoch, "fromRound": fromRound, "toEpoch": toEpoch, "toRound": toRound})
	if err != nil {
		return out, err
	}
	url := strings.TrimSuffix(rpc, "/") + "/api/v1/checkpoint/observations"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 2 * time.Minute}).Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return out, fmt.Errorf("%s: %s: %s", url, resp.Status, strings.TrimSpace(string(msg)))
	}
	var answer struct {
		Epoch    uint64 `json:"epoch"`
		Round    uint64 `json:"round"`
		Count    int    `json:"count"`
		Unproven *int   `json:"unproven"`
		Cbor     string `json:"cbor"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&answer); err != nil {
		return out, fmt.Errorf("reading the export: %w", err)
	}
	raw, err := base64.StdEncoding.DecodeString(answer.Cbor)
	if err != nil {
		return out, fmt.Errorf("decoding the export: %w", err)
	}
	replay, err := storage.DecodeReplayInputs(raw)
	if err != nil {
		return out, err
	}
	if answer.Unproven != nil && replay.Unproven() != *answer.Unproven {
		return out, fmt.Errorf("the export says %d observations carry no certificate, its object %d", *answer.Unproven, replay.Unproven())
	}
	if uint64(len(replay.Inputs)) != uint64(answer.Count) || replay.Epoch != answer.Epoch || replay.Round != answer.Round {
		return out, fmt.Errorf("the export says %d observations to (%d,%d), its object %d to (%d,%d)", answer.Count, answer.Epoch, answer.Round,
			len(replay.Inputs), replay.Epoch, replay.Round)
	}
	return replay, nil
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
	fmt.Printf("duty-input: %d observations, (%d,%d) to (%d,%d)", len(replay.Inputs),
		first.RootEpoch, first.RootRound, last.RootEpoch, last.RootRound)
	if unproven := replay.Unproven(); unproven > 0 {
		fmt.Printf(" (%d without a shard certificate)", unproven)
	}
	fmt.Println()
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
	must(recordsFromDatabase(dbPath, position, claimed, out), "write the record prefix")
}

func recordsFromDatabase(dbPath string, position rootrecords.State, claimed uint64, out string) error {
	db, err := storage.OpenBoltRecordReader(dbPath)
	if err != nil {
		return fmt.Errorf("open root record log: %w", err)
	}
	defer db.Close()
	return recordsFromPosition(db, position, claimed, out)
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
