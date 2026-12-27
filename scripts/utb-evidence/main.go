// utb-evidence is the independent side of the combined UTB lane (docs/pos/utb-activation.md): it reads the signed trust-base history the way a
// client does (from the aggregator's HTTP range, or from a file), authenticates it from the pinned genesis with the shared strict verifier, and prints what it
// checked. It trusts no node: a root's log saying "signed" is not evidence, the numbers printed here are.
//
//	utb-evidence fetch    --url U --out FILE                       the complete history as one tagged bundle (pages followed to the end)
//	utb-evidence verify   --bundle FILE --pin 0x..                 every record verified from its predecessor; one line per record
//	utb-evidence extract  --bundle FILE --epoch N --out FILE       the canonical signed bytes of one record
//	utb-evidence members  --bundle FILE --epoch N                  the committee one record names: "member NODEID weight W key 0x.." lines, then its threshold
//	utb-evidence client   --url U --store DB --genesis FILE --pin 0x..   a reference client with its own durable store: syncs the missing suffix
//	utb-evidence ucresp   --file FILE --entry FILE                 a captured version 2 certification response whose attachment is exactly the entry
//	utb-evidence uc-verify --token FILE --bundle FILE [--shard-conf FILE]  every certificate in a saved token verified under its own epoch's committee
package main

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/unicitynetwork/bft-go-base/types"

	"github.com/unicitynetwork/bft-core/core/keyvaluedb/boltdb"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/quorumweight"
	"github.com/unicitynetwork/bft-core/core/trustbase/query"
	"github.com/unicitynetwork/bft-core/core/trustbase/store"
)

func main() {
	if len(os.Args) < 2 {
		fail("usage: utb-evidence fetch|verify|extract|client|ucresp|uc-verify ...")
	}
	var err error
	switch os.Args[1] {
	case "fetch":
		err = cmdFetch(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "extract":
		err = cmdExtract(os.Args[2:])
	case "members":
		err = cmdMembers(os.Args[2:])
	case "client":
		err = cmdClient(os.Args[2:])
	case "ucresp":
		err = cmdUCResp(os.Args[2:])
	case "uc-verify":
		err = cmdUCVerify(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(msg string) { fmt.Fprintln(os.Stderr, "utb-evidence: "+msg); os.Exit(1) }

func parsePin(s string) ([32]byte, error) {
	var pin [32]byte
	b, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(s), "0x"))
	if err != nil || len(b) != 32 {
		return pin, fmt.Errorf("the pin %q is not a 0x-prefixed 32-byte hex string", s)
	}
	copy(pin[:], b)
	return pin, nil
}

// fetchRange reads the aggregator's history from epoch `from` to its tip, following the cursor with a frozen snapshot, and returns the canonical bytes.
func fetchRange(base string, from uint64) ([][]byte, error) {
	var raw [][]byte
	var snapEnd uint64
	var snapID []byte
	httpc := &http.Client{Timeout: 15 * time.Second}
	for page := 0; page < 10000; page++ {
		q := url.Values{"from": {fmt.Sprint(from)}}
		if snapID != nil {
			q.Set("snapshotEnd", fmt.Sprint(snapEnd))
			q.Set("snapshotEntryId", "0x"+hex.EncodeToString(snapID))
		}
		resp, err := httpc.Get(base + "?" + q.Encode())
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("GET %s: HTTP %d: %s", base, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		r, _, err := types.DecodeTrustBaseResponse(body, types.TrustBasePageLimits)
		if err != nil {
			return nil, fmt.Errorf("page %d: %w", page, err)
		}
		if r.Status != types.TrustBaseStatusOK {
			if r.Status == types.TrustBaseStatusNotYetAvailable && len(raw) == 0 {
				return nil, nil // the server holds nothing at or after `from`
			}
			return nil, fmt.Errorf("page %d: status %s", page, r.Status)
		}
		for _, e := range r.Entries {
			raw = append(raw, bytes.Clone(e))
		}
		if r.NextEpoch == nil {
			return raw, nil
		}
		from, snapEnd, snapID = *r.NextEpoch, r.EffectiveEnd, r.EndEntryID
	}
	return nil, errors.New("too many pages")
}

func cmdFetch(args []string) error {
	fs := flag.NewFlagSet("fetch", flag.ExitOnError)
	u := fs.String("url", "", "the aggregator's history range endpoint")
	out := fs.String("out", "", "bundle file")
	_ = fs.Parse(args)
	if *u == "" || *out == "" {
		return errors.New("fetch needs --url and --out")
	}
	raw, err := fetchRange(*u, 1)
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return errors.New("the endpoint returned no entries")
	}
	bundle, err := types.EncodeTrustBaseBundle(raw)
	if err != nil {
		return err
	}
	if err := os.WriteFile(*out, bundle, 0o644); err != nil {
		return err
	}
	b, _ := types.DecodeTrustBaseBundle(bundle, types.TrustBaseLimits{MaxBytes: len(bundle), MaxEntries: len(raw)})
	fmt.Printf("fetched %d entries: epochs %d..%d (%d bytes)\n", len(raw), b.Entries[0].Epoch, b.Tip().Epoch, len(bundle))
	return nil
}

func readBundle(path string) (*types.TrustBaseBundle, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return types.DecodeTrustBaseBundle(data, types.TrustBaseLimits{MaxBytes: len(data), MaxEntries: len(data)/16 + 1})
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	path := fs.String("bundle", "", "bundle file")
	pinS := fs.String("pin", "", "the genesis EntryID")
	_ = fs.Parse(args)
	pin, err := parsePin(*pinS)
	if err != nil {
		return err
	}
	b, err := readBundle(*path)
	if err != nil {
		return err
	}
	if err := types.VerifyTrustBaseBundle(b, pin); err != nil {
		return err
	}
	gid, _ := b.Entries[0].EntryID()
	fmt.Printf("genesis epoch %d entryId 0x%x (the pin)\n", b.Entries[0].Epoch, gid)
	for i := 1; i < len(b.Entries); i++ {
		e, prev := b.Entries[i], b.Entries[i-1]
		id, _ := e.EntryID()
		pid, _ := prev.EntryID()
		var ids []string
		for id := range e.Signatures {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		weights := map[string]uint64{}
		var total uint64
		for _, m := range prev.RootNodes {
			weights[m.NodeID] = m.Stake
			total += m.Stake
		}
		var signed uint64
		for _, id := range ids {
			signed += weights[id]
		}
		fmt.Printf("epoch %d entryId 0x%x predecessor-epoch %d predecessor-entryId 0x%x start %d members %d signers %d signed-weight %d total-weight %d threshold %d ok\n",
			e.Epoch, id, prev.Epoch, pid, e.EpochStart, len(e.RootNodes), len(ids), signed, total, prev.QuorumThreshold)
	}
	tid, _ := b.Tip().EntryID()
	fmt.Printf("ok: epochs %d..%d, tip 0x%x\n", b.Entries[0].Epoch, b.Tip().Epoch, tid)
	return nil
}

func cmdExtract(args []string) error {
	fs := flag.NewFlagSet("extract", flag.ExitOnError)
	path := fs.String("bundle", "", "bundle file")
	epoch := fs.Uint64("epoch", 0, "epoch")
	out := fs.String("out", "", "output file")
	_ = fs.Parse(args)
	b, err := readBundle(*path)
	if err != nil {
		return err
	}
	for i, e := range b.Entries {
		if e.Epoch == *epoch {
			return os.WriteFile(*out, b.Raw[i], 0o644)
		}
	}
	return fmt.Errorf("the bundle holds no epoch %d", *epoch)
}

func cmdMembers(args []string) error {
	fs := flag.NewFlagSet("members", flag.ExitOnError)
	path := fs.String("bundle", "", "bundle file")
	epoch := fs.Uint64("epoch", 0, "epoch")
	_ = fs.Parse(args)
	b, err := readBundle(*path)
	if err != nil {
		return err
	}
	for _, e := range b.Entries {
		if e.Epoch != *epoch {
			continue
		}
		nodes := append([]*types.NodeInfo(nil), e.RootNodes...)
		sort.Slice(nodes, func(i, j int) bool { return nodes[i].NodeID < nodes[j].NodeID })
		for _, n := range nodes {
			fmt.Printf("member %s weight %d key 0x%x\n", n.NodeID, n.Stake, n.SigKey)
		}
		fmt.Printf("epoch %d start %d threshold %d members %d\n", e.Epoch, e.EpochStart, e.QuorumThreshold, len(nodes))
		return nil
	}
	return fmt.Errorf("the bundle holds no epoch %d", *epoch)
}

func cmdClient(args []string) error {
	fs := flag.NewFlagSet("client", flag.ExitOnError)
	u := fs.String("url", "", "the aggregator's history range endpoint")
	storePath := fs.String("store", "", "the client's own durable store")
	genesisPath := fs.String("genesis", "", "the genesis entry file")
	pinS := fs.String("pin", "", "the genesis EntryID")
	export := fs.String("export", "", "write the client's complete history here as a tagged bundle")
	_ = fs.Parse(args)
	pin, err := parsePin(*pinS)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*genesisPath)
	if err != nil {
		return err
	}
	genesis, err := types.DecodeRootTrustBaseV2(raw)
	if err != nil {
		return err
	}
	db, err := boltdb.New(*storePath)
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := utbstore.Open(db, genesis, pin)
	if err != nil {
		return err
	}
	before := store.Tip().Epoch
	var entries [][]byte
	if *u != "" { // an empty URL only exports what the client holds
		if entries, err = fetchRange(*u, before+1); err != nil {
			return err
		}
	}
	var added []uint64
	for _, e := range entries {
		isNew, err := store.Append(e)
		if err != nil {
			return fmt.Errorf("an entry of the server did not authenticate from the client's tip: %w", err)
		}
		if isNew {
			d, _ := types.DecodeRootTrustBaseV2(e)
			added = append(added, d.Epoch)
		}
	}
	id := store.Tip()
	fmt.Printf("client: tip before %d, appended %v, tip now %d entryId 0x%x\n", before, added, id.Epoch, id.EntryID)
	if *export != "" {
		bundle, err := gettrustbase.ExportStore(store)
		if err != nil {
			return err
		}
		return os.WriteFile(*export, bundle, 0o644)
	}
	return nil
}

func cmdUCResp(args []string) error {
	fs := flag.NewFlagSet("ucresp", flag.ExitOnError)
	file := fs.String("file", "", "a captured version 3 response")
	entry := fs.String("entry", "", "the entry file the attachment must equal")
	_ = fs.Parse(args)
	raw, err := os.ReadFile(*file)
	if err != nil {
		return err
	}
	want, err := os.ReadFile(*entry)
	if err != nil {
		return err
	}
	var v2 certification.CertificationResponseV3
	if err := types.Cbor.Unmarshal(raw, &v2); err != nil {
		var v4 certification.CertificationResponseV4
		if err := types.Cbor.Unmarshal(raw, &v4); err != nil {
			return fmt.Errorf("not a version 3 or 4 certification response: %w", err)
		}
		if err := v4.IsValid(); err != nil {
			return err
		}
		v2 = certification.CertificationResponseV3{Version: certification.CertificationResponseV3Version, Response: v4.Response, PartitionView: v4.PartitionView, TrustBaseUpdates: v4.TrustBaseUpdates}
	}
	if err := v2.IsValid(); err != nil {
		return err
	}
	for i, u := range v2.TrustBaseUpdates {
		if bytes.Equal(u, want) {
			e, _ := types.DecodeRootTrustBaseV2(u)
			fmt.Printf("ok: the response (partition %d, status %d, UC epoch %d) attaches the entry of epoch %d at position %d byte for byte\n",
				v2.Response.Partition, v2.Response.Status, sealEpoch(&v2.Response.UC), e.Epoch, i)
			return nil
		}
	}
	return fmt.Errorf("none of the %d attachments equals %s", len(v2.TrustBaseUpdates), *entry)
}

func sealEpoch(uc *types.UnicityCertificate) uint64 {
	if uc.UnicitySeal == nil {
		return 0
	}
	return uc.UnicitySeal.Epoch
}

// findUCs walks a CBOR value and returns every certificate in it, whether tagged in place or carried as a byte string.
func findUCs(v any, out *[]types.UnicityCertificate) {
	switch x := v.(type) {
	case cbor.Tag:
		if x.Number == types.UnicityCertificateTag {
			enc, err := types.Cbor.MarshalTaggedValue(x.Number, x.Content)
			if err == nil {
				var uc types.UnicityCertificate
				if types.Cbor.Unmarshal(enc, &uc) == nil && uc.UnicitySeal != nil {
					*out = append(*out, uc)
					return
				}
			}
		}
		findUCs(x.Content, out)
	case []any:
		for _, e := range x {
			findUCs(e, out)
		}
	case map[any]any:
		for _, e := range x {
			findUCs(e, out)
		}
	case []byte:
		if len(x) > 16 && x[0] == 0xd9 && x[1] == 0x98 && x[2] == 0x59 {
			var uc types.UnicityCertificate
			if types.Cbor.Unmarshal(x, &uc) == nil && uc.UnicitySeal != nil {
				*out = append(*out, uc)
				return
			}
		}
		if len(x) > 16 && len(x) < 1<<20 {
			var inner any
			if cbor.Unmarshal(x, &inner) == nil {
				findUCs(inner, out)
			}
		}
	}
}

// verifyUnderConfs verifies uc under the committee tb with the shard configuration (shard and hash) of the given ones which is for its partition: with none given the
// certificate's own partition is used unchecked (as before); with one it must be that one (as before); with several of one partition it must verify under one of them,
// and the error of the last candidate is returned when none does.
func verifyUnderConfs(uc *types.UnicityCertificate, tb types.RootTrustBase, partition types.PartitionID, pdrs []*types.PartitionDescriptionRecord, hashes [][]byte) error {
	if len(pdrs) == 0 {
		return quorumweight.VerifyUC(uc, tb, crypto.SHA256, partition, types.ShardID{}, nil)
	}
	var last error
	candidates := 0
	for j, c := range pdrs {
		if len(pdrs) != 1 && c.PartitionID != partition {
			continue
		}
		candidates++
		err := quorumweight.VerifyUC(uc, tb, crypto.SHA256, c.PartitionID, c.ShardID, hashes[j])
		if err == nil {
			return nil
		}
		last = err
	}
	if candidates == 0 {
		return fmt.Errorf("the certificate is of partition %d, for which no shard configuration was given", partition)
	}
	return last
}

func cmdUCVerify(args []string) error {
	fs := flag.NewFlagSet("uc-verify", flag.ExitOnError)
	tokenPath := fs.String("token", "", "a saved token (or any CBOR holding certificates)")
	bundlePath := fs.String("bundle", "", "the signed trust-base history")
	confPath := fs.String("shard-conf", "", "the partition description of the certified shard (its hash binds the certificate); a token can hold certificates of several shards: a comma-separated list, each certificate takes the description of its own partition")
	_ = fs.Parse(args)
	b, err := readBundle(*bundlePath)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*tokenPath)
	if err != nil {
		return err
	}
	var tree any
	dm, _ := cbor.DecOptions{DefaultMapType: nil, IntDec: cbor.IntDecConvertNone}.DecMode()
	if err := dm.Unmarshal(raw, &tree); err != nil {
		return fmt.Errorf("%s is not CBOR: %w", *tokenPath, err)
	}
	var ucs []types.UnicityCertificate
	findUCs(tree, &ucs)
	if len(ucs) == 0 {
		return errors.New("no unicity certificate found in the token")
	}
	var pdrs []*types.PartitionDescriptionRecord
	var hashes [][]byte
	for _, path := range strings.Split(*confPath, ",") {
		if path == "" {
			continue
		}
		c, err := readPDR(path)
		if err != nil {
			return err
		}
		h, err := c.Hash(crypto.SHA256)
		if err != nil {
			return err
		}
		pdrs, hashes = append(pdrs, c), append(hashes, h)
	}
	for i := range ucs {
		uc := &ucs[i]
		epoch := uc.UnicitySeal.Epoch
		var e *types.RootTrustBaseV2
		var next *types.RootTrustBaseV2
		for j, cand := range b.Entries {
			if cand.Epoch == epoch {
				e = cand
				if j+1 < len(b.Entries) {
					next = b.Entries[j+1]
				}
			}
		}
		if e == nil {
			return fmt.Errorf("certificate %d is of epoch %d, which the history does not hold", i, epoch)
		}
		round := uc.UnicitySeal.RootChainRoundNumber
		if round < e.EpochStart || (next != nil && round >= next.EpochStart) {
			return fmt.Errorf("certificate %d: seal round %d is outside the activation interval of epoch %d", i, round, epoch)
		}
		var partition types.PartitionID
		if uc.UnicityTreeCertificate != nil {
			partition = uc.UnicityTreeCertificate.Partition
		}
		// the configurations given for the certificate's partition: several shards of one partition each have their own (a token can hold certificates of several of them),
		// and the certificate must verify under one of them (its shard and the configuration hash bound together); none is a refusal
		if err := verifyUnderConfs(uc, quorumweight.Checked(e), partition, pdrs, hashes); err != nil {
			return fmt.Errorf("certificate %d (epoch %d, seal round %d) does not verify under its epoch's committee: %w", i, epoch, round, err)
		}
		signed := signedWeight(e, uc.UnicitySeal)
		id, _ := e.EntryID()
		fmt.Printf("certificate %d: epoch %d seal round %d verified under entry 0x%x: signers %d signed-weight %d threshold %d, activation interval ok\n",
			i, epoch, round, id, len(uc.UnicitySeal.Signatures), signed, e.QuorumThreshold)
	}
	return nil
}

// signedWeight is the weight the seal rule counted: the verified signatures of members, not the member IDs present in the witness map (a slot
// holding junk, an unknown ID and any signature that does not recover to its member's key count zero).
func signedWeight(e *types.RootTrustBaseV2, seal *types.UnicitySeal) uint64 {
	sigBytes, err := seal.SigBytes()
	if err != nil {
		return 0
	}
	w, _ := quorumweight.VerifySealSigned(e, sigBytes, seal.Signatures)
	return w
}

func readPDR(path string) (*types.PartitionDescriptionRecord, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p types.PartitionDescriptionRecord
	if err := jsonUnmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}
