package checkpoint_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-go-base/types"
)

// The shared vectors. `go test ./core/trustbase/checkpoint -run TestVectors -update` writes them, testvectors/utb-checkpoint/check.py checks them with a
// second implementation, and README.md there says how another language uses them.
const (
	vectorsDir  = "../../../testvectors/utb-checkpoint"
	vectorsFile = vectorsDir + "/vectors.json"
)

var update = flag.Bool("update", false, "rewrite the shared vectors")

// reasons are the names the vectors give the refusals.
var reasons = map[string]error{"encoding": checkpoint.ErrEncoding, "domain": checkpoint.ErrDomain, "version": checkpoint.ErrVersion, "length": checkpoint.ErrLength,
	"value": checkpoint.ErrValue, "profile": checkpoint.ErrProfile, "entry": checkpoint.ErrEntry}

var profiles = map[string]checkpoint.Profile{"intent-summary": checkpoint.IntentSummary, "checkpoint": checkpoint.Checkpoint}

type (
	// vecFields are the fields of a descriptor in wire order after the domain and the version. Integers are decimal strings, byte strings hex.
	vecFields struct {
		NetworkID       string `json:"networkId"`
		PreviousEntryID string `json:"previousEntryId"`
		OldEpoch        string `json:"oldEpoch"`
		NextEpoch       string `json:"nextEpoch"`
		OrderedRound    string `json:"orderedRound"`
		ActivationRound string `json:"activationRound"`
		RecordID        string `json:"recordId"`
		HandoffRoot     string `json:"handoffRoot"`
		PartitionID     string `json:"partitionId"`
		ShardID         string `json:"shardId"`
		ShardConfHash   string `json:"shardConfHash"`
		ShardRound      string `json:"shardRound"`
		BlockHash       string `json:"blockHash"`
		StateRoot       string `json:"stateRoot"`
		Timestamp       string `json:"timestamp"`
	}
	vecProfile struct {
		Preimage         string `json:"preimage"`
		GenesisStateHash string `json:"genesisStateHash"`
	}
	vecGenesis struct {
		Name    string `json:"name"`
		Entry   string `json:"entry"`
		EntryID string `json:"entryId"`
		Profile string `json:"profile,omitempty"`
		Reason  string `json:"reason,omitempty"`
	}
	vecDescriptor struct {
		Name   string    `json:"name"`
		Fields vecFields `json:"fields"`
		CBOR   string    `json:"cbor"`
		Hash   string    `json:"hash"`
	}
	vecDecode struct {
		Name   string `json:"name"`
		CBOR   string `json:"cbor"`
		Reason string `json:"reason"`
	}
	vecEntry struct {
		Name        string   `json:"name"`
		Predecessor string   `json:"predecessor"`
		Descriptor  string   `json:"descriptor"`
		Unsigned    string   `json:"unsigned"`
		EntryID     string   `json:"entryId"`
		Signed      []string `json:"signed"`
	}
	vecOpen struct {
		Name       string `json:"name"`
		Profile    string `json:"profile"`
		Entry      string `json:"entry"`
		Descriptor string `json:"descriptor"`
		Reason     string `json:"reason"`
	}
	vecSummary struct {
		Name              string `json:"name"`
		Profile           string `json:"profile"`
		Entry             string `json:"entry"`
		PredecessorBodyID string `json:"predecessorBodyId"`
		Attempt           string `json:"attempt"`
		Reason            string `json:"reason,omitempty"`
	}
	vecEvidence struct {
		Name           string `json:"name"`
		Entry          string `json:"entry"`
		Descriptor     string `json:"descriptor"`
		Record         string `json:"record"`
		Control        string `json:"control"`
		ControlPath    string `json:"controlPath"`
		ShardConf      string `json:"shardConf"`
		InputRecord    string `json:"inputRecord"`
		TRHash         string `json:"trHash"`
		ShardTree      string `json:"shardTreeCertificate"`
		UnicityTree    string `json:"unicityTreeCertificate"`
		Header         string `json:"header"`
		CommitProof    string `json:"commitProof"`
		BlockNumber    string `json:"blockNumber"`
		BlockTimestamp string `json:"blockTimestamp"`
	}
	vectors struct {
		Description      []string        `json:"description"`
		Profile          vecProfile      `json:"profile"`
		Genesis          []vecGenesis    `json:"genesis"`
		Descriptors      []vecDescriptor `json:"descriptors"`
		DecodeRejections []vecDecode     `json:"decodeRejections"`
		Entries          []vecEntry      `json:"entries"`
		OpenRejections   []vecOpen       `json:"openRejections"`
		IntentSummaries  []vecSummary    `json:"intentSummaries"`
		Evidence         []vecEvidence   `json:"evidence"`
	}
)

func dec(v uint64) string { return strconv.FormatUint(v, 10) }
func hx(b []byte) string  { return hex.EncodeToString(b) }

func unhx(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func must[T any](t *testing.T) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		require.NoError(t, err)
		return v
	}
}

func fieldsOf(d checkpoint.Descriptor) vecFields {
	return vecFields{dec(d.Network), hx(d.PreviousEntryID[:]), dec(d.OldEpoch), dec(d.NextEpoch), dec(d.OrderedRound), dec(d.ActivationRound), hx(d.RecordID[:]),
		hx(d.HandoffRoot[:]), dec(d.Partition), hx(d.ShardID), hx(d.ShardConfHash[:]), dec(d.ShardRound), hx(d.BlockHash[:]), hx(d.StateRoot[:]), dec(d.Timestamp)}
}

// items are the elements of an encoded descriptor, to be changed one at a time.
func items(d checkpoint.Descriptor) canonicalcbor.Array {
	u, b := func(v uint64) canonicalcbor.Item { return canonicalcbor.Uint(v) }, func(v []byte) canonicalcbor.Item { return canonicalcbor.Bytes(v) }
	return canonicalcbor.Array{canonicalcbor.Text(checkpoint.Domain), u(checkpoint.Version), u(d.Network), b(d.PreviousEntryID[:]), u(d.OldEpoch), u(d.NextEpoch),
		u(d.OrderedRound), u(d.ActivationRound), b(d.RecordID[:]), b(d.HandoffRoot[:]), u(d.Partition), b(d.ShardID), b(d.ShardConfHash[:]), u(d.ShardRound),
		b(d.BlockHash[:]), b(d.StateRoot[:]), u(d.Timestamp)}
}

func buildVectors(t *testing.T) vectors {
	raw, unsignedOf := must[[]byte](t), func(e *types.RootTrustBaseV2) []byte { return must[[]byte](t)(e.SigBytes()) }
	f := newFixture(t)
	marker := checkpoint.GenesisStateHash()
	preimage := canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_UTB_STATE_HASH_PROFILE"), canonicalcbor.Uint(1), canonicalcbor.Text(checkpoint.Domain), canonicalcbor.Uint(checkpoint.Version)})
	require.Equal(t, marker, sha256.Sum256(preimage))
	out := vectors{Description: []string{
		"Checkpoint descriptors of signed trust-base entries: docs/design/utb-checkpoint.md in ristik/bft-core. Integers are decimal strings, byte strings lower-case hex.",
		"Entries are the tag 39000 values of bft-go-base RootTrustBaseV2; unsigned is the entry with signatures null and entryId its SHA-256.",
		"The member keys are the fixed test keys 01..01 to 04..04 and carry no value.",
	}, Profile: vecProfile{hx(preimage), hx(marker[:])}}

	legacyGenesis := build(t, nil, facts(f.members, 1, 1, nil))
	for _, g := range []struct {
		name, profile, reason string
		e                     *types.RootTrustBaseV2
	}{{"checkpoint profile", "checkpoint", "", f.genesis}, {"intent-summary profile: StateHash is absent", "intent-summary", "", legacyGenesis},
		{"unknown StateHash", "", "profile", build(t, nil, facts(f.members, 1, 1, rep(1)))}} {
		id := entryID(t, g.e)
		out.Genesis = append(out.Genesis, vecGenesis{g.name, hx(raw(g.e.MarshalCBOR())), hx(id[:]), g.profile, g.reason})
	}

	// descriptors
	smallest := checkpoint.Descriptor{Network: 1, PreviousEntryID: rep32(1), OldEpoch: 1, NextEpoch: 2, OrderedRound: 1, ActivationRound: 4, Partition: 1,
		ShardID: []byte{0x80}, ShardRound: 1, Timestamp: 1}
	sharded := f.desc
	sharded.ShardID = []byte{0xb0}
	widths := f.desc // every width of an integer head, and values a double cannot hold
	widths.Network, widths.OldEpoch, widths.NextEpoch, widths.OrderedRound, widths.ActivationRound = 23, 255, 256, 65535, 65538
	widths.Partition, widths.ShardRound, widths.Timestamp = 24, 1<<53+1, 1<<32
	for _, d := range []struct {
		name string
		d    checkpoint.Descriptor
	}{{"the handoff of the evidence below", f.desc}, {"smallest values", smallest}, {"longest encoding", longest()},
		{"shard id of the bits 101", sharded}, {"integer head widths and values above 2^53", widths}} {
		enc := raw(d.d.Encode())
		hash := sha256.Sum256(enc)
		out.Descriptors = append(out.Descriptors, vecDescriptor{d.name, fieldsOf(d.d), hx(enc), hx(hash[:])})
	}

	// what Decode refuses
	good := f.evidence.Descriptor
	reject := func(name, reason string, b []byte) {
		out.DecodeRejections = append(out.DecodeRejections, vecDecode{name, hx(b), reason})
	}
	with := func(i int, v canonicalcbor.Item) []byte {
		a := items(f.desc)
		a[i] = v
		return canonicalcbor.Marshal(a)
	}
	splice := func(at, drop int, put ...byte) []byte {
		return append(append(append([]byte{}, good[:at]...), put...), good[at+drop:]...)
	}
	const domainAt, versionAt, networkAt = 1, 24, 25
	require.Equal(t, []byte{0x01, 0x05}, good[versionAt:networkAt+1])
	reject("empty input", "encoding", nil)
	reject("truncated by one byte", "encoding", good[:len(good)-1])
	reject("trailing byte", "encoding", append(append([]byte{}, good...), 0))
	reject("extra field", "encoding", canonicalcbor.Marshal(append(items(f.desc), canonicalcbor.Uint(0))))
	reject("extra null field", "encoding", canonicalcbor.Marshal(append(items(f.desc), canonicalcbor.Null{})))
	reject("missing last field", "encoding", canonicalcbor.Marshal(items(f.desc)[:16]))
	reject("indefinite-length array", "encoding", append(splice(0, 1, 0x9f), 0xff))
	reject("array length in two bytes", "encoding", splice(0, 1, 0x98, 17))
	reject("integer not in its shortest form", "encoding", splice(networkAt, 1, 0x18, 5))
	reject("integer in eight bytes", "encoding", splice(networkAt, 1, 0x1b, 0, 0, 0, 0, 0, 0, 0, 5))
	reject("negative integer", "encoding", splice(networkAt, 1, 0x24))
	reject("integer as a float", "encoding", splice(networkAt, 1, 0xf9, 0x45, 0))
	reject("length of a hash not in its shortest form", "encoding", splice(networkAt+1, 2, 0x59, 0, 32))
	reject("hash as a text string", "encoding", with(3, canonicalcbor.Text(string(rep(0x41)))))
	reject("hash as null", "encoding", with(3, canonicalcbor.Null{}))
	reject("domain as a byte string", "encoding", with(0, canonicalcbor.Bytes(checkpoint.Domain)))
	reject("tagged array", "encoding", canonicalcbor.Marshal(canonicalcbor.Tag{Number: 39000, Value: items(f.desc)}))
	reject("map instead of an array", "encoding", splice(0, 1, 0xb1))
	reject("wrong domain", "domain", with(0, canonicalcbor.Text("UNICITY_UTB_CHECKPOINS")))
	reject("domain with a suffix", "domain", with(0, canonicalcbor.Text(checkpoint.Domain+"_V2")))
	reject("empty domain", "domain", with(0, canonicalcbor.Text("")))
	reject("the domain of the profile constant", "domain", preimage)
	zero := make([]byte, 32)
	reject("the preimage of an intent summary", "domain", canonicalcbor.Marshal(canonicalcbor.Array{canonicalcbor.Text("UNICITY_HANDOFF_PREFREEZE_STATE"), canonicalcbor.Uint(1),
		canonicalcbor.Uint(network), canonicalcbor.Bytes(rep(0x61)), canonicalcbor.Uint(2), canonicalcbor.Uint(0), canonicalcbor.Bytes(zero), canonicalcbor.Bytes(zero)}))
	reject("version 0", "version", with(1, canonicalcbor.Uint(0)))
	reject("version 2", "version", with(1, canonicalcbor.Uint(2)))
	later := append(items(f.desc), canonicalcbor.Uint(0))
	later[1] = canonicalcbor.Uint(2)
	reject("version 2 with one more field", "version", canonicalcbor.Marshal(later))
	for _, h := range []struct {
		at   int
		name string
	}{{3, "previous entry id"}, {8, "record id"}, {9, "handoff root"}, {12, "shard configuration hash"}, {14, "block hash"}, {15, "state root"}} {
		reject(h.name+" of 31 bytes", "length", with(h.at, canonicalcbor.Bytes(rep(1)[:31])))
		reject(h.name+" of 33 bytes", "length", with(h.at, canonicalcbor.Bytes(append(rep(1), 1))))
	}
	reject("empty state root", "length", with(15, canonicalcbor.Bytes{}))
	reject("empty shard id", "length", with(11, canonicalcbor.Bytes{}))
	reject("shard id of 34 bytes", "length", with(11, canonicalcbor.Bytes(append(rep(1), 1, 0x80))))
	reject("shard id without its end marker", "value", with(11, canonicalcbor.Bytes{0x00}))
	reject("network 0", "value", with(2, canonicalcbor.Uint(0)))
	reject("network 65536", "value", with(2, canonicalcbor.Uint(65536)))
	reject("previous entry id of a genesis", "value", with(3, canonicalcbor.Bytes(zero)))
	reject("old epoch 0", "value", with(4, canonicalcbor.Uint(0)))
	reject("next epoch is not the old epoch plus one", "value", with(5, canonicalcbor.Uint(3)))
	reject("ordered round 0", "value", with(6, canonicalcbor.Uint(0)))
	reject("activation two rounds after H", "value", with(7, canonicalcbor.Uint(orderedRound+2)))
	reject("activation before H", "value", with(7, canonicalcbor.Uint(orderedRound-1)))
	reject("partition 0", "value", with(10, canonicalcbor.Uint(0)))
	reject("the control partition", "value", with(10, canonicalcbor.Uint(0xffffffff)))
	reject("the leader partition", "value", with(10, canonicalcbor.Uint(0xfffffffe)))
	reject("partition above 32 bits", "value", with(10, canonicalcbor.Uint(1<<32)))
	reject("shard round 0", "value", with(13, canonicalcbor.Uint(0)))
	reject("timestamp 0", "value", with(16, canonicalcbor.Uint(0)))

	// entries: a first one, then one whose handoff froze no newer block, which is valid
	second := f.desc
	second.PreviousEntryID, second.OldEpoch, second.NextEpoch, second.OrderedRound, second.ActivationRound = entryID(t, f.entry), 2, 3, 1400, 1420
	second.RecordID, second.HandoffRoot = rep32(0x81), rep32(0x82)
	secondRaw := raw(second.Encode())
	secondHash := sha256.Sum256(secondRaw)
	secondEntry := sign(t, build(t, f.entry, facts(f.members, 3, 1420, secondHash[:])), f.members[:3]...)
	for _, e := range []struct {
		name  string
		prev  *types.RootTrustBaseV2
		entry *types.RootTrustBaseV2
		desc  []byte
	}{{"epoch 2, the handoff of the evidence below", f.genesis, f.entry, good}, {"epoch 3, the same block frozen again", f.entry, secondEntry, secondRaw}} {
		id, other := entryID(t, e.entry), *e.entry
		other.Signatures = nil
		sign(t, &other, f.members[1:]...)
		out.Entries = append(out.Entries, vecEntry{e.name, hx(raw(e.prev.MarshalCBOR())), hx(e.desc), hx(unsignedOf(e.entry)), hx(id[:]),
			[]string{hx(raw(e.entry.MarshalCBOR())), hx(raw(other.MarshalCBOR()))}})
	}

	// what Open refuses although the descriptor decodes; the entries are unsigned, their signatures are not what is tested
	open := func(name, profile, reason string, e *types.RootTrustBaseV2, desc []byte) {
		out.OpenRejections = append(out.OpenRejections, vecOpen{name, profile, hx(unsignedOf(e)), hx(desc), reason})
	}
	naming := func(change func(*checkpoint.Descriptor)) (*types.RootTrustBaseV2, []byte) {
		d := f.desc
		change(&d)
		b := raw(d.Encode())
		h := sha256.Sum256(b)
		return build(t, f.genesis, facts(f.members, 2, activation, h[:])), b
	}
	for _, c := range []struct {
		name   string
		change func(*checkpoint.Descriptor)
	}{{"wrong network", func(d *checkpoint.Descriptor) { d.Network = 6 }},
		{"wrong predecessor", func(d *checkpoint.Descriptor) { d.PreviousEntryID = rep32(9) }},
		{"wrong epoch", func(d *checkpoint.Descriptor) { d.OldEpoch, d.NextEpoch = 2, 3 }},
		{"wrong activation round", func(d *checkpoint.Descriptor) { d.ActivationRound++ }}} {
		e, b := naming(c.change)
		open(c.name, "checkpoint", "entry", e, b)
	}
	open("the descriptor of another entry", "checkpoint", "entry", f.entry, secondRaw)
	summary := handoffstate.D4PreFreezeSummary(network, rep(0x61), 2, 0, zero, zero)
	summaryEntry := build(t, f.genesis, facts(f.members, 2, activation, summary))
	open("an entry with an intent summary under the checkpoint profile", "checkpoint", "entry", summaryEntry, good)
	open("an entry without a StateHash under the checkpoint profile", "checkpoint", "entry", build(t, f.genesis, facts(f.members, 2, activation, nil)), good)
	open("a genesis entry", "checkpoint", "entry", f.genesis, good)
	open("a descriptor under the intent-summary profile", "intent-summary", "profile", f.entry, good)

	for _, c := range []struct {
		name, profile, reason string
		e                     *types.RootTrustBaseV2
		attempt               uint64
	}{{"an intent summary under its own profile", "intent-summary", "", summaryEntry, 2},
		{"the summary of another attempt", "intent-summary", "entry", summaryEntry, 3},
		{"a checkpoint entry under the intent-summary profile", "intent-summary", "entry", f.entry, 2},
		{"an intent summary under the checkpoint profile", "checkpoint", "profile", summaryEntry, 2}} {
		out.IntentSummaries = append(out.IntentSummaries, vecSummary{c.name, c.profile, hx(unsignedOf(c.e)), hx(rep(0x61)), dec(c.attempt), c.reason})
	}

	ev := f.evidence
	cb := func(v any) string { return hx(raw(types.Cbor.Marshal(v))) }
	out.Evidence = []vecEvidence{{Name: "a handoff of an EVM shard next to a two-shard partition", Entry: hx(raw(f.entry.MarshalCBOR())), Descriptor: hx(good),
		Record: hx(f.record.Bytes()), Control: hx(f.control.Bytes()), ControlPath: cb(ev.Commit.ControlPath), ShardConf: cb(ev.Config), InputRecord: cb(ev.InputRecord),
		TRHash: hx(ev.TRHash), ShardTree: cb(ev.ShardTree), UnicityTree: cb(ev.UnicityTree), Header: hx(ev.Header), CommitProof: cb(ev.Commit),
		BlockNumber: dec(blockNumber), BlockTimestamp: dec(blockTime)}}
	return out
}

func TestVectors(t *testing.T) {
	want, err := json.MarshalIndent(buildVectors(t), "", "  ")
	require.NoError(t, err)
	want = append(want, '\n')
	if *update {
		require.NoError(t, os.WriteFile(vectorsFile, want, 0o644))
	}
	got, err := os.ReadFile(vectorsFile)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got), "the committed vectors are not what this code builds")
}

// The file alone, read as another implementation reads it.
func TestVectorsReplay(t *testing.T) {
	file, err := os.ReadFile(vectorsFile)
	require.NoError(t, err)
	var v vectors
	require.NoError(t, json.Unmarshal(file, &v))
	refused := func(t *testing.T, name, reason string, err error) {
		t.Helper()
		if reason == "" {
			require.NoError(t, err, name)
			return
		}
		require.Contains(t, reasons, reason, name)
		for other, e := range reasons {
			require.Equal(t, other == reason, errors.Is(err, e), "%s: expected %q, got %v", name, reason, err)
		}
	}
	entryOf := func(s string) *types.RootTrustBaseV2 {
		e, err := utb.DecodeUnsigned(unhx(t, s))
		require.NoError(t, err)
		return e
	}
	signedOf := func(s string) *types.RootTrustBaseV2 {
		e, err := types.DecodeRootTrustBaseV2(unhx(t, s))
		require.NoError(t, err)
		return e
	}
	for _, c := range v.Genesis {
		e := signedOf(c.Entry)
		id := entryID(t, e)
		require.Equal(t, c.EntryID, hx(id[:]))
		p, err := checkpoint.ProfileOfGenesis(e)
		refused(t, c.Name, c.Reason, err)
		require.Equal(t, profiles[c.Profile], p, c.Name)
	}
	for _, c := range v.Descriptors {
		d, err := checkpoint.Decode(unhx(t, c.CBOR))
		require.NoError(t, err, c.Name)
		require.Equal(t, c.Fields, fieldsOf(d), c.Name)
		h, err := d.Hash()
		require.NoError(t, err)
		require.Equal(t, c.Hash, hx(h[:]), c.Name)
	}
	for _, c := range v.DecodeRejections {
		_, err := checkpoint.Decode(unhx(t, c.CBOR))
		refused(t, c.Name, c.Reason, err)
	}
	for _, c := range v.Entries {
		prev := signedOf(c.Predecessor)
		id := entryID(t, entryOf(c.Unsigned))
		require.Equal(t, c.EntryID, hx(id[:]), c.Name)
		for _, s := range c.Signed {
			e := signedOf(s)
			require.NoError(t, e.VerifySuccessor(prev), c.Name)
			require.Equal(t, id, entryID(t, e), c.Name)
			_, err := checkpoint.Open(checkpoint.Checkpoint, e, unhx(t, c.Descriptor))
			require.NoError(t, err, c.Name)
		}
	}
	for _, c := range v.OpenRejections {
		_, err := checkpoint.Open(profiles[c.Profile], entryOf(c.Entry), unhx(t, c.Descriptor))
		refused(t, c.Name, c.Reason, err)
	}
	for _, c := range v.IntentSummaries {
		attempt, err := strconv.ParseUint(c.Attempt, 10, 64)
		require.NoError(t, err)
		refused(t, c.Name, c.Reason, checkpoint.CheckIntentSummary(profiles[c.Profile], entryOf(c.Entry), [32]byte(unhx(t, c.PredecessorBodyID)), attempt))
	}
	require.Len(t, v.Evidence, 1)
	for _, c := range v.Evidence {
		trust := newFixture(t).trust()
		trust.Previous, trust.Entry = signedOf(v.Genesis[0].Entry), signedOf(c.Entry)
		e := checkpoint.Evidence{Descriptor: unhx(t, c.Descriptor), TRHash: unhx(t, c.TRHash), Header: unhx(t, c.Header), ShardTree: types.NewShardTreeCertificate(),
			UnicityTree: types.NewUnicityTreeCertificate()}
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.CommitProof), &e.Commit))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.ShardConf), &e.Config))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.InputRecord), &e.InputRecord))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.ShardTree), &e.ShardTree))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.UnicityTree), e.UnicityTree))
		got, err := checkpoint.Verify(trust, e)
		require.NoError(t, err, c.Name)
		require.Equal(t, c.BlockNumber, dec(got.BlockNumber))
		require.Equal(t, c.BlockTimestamp, dec(got.BlockTime))
	}
}

func TestVectorsAgreeWithTheSecondImplementation(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	out, err := exec.Command("python3", vectorsDir+"/check.py").CombinedOutput()
	require.NoError(t, err, "%s", out)
}
