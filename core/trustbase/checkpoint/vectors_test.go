package checkpoint_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"math"
	"math/big"
	"os"
	"os/exec"
	"strconv"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/encoding/canonicalcbor"
	"github.com/unicitynetwork/bft-core/core/encoding/word"
	"github.com/unicitynetwork/bft-core/core/epoch/format"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-core/core/trustbase/checkpoint"
	"github.com/unicitynetwork/bft-core/internal/testutils/utbchain"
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
	"value": checkpoint.ErrValue, "profile": checkpoint.ErrProfile, "entry": checkpoint.ErrEntry, "evidence": checkpoint.ErrEvidence}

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
	// vecDeployment is a validator's genesis files, which may come from anywhere, and its two pins, which may not.
	vecDeployment struct {
		Name           string `json:"name"`
		TrustBase      string `json:"trustBase"`
		GenesisEntry   string `json:"genesisEntry"`
		GenesisEntryID string `json:"genesisEntryId"`
		ConfigID       string `json:"configId"`
		Profile        string `json:"profile,omitempty"`
		Reason         string `json:"reason,omitempty"`
	}
	vecConfig struct {
		Name          string `json:"name"`
		Revision      string `json:"revision"`
		NetworkID     string `json:"networkId"`
		RootGenesisID string `json:"rootGenesisId"`
		VoteCodec     string `json:"voteCodec"`
		QuorumProfile string `json:"quorumProfile"`
		Current       bool   `json:"current"`
		Amended       bool   `json:"amended"`
		Preimage      string `json:"preimage"`
		ConfigID      string `json:"configId"`
	}
	// vecSize is the length of an entry that the history and the SDKs hold, against the one the same handoff gives without the checkpoint.
	vecSize struct {
		Name              string `json:"name"`
		Entry             string `json:"entry"`
		LegacyEntry       string `json:"legacyEntry"`
		Bytes             string `json:"bytes"`
		WithoutCheckpoint string `json:"withoutCheckpoint"`
	}
	vecTransport struct {
		Name       string `json:"name"`
		Kind       string `json:"kind"`
		Checkpoint string `json:"checkpoint"`
		Legacy     string `json:"legacy"`
		Bytes      string `json:"bytes"`
	}
	vecAncestry struct {
		Name       string   `json:"name"`
		Boundary   string   `json:"boundary"`
		Recent     string   `json:"recent"`
		BoundaryID string   `json:"boundaryId"`
		RecentID   string   `json:"recentId"`
		Between    []string `json:"between"`
		Linked     bool     `json:"linked"`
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
	// vecSigning is the signing configuration of the outgoing epoch, which the verifier knows from its own history.
	vecSigning struct {
		Scheme  string `json:"scheme"`
		Network string `json:"network"`
		Genesis string `json:"genesis"` // the pinned root genesis: scheme 2 signs against it, and the first handoff's predecessor is it
	}
	vecEvidence struct {
		Name           string     `json:"name"`
		Signing        vecSigning `json:"signing"`
		Predecessor    string     `json:"predecessor"`
		Entry          string     `json:"entry"`
		Descriptor     string     `json:"descriptor"`
		Body           string     `json:"body"`
		ConfigID       string     `json:"configId"`
		Record         string     `json:"record"`
		Control        string     `json:"control"`
		ControlPath    string     `json:"controlPath"`
		ShardConf      string     `json:"shardConf"`
		InputRecord    string     `json:"inputRecord"`
		TRHash         string     `json:"trHash"`
		ShardTree      string     `json:"shardTreeCertificate"`
		UnicityTree    string     `json:"unicityTreeCertificate"`
		Header         string     `json:"header"`
		CommitProof    string     `json:"commitProof"`
		BlockNumber    string     `json:"blockNumber"`
		BlockTimestamp string     `json:"blockTimestamp"`
	}
	// vecRefusal is the evidence case named of with some of its values replaced.
	vecRefusal struct {
		Name    string                     `json:"name"`
		Of      string                     `json:"of"`
		Replace map[string]json.RawMessage `json:"replace"`
		Reason  string                     `json:"reason"`
	}
	vectors struct {
		Description      []string        `json:"description"`
		Configs          []vecConfig     `json:"configs"`
		Deployments      []vecDeployment `json:"deployments"`
		Descriptors      []vecDescriptor `json:"descriptors"`
		DecodeRejections []vecDecode     `json:"decodeRejections"`
		Entries          []vecEntry      `json:"entries"`
		Sizes            []vecSize       `json:"sizes"`
		Transport        []vecTransport  `json:"transport"`
		Ancestry         []vecAncestry   `json:"ancestry"`
		OpenRejections   []vecOpen       `json:"openRejections"`
		IntentSummaries  []vecSummary    `json:"intentSummaries"`
		Evidence         []vecEvidence   `json:"evidence"`
		EvidenceRefusals []vecRefusal    `json:"evidenceRejections"`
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
	out := vectors{Description: []string{
		"Checkpoint descriptors of signed trust-base entries: docs/design/utb-checkpoint.md in ristik/bft-core. Integers are decimal strings, byte strings lower-case hex.",
		"Entries are the tag 39000 values of bft-go-base RootTrustBaseV2; unsigned is the entry with signatures null and entryId its SHA-256.",
		"The member keys are the fixed test keys 01..01 to 04..04 and carry no value.",
	}}

	// Freeze the current and amended validation matrices without enabling the amended tuple in production.
	root := rootGenesisOf(t, f.trusted)
	final, derived := q3format.Q3ConfigUTBFinal(network, root), q3format.Q3ConfigDerived(network, root)
	checkpointed := checkpoint.Config(network, root)
	legacy := q3format.Q3Config(network, root)
	wrongRevision, wrongCodec := final, checkpointed
	wrongRevision.QuorumProfile = checkpoint.QuorumProfile
	wrongCodec.VoteCodec = votesig.EnvelopeUTB
	consentOnly := checkpointed
	consentOnly.QuorumProfile = q3format.QuorumProfileConsentOnly
	retired := checkpointed
	retired.Revision = q3format.ConfigRevisionThreeBlocks
	for _, c := range []struct {
		name             string
		c                q3format.ProtocolConfig
		current, amended bool
	}{{"revision 2", legacy, true, true},
		{"revision 3, codec 4", final, true, true}, {"revision 5 without the checkpoint profile", derived, true, false},
		{"revision 5 with the checkpoint profile", checkpointed, true, true}, {"amended selector on revision 3", wrongRevision, false, false},
		{"revision 5 with codec 3", wrongCodec, false, false}, {"revision 5 with the consent-only profile", consentOnly, false, false},
		{"retired revision 4 (three-block handoffs)", retired, false, false}} {
		preimage := raw(types.Cbor.Marshal([]any{"UNICITY_Q3_PROTOCOL_CONFIG", []any{c.c.Revision, c.c.Network, c.c.Genesis[:], c.c.SigningScheme, c.c.VoteCodec, c.c.QuorumProfile,
			c.c.LeaderPolicy, c.c.EVMRequestPolicy, c.c.AggregatorPolicy}}))
		id := c.c.Identity()
		require.Equal(t, id, sha256.Sum256(preimage))
		require.Equal(t, c.current, c.c.Validate() == nil, c.name)
		require.Equal(t, c.amended, checkpoint.ValidateConfig(c.c) == nil, c.name)
		out.Configs = append(out.Configs, vecConfig{c.name, dec(c.c.Revision), dec(c.c.Network), hx(root[:]),
			dec(c.c.VoteCodec), c.c.QuorumProfile, c.current, c.amended, hx(preimage), hx(id[:])})
	}
	genesisID := entryID(t, f.genesis)
	deployment := func(name, profile, reason string, tb *types.RootTrustBaseV1, entry *types.RootTrustBaseV2, pin, config []byte) {
		out.Deployments = append(out.Deployments, vecDeployment{name, hx(raw(tb.MarshalCBOR())), hx(raw(entry.MarshalCBOR())), hx(pin), hx(config), profile, reason})
	}
	tuple := func(c q3format.ProtocolConfig) []byte { i := c.Identity(); return i[:] }
	revision := func(r uint64) []byte { c := checkpointed; c.Revision = r; return tuple(c) }
	otherTB := genesisTrustBase(t, network, f.members[:3])
	otherEntry := build(t, nil, utb.FromProjection(otherTB))
	otherID := entryID(t, otherEntry)
	marked := genesisTrustBase(t, network, f.members)
	marked.StateHash = rep(1)
	clear(marked.Signatures)
	for _, m := range f.members {
		require.NoError(t, marked.Sign(m.ID, m.Signer))
	}
	markedEntry := build(t, nil, utb.FromProjection(marked))
	markedID := entryID(t, markedEntry)
	deployment("checkpoint", "checkpoint", "", f.trusted, f.genesis, genesisID[:], tuple(checkpointed))
	deployment("intent-summary with final endorsement", "intent-summary", "", f.trusted, f.genesis, genesisID[:], tuple(final))
	deployment("revision 5 without the checkpoint profile", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(derived))
	deployment("revision 5 with codec 3", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(wrongCodec))
	deployment("amended selector on revision 3", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(wrongRevision))
	deployment("revision 5 with the consent-only profile", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(consentOnly))
	deployment("no tuple pin", "", "profile", f.trusted, f.genesis, genesisID[:], nil)
	deployment("no genesis entry pin", "", "profile", f.trusted, f.genesis, nil, tuple(checkpointed))
	deployment("a tuple without signed entries", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(q3format.Q3Config(network, root)))
	deployment("an unknown tuple revision", "", "profile", f.trusted, f.genesis, genesisID[:], revision(6))
	deployment("the retired revision 4", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(retired))
	deployment("the tuple of another network", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(checkpoint.Config(network+1, root)))
	deployment("the tuple of another genesis", "", "profile", f.trusted, f.genesis, genesisID[:], tuple(checkpoint.Config(network, rootGenesisOf(t, otherTB))))
	deployment("trust base and entry of another genesis", "", "profile", otherTB, otherEntry, genesisID[:], tuple(checkpointed))
	deployment("a genesis entry that the trust base does not give", "", "profile", f.trusted, otherEntry, otherID[:], tuple(checkpointed))
	deployment("a genesis entry with a StateHash", "", "profile", marked, markedEntry, markedID[:], tuple(checkpoint.Config(network, rootGenesisOf(t, marked))))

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
	reject("old epoch 2^64-1 and next epoch 0", "value", splice2(items(f.desc), 4, math.MaxUint64, 0))
	reject("activation one round after the last but one round, where H's round plus three wraps", "value", splice2(items(f.desc), 6, math.MaxUint64-1, math.MaxUint64))
	tooLong := longest()
	tooLongItems := items(tooLong)
	tooLongItems[11] = canonicalcbor.Bytes(append(append(rep(0xff), 0xff), 0x80))
	require.Len(t, canonicalcbor.Marshal(tooLongItems), checkpoint.MaxBytes+1)
	reject("327 bytes: the size is checked first", "encoding", canonicalcbor.Marshal(tooLongItems))
	reject("shard round 0", "value", with(13, canonicalcbor.Uint(0)))
	reject("timestamp 0", "value", with(16, canonicalcbor.Uint(0)))

	size := func(name string, e, today *types.RootTrustBaseV2) {
		b := raw(e.MarshalCBOR())
		before := raw(today.MarshalCBOR())
		require.Len(t, b, len(before), name)
		out.Sizes = append(out.Sizes, vecSize{name, hx(b), hx(before), dec(uint64(len(b))), dec(uint64(len(before)))})
	}
	size("genesis", f.genesis, build(t, nil, facts(f.members, 1, 1, nil)))

	// entries: a first one, then one whose handoff froze no newer block, which is valid
	repeated := newFixtureOf(t, options{scheme2: true})
	secondRaw, secondEntry := repeated.evidence.Descriptor, repeated.entry
	require.Equal(t, f.desc.BlockHash, repeated.desc.BlockHash)
	require.Equal(t, f.desc.Timestamp, repeated.desc.Timestamp)
	require.Equal(t, entryID(t, f.entry), repeated.desc.PreviousEntryID)
	legacyHistory := []*types.RootTrustBaseV2{f.genesis}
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

		// the same handoff on a chain without the checkpoint, signed by as many members
		old := facts(f.members, e.entry.Epoch, e.entry.EpochStart, handoffstate.D4PreFreezeSummary(network, rep(0x61), 2, 0, zero, zero))
		legacyPrevious := legacyHistory[len(legacyHistory)-1]
		for _, n := range []int{0, 3, 4} {
			today, now := sign(t, build(t, legacyPrevious, old), f.members[:n]...), *e.entry
			now.Signatures = nil
			sign(t, &now, f.members[:n]...)
			size(fmt.Sprintf("epoch %d, %d signatures", now.Epoch, n), &now, today)
			if n == 3 {
				legacyHistory = append(legacyHistory, today)
			}
		}
	}
	out.Transport = transportVectors(t, []*types.RootTrustBaseV2{f.genesis, f.entry, secondEntry}, legacyHistory)
	out.Ancestry = ancestryVectors(f.evidence.Header)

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

	out.Evidence, out.EvidenceRefusals = evidenceVectors(t)
	return out
}

// splice2 is the descriptor with two neighbouring integers replaced.
func transportVectors(t *testing.T, with, without []*types.RootTrustBaseV2) []vecTransport {
	t.Helper()
	raw := must[[]byte](t)
	encode := func(entries []*types.RootTrustBaseV2) (bundle, page []byte) {
		wire := make([][]byte, len(entries))
		for i, entry := range entries {
			wire[i] = raw(entry.MarshalCBOR())
		}
		bundle = raw(types.EncodeTrustBaseBundle(wire))
		tip, next := entryID(t, entries[2]), uint64(3)
		response := types.TrustBaseResponse{Version: types.TrustBaseResponseVersion, Network: network,
			Status: types.TrustBaseStatusOK, FromEpoch: 2, EffectiveEnd: next, EndEntryID: tip[:], NextEpoch: &next,
			Entries: []cbor.RawMessage{wire[1]}}
		return bundle, raw(response.Encode())
	}
	newBundle, newPage := encode(with)
	oldBundle, oldPage := encode(without)
	require.Len(t, newBundle, len(oldBundle))
	require.Len(t, newPage, len(oldPage))
	return []vecTransport{
		{"epochs 1–3 complete bundle", "bundle", hx(newBundle), hx(oldBundle), dec(uint64(len(newBundle)))},
		{"epoch 2 page with continuation", "page", hx(newPage), hx(oldPage), dec(uint64(len(newPage)))},
	}
}

// The inputs are already authenticated headers at N and M. These cases isolate the hash-link portion of the audit.
func ancestryVectors(boundary []byte) []vecAncestry {
	n := word.Keccak(boundary)
	one := headerWithParent(n[:], rep(0x38), blockNumber+1, blockTime+1)
	p := word.Keccak(one)
	two := headerWithParent(p[:], rep(0x39), blockNumber+2, blockTime+2)
	q := word.Keccak(two)
	recent := headerWithParent(q[:], rep(0x40), blockNumber+3, blockTime+3)
	m := word.Keccak(recent)
	fork := headerWithParent(n[:], rep(0x49), blockNumber+1, blockTime+1)
	return []vecAncestry{
		{"consecutive links from N to M", hx(boundary), hx(recent), hx(n[:]), hx(m[:]), []string{hx(one), hx(two)}, true},
		{"a same-height fork in the segment", hx(boundary), hx(recent), hx(n[:]), hx(m[:]), []string{hx(fork), hx(two)}, false},
		{"no intervening headers", hx(boundary), hx(recent), hx(n[:]), hx(m[:]), nil, false},
		{"only the first intervening header", hx(boundary), hx(recent), hx(n[:]), hx(m[:]), []string{hx(one)}, false},
	}
}

func splice2(a canonicalcbor.Array, at int, first, second uint64) []byte {
	a[at], a[at+1] = canonicalcbor.Uint(first), canonicalcbor.Uint(second)
	return canonicalcbor.Marshal(a)
}

func vecOfEvidence(t *testing.T, name string, trust checkpoint.Trust, ev checkpoint.Evidence) vecEvidence {
	t.Helper()
	raw := must[[]byte](t)
	cb := func(v any) string { return hx(raw(types.Cbor.Marshal(v))) }
	signing := vecSigning{Scheme: dec(trust.Signing.Scheme), Network: dec(trust.Signing.Network), Genesis: hx(trust.Signing.Genesis[:])}
	return vecEvidence{Name: name, Signing: signing, Predecessor: hx(raw(trust.Previous.MarshalCBOR())), Entry: hx(raw(trust.Entry.MarshalCBOR())),
		Descriptor: hx(ev.Descriptor), Body: hx(ev.Body), ConfigID: hx(trust.Pins.ConfigID[:]), Record: hx(ev.Commit.Record.Bytes()),
		Control: hx(ev.Commit.Control.Bytes()), ControlPath: cb(ev.Commit.ControlPath),
		ShardConf: cb(ev.Config), InputRecord: cb(ev.InputRecord), TRHash: hx(ev.TRHash), ShardTree: cb(ev.ShardTree), UnicityTree: cb(ev.UnicityTree),
		Header: hx(ev.Header), CommitProof: cb(ev.Commit), BlockNumber: dec(blockNumber), BlockTimestamp: dec(blockTime)}
}

// malleate is the other valid ECDSA signature of the same message and key, with the high S.
func malleate(sig []byte) []byte {
	order, _ := new(big.Int).SetString("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141", 16)
	out := bytes.Clone(sig)
	new(big.Int).Sub(order, new(big.Int).SetBytes(sig[32:64])).FillBytes(out[32:64])
	out[64] ^= 1
	return out
}

func evidenceVectors(t *testing.T) (accepted []vecEvidence, refused []vecRefusal) {
	const one, two, stepped = "scheme 1: out of the genesis epoch, an EVM shard next to a two-shard partition", "scheme 2: out of epoch 2",
		"scheme 2: a frozen shard with a step in its shard path, which no handoff of today has"
	const weighted = "scheme 2: weighted quorum out of epoch 2"
	const changed = "scheme 2: repeated N under a changed shard configuration at H"
	cases := map[string]options{one: {}, two: {scheme2: true}, stepped: {scheme2: true, sharded: true},
		weighted: {scheme2: true, weighted: true},
		changed:  {scheme2: true, conf: func(c *types.PartitionDescriptionRecord) { c.Epoch++ }}}

	base := map[string]vecEvidence{}
	for _, name := range []string{one, two, stepped, weighted, changed} {
		f := newFixtureOf(t, cases[name])
		base[name] = vecOfEvidence(t, name, f.trust(), f.evidence)
		accepted = append(accepted, base[name])
	}
	f := newFixtureOf(t, cases[two])
	f.evidence.Commit.CommitQC = f.commitQC(t, nil, f.ordered+5, certifiedAt+30, f.members[1:]...)
	f.evidence.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered+6, certifiedAt+31, f.members[:3]...)
	later := vecOfEvidence(t, "scheme 2: the same handoff sealed five rounds later by another quorum", f.trust(), f.evidence)
	require.Equal(t, base[two].Descriptor, later.Descriptor)
	require.Equal(t, base[two].Entry, later.Entry)

	accepted = append(accepted, later)
	f.tweak = func(v *rctypes.RoundInfo, _ *types.UnicitySeal) { v.Timestamp = 0 }
	f.evidence.Commit.CommitQC = f.commitQC(t, nil, f.ordered, certifiedAt+7, f.members[:3]...)
	accepted = append(accepted, vecOfEvidence(t, "scheme 2: the older form of the vote information, without a timestamp", f.trust(), f.evidence))
	f = newFixtureOf(t, cases[two])
	f.tweak = func(v *rctypes.RoundInfo, s *types.UnicitySeal) {
		v.RoundNumber++ // a gap permits the endorsement to certify a suffix without committing a block
		*s = types.UnicitySeal{Version: 1}
	}
	f.evidence.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered+2, certifiedAt+20, f.members[1:]...)
	accepted = append(accepted, vecOfEvidence(t, "scheme 2: a non-committing suffix certificate carries the endorsement", f.trust(), f.evidence))

	refuseAs := func(of, name, reason string, want error, change func(*fixture, *checkpoint.Trust, *checkpoint.Evidence)) {
		t.Helper()
		f := newFixtureOf(t, cases[of])
		trust, ev := f.trust(), f.evidence
		change(f, &trust, &ev)
		_, err := checkpoint.Verify(trust, ev)
		require.ErrorIs(t, err, want, name)
		before, after := map[string]json.RawMessage{}, map[string]json.RawMessage{}
		for to, v := range map[*map[string]json.RawMessage]vecEvidence{&before: base[of], &after: vecOfEvidence(t, of, trust, ev)} {
			b, err := json.Marshal(v)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(b, to))
		}
		for k, v := range after {
			if bytes.Equal(v, before[k]) {
				delete(after, k)
			}
		}
		require.NotEmpty(t, after, name)
		refused = append(refused, vecRefusal{name, of, after, reason})
	}
	refuse := func(of, name string, change func(*fixture, *checkpoint.Trust, *checkpoint.Evidence)) {
		t.Helper()
		refuseAs(of, name, "evidence", checkpoint.ErrEvidence, change)
	}
	// the deployment's pin itself: without its root genesis no first handoff can be bound, so the configuration is refused before any evidence is read
	refuseAs(one, "no pinned root genesis in the verifier's configuration", "profile", checkpoint.ErrProfile,
		func(_ *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) { tr.Signing.Genesis = [32]byte{} })
	// the body's predecessor form belongs to the epoch: the first handoff carries the V1-to-V3 transition hash of the genesis trust base, a later one
	// the record's predecessor body id. A body that names the other form derives another identity, so the fixture commits it and only the form is wrong.
	link, err := q3format.Prior{Network: network, Epoch: 1, BodyVersion: 1, Identity: rep(0x61)}.Hash()
	require.NoError(t, err)
	for _, c := range []struct {
		name, of, why string
		o             options
	}{
		{"scheme 1: a first body that names the genesis trust base's own id, not its V1-to-V3 transition", one, "successor body: its predecessor",
			options{bodyPredecessor: rep(0x61)}},
		{"scheme 2: a later body that carries a V1-to-V3 transition hash where the record names its predecessor directly", two, "successor body: its predecessor",
			options{scheme2: true, bodyPredecessor: link}},
		// the first record's predecessor id is the pin, not a value the handoff chooses: a record that names another genesis derives another chain's link
		{"scheme 1: a first handoff whose record names another genesis than the deployment pinned", one, "the first handoff's record names predecessor body",
			options{recordPredecessor: rep(0x77)}},
	} {
		f := newFixtureOf(t, c.o)
		_, verr := checkpoint.Verify(f.trust(), f.evidence)
		require.ErrorIs(t, verr, checkpoint.ErrEvidence, c.name)
		require.Contains(t, verr.Error(), c.why, c.name)
		before, after := map[string]json.RawMessage{}, map[string]json.RawMessage{}
		for to, v := range map[*map[string]json.RawMessage]vecEvidence{&before: base[c.of], &after: vecOfEvidence(t, c.of, f.trust(), f.evidence)} {
			b, err := json.Marshal(v)
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(b, to))
		}
		for k, v := range after {
			if bytes.Equal(v, before[k]) {
				delete(after, k)
			}
		}
		require.NotEmpty(t, after, c.name)
		refused = append(refused, vecRefusal{c.name, c.of, after, "evidence"})
	}
	type change = func(*fixture, *checkpoint.Trust, *checkpoint.Evidence)
	for _, of := range []string{one, two} {
		scheme := of[:len("scheme 1")]
		certificate := func(sealed func(*fixture) uint64, signers func(*fixture) []utbchain.Member, tweak func(*rctypes.RoundInfo, *types.UnicitySeal)) change {
			return func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				f.tweak = tweak
				e.Commit.CommitQC = f.commitQC(t, nil, sealed(f), certifiedAt+7, signers(f)...)
			}
		}
		atH := func(f *fixture) uint64 { return f.ordered }
		quorum := func(f *fixture) []utbchain.Member { return f.members[:3] }
		for _, c := range []struct {
			name   string
			change change
		}{
			{"a certificate below the quorum", certificate(atH, func(f *fixture) []utbchain.Member { return f.members[:2] }, nil)},
			{"a certificate that seals the round before H", certificate(func(f *fixture) uint64 { return f.ordered - 1 }, quorum, nil)},
			{"a vote two rounds after the sealed one", certificate(atH, quorum, func(v *rctypes.RoundInfo, _ *types.UnicitySeal) { v.RoundNumber++ })},
			{"a vote for another root than the sealed one", certificate(atH, quorum, func(v *rctypes.RoundInfo, _ *types.UnicitySeal) { v.CurrentRootHash = rep(9) })},
			{"a seal of another root", certificate(atH, quorum, func(v *rctypes.RoundInfo, s *types.UnicitySeal) { v.CurrentRootHash, s.Hash = rep(9), rep(9) })},
			{"a seal of another epoch", certificate(atH, quorum, func(_ *rctypes.RoundInfo, s *types.UnicitySeal) { s.Epoch-- })},
			{"a seal of another network", certificate(atH, quorum, func(_ *rctypes.RoundInfo, s *types.UnicitySeal) { s.NetworkID++ })},
			{"an endorsement of another entry", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				e.Commit.Endorsement = f.commitQC(t, build(t, f.previous, facts(f.members, f.epoch+1, f.active, rep(9))), f.ordered+2, certifiedAt+20, f.members[1:]...)
			}},
			{"no endorsement proof", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Commit.Endorsement = nil }},
			{"an endorsement in the commit QC", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				e.Commit.CommitQC = f.commitQC(t, f.entry, f.ordered, certifiedAt+7, f.members[:3]...)
			}},
			{"an endorsement at H", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				e.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered, certifiedAt+7, f.members[1:]...)
			}},
			{"endorsed by other members than voted", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				e.Commit.Endorsement.UTB.Signatures = signatures(t, e.Commit.Endorsement.UTB.Unsigned, f.members[:3]...)
			}},
			{"an invalid vote signature next to a quorum", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				e.Commit.CommitQC = f.commitQC(t, nil, f.ordered, certifiedAt+7, f.members...)
				e.Commit.CommitQC.Signatures[f.members[3].ID] = bytes.Clone(e.Commit.CommitQC.Signatures[f.members[2].ID])
			}},
			{"a vote signature with the high S", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
				e.Commit.CommitQC.Signatures[f.members[0].ID] = malleate(e.Commit.CommitQC.Signatures[f.members[0].ID])
			}},
			{"an entry signature with the high S", func(f *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
				tr.Entry.Signatures[f.members[0].ID] = malleate(tr.Entry.Signatures[f.members[0].ID])
			}},
			{"an entry below the quorum", func(f *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
				delete(tr.Entry.Signatures, f.members[0].ID)
			}},
		} {
			refuse(of, scheme+": "+c.name, c.change)
		}
	}
	refuse(weighted, "three commit signers below the weighted quorum", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.CommitQC = f.commitQC(t, nil, f.ordered, certifiedAt+7, f.members[1:]...)
	})
	refuse(weighted, "three endorsement signers below the weighted quorum", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered+2, certifiedAt+20, f.members[1:]...)
	})
	refuse(two, "a codec 3 finality certificate in the amended profile", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.CommitQC.Envelope = votesig.EnvelopeUTB
	})
	refuse(two, "a codec 3 endorsement certificate in the amended profile", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.Endorsement.Envelope = votesig.EnvelopeUTB
	})
	refuse(two, "a valid endorsement certificate from another fork", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		f.root = rep(9)
		e.Commit.Endorsement = f.commitQC(t, f.entry, f.ordered+2, certifiedAt+20, f.members[1:]...)
	})
	refuse(one, "scheme 1: a seal later than the vote", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		f.tweak = func(_ *rctypes.RoundInfo, s *types.UnicitySeal) { s.Timestamp++ }
		e.Commit.CommitQC = f.commitQC(t, nil, f.ordered, certifiedAt+7, f.members[:3]...)
	})
	refuse(one, "a scheme 1 certificate of a scheme 2 epoch", func(f *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
		tr.Signing.Scheme, tr.Signing.Genesis = votesig.SchemeDomainBound, rootGenesisOf(t, f.trusted)
	})
	refuse(two, "a scheme 2 certificate of a scheme 1 epoch", func(_ *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) {
		tr.Signing.Scheme = votesig.SchemeLegacy // the pin stays: the genesis identity is the deployment's, not the scheme's
	})
	refuse(two, "scheme 2: signed for another root genesis", func(_ *fixture, tr *checkpoint.Trust, _ *checkpoint.Evidence) { tr.Signing.Genesis = rep32(9) })
	refuse(two, "scheme 2: no seal signatures", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Commit.CommitQC.SealSignatures = nil })
	refuse(two, "scheme 2: the seal signed by other members than the vote", func(f *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		message, err := e.Commit.CommitQC.LedgerCommitInfo.SigBytes()
		require.NoError(t, err)
		e.Commit.CommitQC.SealSignatures = signatures(t, message, f.members[1:]...)
	})

	refuse(one, "another handoff record", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Commit.Record.Attempt++ })
	// the successor body the object carries, and the activation proof under the outgoing committee: neither is in the signed entry
	refuse(one, "no successor body", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Body = nil })
	refuse(one, "the successor body of another committee", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Body = newFixtureOf(t, options{members: utbchain.Committee(t, 10, 11, 12, 13)}).body
	})
	refuse(one, "no endorsement certificate", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Commit.Endorsement = nil })
	refuse(one, "an endorsement of another entry", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.Endorsement.UTB.Unsigned = append([]byte(nil), e.Commit.Endorsement.UTB.Unsigned...)
		e.Commit.Endorsement.UTB.Unsigned[len(e.Commit.Endorsement.UTB.Unsigned)-1] ^= 1
	})
	refuse(one, "another control state", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.Control.PreviousDigest = rep(9)
	})
	refuse(one, "a different Freeze companion hash under the same two proofs", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.Control.FreezeCompanionHash = rep(9)
	})
	refuse(one, "another step in the control path", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Commit.ControlPath.HashSteps[0].Hash = rep(9)
	})
	refuse(one, "another step in the partition path", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.UnicityTree.HashSteps[0].Hash = rep(9)
	})
	refuse(stepped, "another step in the shard path", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.ShardTree.SiblingHashes[0] = rep(9) })
	refuse(stepped, "a shard path without its step", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.ShardTree.SiblingHashes = [][]byte{} })
	refuse(one, "another shard configuration", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.Config.Epoch++ })
	refuse(one, "another input record", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.InputRecord.PreviousHash = rep(9) })
	refuse(one, "another technical record", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) { e.TRHash = rep(9) })
	refuse(one, "the header of another block", func(_ *fixture, _ *checkpoint.Trust, e *checkpoint.Evidence) {
		e.Header = header(rep(0x37), blockNumber+1, blockTime)
	})
	refuse(one, "a truncated 12-field header whose hash is the certified block hash", func(_ *fixture, tr *checkpoint.Trust, e *checkpoint.Evidence) {
		fields := headerFields(rep(0x71), rep(0x37), blockNumber, blockTime)
		f := newFixtureOf(t, options{header: rlpList(fields[:12]...)})
		*tr, *e = f.trust(), f.evidence
		require.Equal(t, f.desc.BlockHash[:], []byte(f.evidence.InputRecord.BlockHash))
		require.Equal(t, word.Keccak(e.Header), word.Word(f.desc.BlockHash))
		_, err := checkpoint.Verify(*tr, *e)
		require.ErrorContains(t, err, "not an RLP list of 20 Cancun header fields")
	})
	refuse(one, "an entry and descriptor of another time, signed by the quorum", func(f *fixture, tr *checkpoint.Trust, e *checkpoint.Evidence) {
		*tr, *e = f.resign(t, func(d *checkpoint.Descriptor) { d.Timestamp++ })
	})
	return accepted, refused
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
	for _, c := range v.Deployments {
		tb := &types.RootTrustBaseV1{}
		require.NoError(t, tb.UnmarshalCBOR(unhx(t, c.TrustBase)), c.Name)
		var pins checkpoint.Pins
		copy(pins.GenesisEntryID[:], unhx(t, c.GenesisEntryID))
		copy(pins.ConfigID[:], unhx(t, c.ConfigID))
		p, err := checkpoint.ProfileOf(tb, signedOf(c.GenesisEntry), pins)
		refused(t, c.Name, c.Reason, err)
		require.Equal(t, profiles[c.Profile], p, c.Name)
	}
	for _, c := range v.Sizes {
		require.Equal(t, c.WithoutCheckpoint, c.Bytes, "%s: the trust-base history must not grow", c.Name)
		require.Equal(t, dec(uint64(len(unhx(t, c.Entry)))), c.Bytes, c.Name)
		require.Equal(t, dec(uint64(len(unhx(t, c.LegacyEntry)))), c.Bytes, c.Name)
	}
	for _, c := range v.Transport {
		for _, encoded := range []string{c.Checkpoint, c.Legacy} {
			wire := unhx(t, encoded)
			require.Equal(t, c.Bytes, dec(uint64(len(wire))), c.Name)
			response, _, err := types.DecodeTrustBaseResponse(wire, types.TrustBasePageLimits)
			require.NoError(t, err, c.Name)
			require.Equal(t, wire, must[[]byte](t)(response.Encode()), c.Name)
			if c.Kind == "bundle" {
				_, err := types.DecodeTrustBaseBundle(wire, types.TrustBasePageLimits)
				require.NoError(t, err, c.Name)
			}
		}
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
	verify := func(c vecEvidence) (checkpoint.Verified, error) {
		num := func(s string) uint64 {
			n, err := strconv.ParseUint(s, 10, 64)
			require.NoError(t, err)
			return n
		}
		trust := checkpoint.Trust{Profile: checkpoint.Checkpoint, Previous: signedOf(c.Predecessor), Entry: signedOf(c.Entry),
			Signing: votesig.Config{Scheme: num(c.Signing.Scheme), Network: num(c.Signing.Network), UTB: true, UTBFinal: true}}
		copy(trust.Signing.Genesis[:], unhx(t, c.Signing.Genesis))
		// the vector carries the tuple the body must name, as an auditor's pin would
		require.Equal(t, len(trust.Pins.ConfigID), len(unhx(t, c.ConfigID)), c.Name)
		copy(trust.Pins.ConfigID[:], unhx(t, c.ConfigID))
		e := checkpoint.Evidence{Descriptor: unhx(t, c.Descriptor), Body: unhx(t, c.Body), TRHash: unhx(t, c.TRHash), Header: unhx(t, c.Header),
			ShardTree: types.NewShardTreeCertificate(), UnicityTree: types.NewUnicityTreeCertificate()}
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.CommitProof), &e.Commit))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.ShardConf), &e.Config))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.InputRecord), &e.InputRecord))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.ShardTree), &e.ShardTree))
		require.NoError(t, types.Cbor.Unmarshal(unhx(t, c.UnicityTree), e.UnicityTree))
		require.Equal(t, c.Record, hx(e.Commit.Record.Bytes()), c.Name)
		require.Equal(t, c.Control, hx(e.Commit.Control.Bytes()), c.Name)
		return checkpoint.Verify(trust, e)
	}
	byName := map[string]vecEvidence{}
	for _, c := range v.Evidence {
		byName[c.Name] = c
		got, err := verify(c)
		require.NoError(t, err, c.Name)
		require.Equal(t, c.BlockNumber, dec(got.BlockNumber))
		require.Equal(t, c.BlockTimestamp, dec(got.BlockTime))
	}
	for _, c := range v.EvidenceRefusals {
		changed, ok := byName[c.Of]
		require.True(t, ok, c.Name)
		replace, err := json.Marshal(c.Replace)
		require.NoError(t, err)
		if _, ok := c.Replace["signing"]; ok {
			changed.Signing = vecSigning{}
		}
		require.NoError(t, json.Unmarshal(replace, &changed))
		_, err = verify(changed)
		refused(t, c.Name, c.Reason, err)
	}
}

func TestVectorsAgreeWithTheSecondImplementation(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	out, err := exec.Command("python3", vectorsDir+"/check.py").CombinedOutput()
	require.NoError(t, err, "%s", out)
}
