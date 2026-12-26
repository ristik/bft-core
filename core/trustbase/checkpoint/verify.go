package checkpoint

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"

	"github.com/unicitynetwork/bft-core/core/encoding/word"
	q3format "github.com/unicitynetwork/bft-core/core/epoch/format"
	"github.com/unicitynetwork/bft-core/core/handoff"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/votesig"
	"github.com/unicitynetwork/bft-core/core/trustbase"
	"github.com/unicitynetwork/bft-go-base/types"
)

// EVMPartitionType is the partition type of the shard a root handoff freezes.
const EVMPartitionType types.PartitionTypeID = 8

// ErrEvidence: the supplied evidence does not prove what the descriptor states.
var ErrEvidence = errors.New("utb checkpoint: evidence refused")

// Trust is what the caller has authenticated itself before it looks at any evidence.
type Trust struct {
	Profile Profile // ProfileOf the validator's pinned configuration
	// Entry is the successor entry and Previous the entry of the outgoing epoch, whose members committed the handoff. One of them is authenticated by a pin
	// or a verified history; Verify checks the link between them.
	Previous, Entry *types.RootTrustBaseV2
	// Signing is the signing configuration of the outgoing epoch. It names the genesis identity and is never taken from the evidence.
	Signing votesig.Config
	// Pins are the deployment's own: the protocol tuple the successor body must carry and the genesis entry the chain starts at. A zero pin is refused.
	Pins Pins
}

// Evidence is untrusted. Two valid evidences of one entry may differ in their commit proof: the round that sealed H and the signers.
type Evidence struct {
	Descriptor []byte
	// Body is the canonical successor UTB body the old committee's endorsement named: the committed next-body identity and, with the predecessor entry,
	// the successor entry itself are derived from it (checkBody), which is why the opener needs neither a body from its own store nor a body-less entry.
	Body   []byte
	Commit handoff.OldCommitProof
	// The frozen shard's leaf of the state at H and its paths to the handoff root.
	Config      *types.PartitionDescriptionRecord
	InputRecord *types.InputRecord
	TRHash      []byte
	ShardTree   types.ShardTreeCertificate
	UnicityTree *types.UnicityTreeCertificate
	// Header is the RLP encoding of the header of the frozen EVM block N.
	Header []byte
}

// Verified is what the evidence proves: H is committed by the outgoing epoch's quorum, and the state at H certifies block N with its state root.
type Verified struct {
	Descriptor      Descriptor
	EntryID         [hashLen]byte
	CommitSealRound uint64 // the sealed round, H's own or one of its empty suffix: not part of the identity
	BlockNumber     uint64
	BlockTime       uint64 // the header's own clock, which may run ahead of certified time
}

// Verify checks the whole chain from the successor entry to the header of block N. The quorum signatures of an entry alone do not prove that its handoff
// was committed, because they name no voting round, so the commit proof is always required.
func Verify(t Trust, e Evidence) (Verified, error) {
	refuse := func(format string, a ...any) (Verified, error) {
		return Verified{}, fmt.Errorf("%w: "+format, append([]any{ErrEvidence}, a...)...)
	}
	if t.Profile != Checkpoint || !t.Signing.UTB || !t.Signing.UTBFinal {
		return Verified{}, ErrProfile
	}
	// the chain's root genesis is the deployment's pin, never a value the evidence supplies: the first handoff's predecessor is that trust base, and a
	// record that names another one would have its V1-to-V3 link derived from bytes the handoff chose. Scheme 2 signs against the same identity.
	if t.Signing.Genesis == ([32]byte{}) {
		return Verified{}, fmt.Errorf("%w: the pinned root genesis is required", ErrProfile)
	}
	if t.Entry == nil || t.Previous == nil {
		return refuse("the entry and its predecessor are required")
	}
	if err := t.Entry.VerifySuccessor(t.Previous); err != nil {
		return refuse("entry: %w", err)
	}
	d, err := Open(t.Profile, t.Entry, e.Descriptor)
	if err != nil {
		return Verified{}, err
	}

	if len(e.Commit.Control.FreezeCompanionHash) != hashLen {
		return refuse("revision 5 control state must hold a 32-byte Freeze companion hash")
	}

	// The outgoing epoch certifies H and separately endorses the successor entry after finality.
	old, err := utb.Projection(t.Previous)
	if err != nil {
		return refuse("outgoing committee: %w", err)
	}
	commit, endorsement, err := handoff.VerifyActivationProof(e.Commit, old, t.Signing)
	if err != nil {
		return refuse("commit proof: %w", err)
	}
	if err := handoff.CheckEndorsedEntry(endorsement, t.Entry); err != nil {
		return refuse("endorsement: %w", err)
	}
	record := e.Commit.Record
	switch {
	case commit.RecordID != d.RecordID:
		return refuse("another handoff record")
	case commit.StateRoot != d.HandoffRoot:
		return refuse("another handoff root")
	case record.OrderedRound != d.OrderedRound || record.ActivationRound != d.ActivationRound: // its network and epoch are the outgoing committee's
		return refuse("the handoff record has another round")
	case !bytes.Equal(e.Commit.Control.FrozenParent, d.BlockHash[:]):
		return refuse("the handoff froze another block")
	}
	// the endorsement names an entry; the body the sidecar carries must be the one that entry was derived from, or the object is evidence of another
	// handoff that happens to fit the same record
	if err := checkBody(e.Body, d, record, t.Previous, t.Entry, t.Pins, t.Signing.Genesis); err != nil {
		return refuse("%w", err)
	}

	if err := verifyShard(d, e); err != nil {
		return Verified{}, err
	}
	number, when, err := verifyHeader(d, e.Header)
	if err != nil {
		return Verified{}, err
	}
	id, err := t.Entry.EntryID()
	if err != nil {
		return refuse("entry: %w", err)
	}
	return Verified{Descriptor: d, EntryID: id, CommitSealRound: commit.CommitSealRound, BlockNumber: number, BlockTime: when}, nil
}

// checkBody is the chain-pinned body check of the amended profile (design §3, step 2: the sidecar includes the body). The canonical V3 body hashes to the
// record's committed NextBodyID, extends the predecessor body the record names, carries the pinned protocol tuple, and together with the predecessor
// entry and the descriptor derives exactly the successor entry the outgoing committee endorsed: the body is the source of the entry's members,
// threshold and change record, and a body that derives another entry is refused rather than trusted. A revision-4 chain refuses a V2 body, so only the
// V3 decoder is used.
func checkBody(raw []byte, d Descriptor, record handoffstate.OrderedHandoffRecord, previous, entry *types.RootTrustBaseV2, pins Pins, genesis [32]byte) error {
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: successor body: "+format, append([]any{ErrEvidence}, a...)...)
	}
	if len(raw) == 0 {
		return refuse("the sidecar carries none")
	}
	b, err := q3format.DecodeBodyUnchecked(raw)
	if err != nil {
		return refuse("not a V3 body: %w", err)
	}
	if err := ValidateConfig(b.Config); err != nil {
		return refuse("protocol tuple: %w", err)
	}
	// the amended tuple's rules are the caller's, the body's own are not: the members, their ids and weights and the threshold are checked here too
	if err := b.ValidateWithoutTuple(); err != nil {
		return refuse("body: %w", err)
	}
	if pins.ConfigID == [hashLen]byte{} {
		return refuse("the deployment's protocol pin is required")
	}
	if id := b.Config.Identity(); id != pins.ConfigID {
		return refuse("the body carries the tuple 0x%x, the deployment pinned 0x%x", id, pins.ConfigID)
	}
	if id := b.Identity(); !bytes.Equal(id[:], record.NextBodyID) {
		return refuse("it is not the body the handoff record committed")
	}
	if b.Network != record.Network || b.Epoch != record.Epoch+1 {
		return refuse("it is of network %d epoch %d, the record is of %d epoch %d", b.Network, b.Epoch, record.Network, record.Epoch)
	}
	predecessor, err := bodyPredecessor(record, previous, genesis)
	if err != nil {
		return refuse("%w", err)
	}
	if !bytes.Equal(b.PredecessorHash, predecessor) {
		return refuse("its predecessor is %x, the record's predecessor body is %x with this body's version", b.PredecessorHash, predecessor)
	}
	if b.EarliestActivation == 0 || b.EarliestActivation > record.ActivationRound {
		return refuse("its earliest activation %d is not a bound the record's activation %d meets", b.EarliestActivation, record.ActivationRound)
	}
	facts := utb.FromWeightSet(b.Network, b.Epoch, record.ActivationRound, b.Members, b.RootThreshold, b.StateSummary, b.ChangeRecordHash)
	// the body keeps its pre-Freeze state summary; only the signed entry's state commitment is the descriptor's hash, so that is what the derivation
	// puts in the entry (design §1, signed bytes)
	sum, err := d.Hash()
	if err != nil {
		return refuse("descriptor: %w", err)
	}
	facts.StateHash = sum[:]
	derived, err := utb.BuildUnsigned(previous, facts)
	if err != nil {
		return refuse("it does not derive an entry: %w", err)
	}
	want, err := derived.SigBytes()
	if err != nil {
		return refuse("derived entry: %w", err)
	}
	got, err := entry.SigBytes()
	if err != nil {
		return refuse("entry: %w", err)
	}
	if !bytes.Equal(want, got) {
		return refuse("it derives another successor entry than the one the committee endorsed")
	}
	return nil
}

// bodyPredecessor is the predecessor hash this body must carry, derived from the deployment's pin rather than believed. Out of a V3 epoch it is the
// record's predecessor body identity, which the outgoing quorum signed and the body must name exactly. In the genesis epoch it is the V1-to-V3 transition
// hash of the chain's root genesis: the record's predecessor id there must be that pinned identity itself - the V1 trust base's hash including signatures,
// not the genesis entry and not a value the record chooses - so the link is derived from the pin, and no V1 bytes are ever reinterpreted as V3. A body or a
// record that names the other form is refused.
func bodyPredecessor(record handoffstate.OrderedHandoffRecord, previous *types.RootTrustBaseV2, genesis [32]byte) ([]byte, error) {
	if len(record.PredecessorBodyID) != hashLen {
		return nil, fmt.Errorf("%w: the record's predecessor body id is %d bytes", ErrEvidence, len(record.PredecessorBodyID))
	}
	if previous.Epoch >= 2 {
		return bytes.Clone(record.PredecessorBodyID), nil
	}
	if [hashLen]byte(record.PredecessorBodyID) != genesis {
		return nil, fmt.Errorf("%w: the first handoff's record names predecessor body %x, which is not the pinned root genesis %x: its V1-to-V3 link is of another chain",
			ErrEvidence, record.PredecessorBodyID, genesis[:])
	}
	link, err := q3format.Prior{Network: record.Network, Epoch: previous.Epoch, BodyVersion: 1, Identity: genesis[:]}.Hash()
	if err != nil {
		return nil, fmt.Errorf("%w: first predecessor: %w", ErrEvidence, err)
	}
	return link, nil
}

// verifyShard checks that the state under the handoff root holds exactly the input record the descriptor names, for the EVM shard it names.
func verifyShard(d Descriptor, e Evidence) error {
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("%w: shard: "+format, append([]any{ErrEvidence}, a...)...)
	}
	partition, shard := types.PartitionID(d.Partition), e.ShardTree.Shard
	if e.Config == nil || !bytes.Equal(shard.Bytes(), d.ShardID) {
		return refuse("no configuration, or another shard")
	}
	conf, err := e.Config.Hash(crypto.SHA256)
	if err != nil {
		return refuse("configuration: %w", err)
	}
	switch {
	case !bytes.Equal(conf, d.ShardConfHash[:]):
		return refuse("another configuration")
	case uint64(e.Config.NetworkID) != d.Network || e.Config.PartitionID != partition || !e.Config.ShardID.Equal(shard):
		return refuse("the configuration is of another network or shard")
	case e.Config.PartitionTypeID != EVMPartitionType:
		return refuse("partition type %d is not the EVM type", e.Config.PartitionTypeID)
	}
	ir := e.InputRecord
	if err := ir.IsValid(); err != nil {
		return refuse("input record: %w", err)
	}
	if ir.RoundNumber != d.ShardRound || ir.Timestamp != d.Timestamp || !bytes.Equal(ir.BlockHash, d.BlockHash[:]) || !bytes.Equal(ir.Hash, d.StateRoot[:]) {
		return refuse("another input record")
	}
	if err := certification.CheckShardID(e.ShardTree.Shard); err != nil {
		return refuse("shard tree certificate: %w", err)
	}
	if err := e.ShardTree.IsValid(shard); err != nil {
		return refuse("%w", err)
	}
	if err := e.UnicityTree.IsValid(partition); err != nil {
		return refuse("%w", err)
	}
	shardRoot, err := e.ShardTree.ComputeCertificateHash(ir, e.TRHash, conf, crypto.SHA256)
	if err != nil {
		return refuse("%w", err)
	}
	root, err := e.UnicityTree.EvalAuthPath(shardRoot, crypto.SHA256)
	if err != nil {
		return refuse("%w", err)
	}
	if !bytes.Equal(root, d.HandoffRoot[:]) {
		return refuse("the paths lead to %x, not to the handoff root", root)
	}
	return nil
}

// The positions of the fields read from an EVM block header.
const (
	cancunHeaderFields = 20
	headerStateRoot    = 3
	headerNumber       = 8
	headerTime         = 11
)

// verifyHeader checks that the header is the preimage of the frozen block hash and that its state root is the certified one.
func verifyHeader(d Descriptor, raw []byte) (number, when uint64, err error) {
	refuse := func(reason string) (uint64, uint64, error) {
		return 0, 0, fmt.Errorf("%w: header: %s", ErrEvidence, reason)
	}
	if word.Keccak(raw) != word.Word(d.BlockHash) {
		return refuse("its hash is not the frozen block hash")
	}
	fields, ok := rlpStrings(raw)
	if !ok || len(fields) != cancunHeaderFields {
		return refuse("not an RLP list of 20 Cancun header fields")
	}
	for _, field := range []struct{ index, width int }{
		{0, 32}, {1, 32}, {2, 20}, {3, 32}, {4, 32}, {5, 32}, {6, 256},
		{13, 32}, {14, 8}, {16, 32}, {19, 32},
	} {
		if len(fields[field.index]) != field.width {
			return refuse("wrong width of a fixed-width Cancun field")
		}
	}
	if len(fields[12]) > 32 {
		return refuse("extra data exceeds 32 bytes")
	}
	for _, i := range []int{7, 15} {
		if len(fields[i]) > 32 || (len(fields[i]) > 0 && fields[i][0] == 0) {
			return refuse("difficulty or base fee is not a canonical 256-bit integer")
		}
	}
	for _, i := range []int{9, 10, 17, 18} {
		if _, ok := rlpUint(fields[i]); !ok {
			return refuse("gas field is not a canonical 64-bit integer")
		}
	}
	if !bytes.Equal(fields[headerStateRoot], d.StateRoot[:]) {
		return refuse("its state root is not the certified one")
	}
	number, okNumber := rlpUint(fields[headerNumber])
	when, okTime := rlpUint(fields[headerTime])
	if !okNumber || !okTime {
		return refuse("its number or time is not a 64-bit integer")
	}
	return number, when, nil
}

// rlpStrings splits an RLP list whose items are all strings, which an EVM header is.
func rlpStrings(raw []byte) ([][]byte, bool) {
	payload, rest, list, ok := rlpItem(raw)
	if !ok || !list || len(rest) != 0 {
		return nil, false
	}
	var out [][]byte
	for len(payload) > 0 {
		item, next, nested, ok := rlpItem(payload)
		if !ok || nested {
			return nil, false
		}
		out, payload = append(out, item), next
	}
	return out, true
}

func rlpItem(raw []byte) (payload, rest []byte, list, ok bool) {
	if len(raw) == 0 {
		return nil, nil, false, false
	}
	first := raw[0]
	if first < 0x80 {
		return raw[:1], raw[1:], false, true
	}
	list = first >= 0xc0
	short := first - 0x80
	if list {
		short = first - 0xc0
	}
	raw = raw[1:]
	size := uint64(short)
	if short > 55 {
		width := int(short - 55)
		if len(raw) < width || raw[0] == 0 {
			return nil, nil, false, false
		}
		size = 0
		for _, b := range raw[:width] {
			size = size<<8 | uint64(b)
		}
		if size <= 55 {
			return nil, nil, false, false
		}
		raw = raw[width:]
	}
	if size > uint64(len(raw)) || (!list && short == 1 && raw[0] < 0x80) {
		return nil, nil, false, false
	}
	return raw[:size], raw[size:], list, true
}

func rlpUint(b []byte) (uint64, bool) {
	if len(b) > 8 || (len(b) > 0 && b[0] == 0) {
		return 0, false
	}
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v, true
}
