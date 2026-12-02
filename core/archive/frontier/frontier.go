// Package frontier persists the certified frontier and plans safe pruning
// for configured shards. The configuredprogress journal owns recovery.
// See docs/design/m2-frontier.md.
package frontier

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/unicitynetwork/bft-core/core/archive"
)

var (
	ErrInvalid        = errors.New("frontier: invalid record")
	ErrVersion        = errors.New("frontier: unsupported version")
	ErrContext        = errors.New("frontier: wrong context or configured replicas")
	ErrStale          = errors.New("frontier: stale or regressing anchor")
	ErrAcknowledgment = errors.New("frontier: two durable acknowledgments required")
	ErrObligation     = errors.New("frontier: retained obligation blocks pruning")
	ErrUnavailable    = errors.New("frontier: record unavailable")
)

const version byte = 1
const epochVersion byte = 2

// policyVersion records the digest of the archive policy (archivepolicy) the
// two acknowledging replicas were selected under. Its acknowledgments name any
// two of the policy's eligible replicas, in the policy's canonical order.
const policyVersion byte = 3
const domain = "M2FRONTIER"
const MaxBytes = archive.MaxRequestBytes + 512

type Acknowledgment struct {
	Replica        string
	RequestDigest  [32]byte
	ManifestDigest [32]byte
}

// Dropped reports an acknowledgment that a replica-pair migration removed. Only
// the replica identity is cleared; the digests stay as the record's binding.
func (a Acknowledgment) Dropped() bool { return a.Replica == "" }

type Record struct {
	Sequence  uint64
	Epoch     uint64 // zero decodes a pre-epoch frontier in the configured anchor epoch
	Round     uint64 // resulting UC root round; partition round remains in its input record
	Height    uint64
	StateRoot [32]byte
	Subject   archive.Request
	// PolicyDigest binds a version 3 record to the archive policy it was
	// acknowledged under; zero for version 1 and 2 records.
	PolicyDigest [32]byte
	Acks         [2]Acknowledgment
	// Retired holds, by slot, the replica names whose acknowledgments a pair
	// migration dropped. It is never encoded; only DecodeMigrating sets it.
	Retired [2]string
	// Historical is set only by DecodeMigrating: the record was acknowledged under
	// an earlier policy than the current one, or by a replica outside it.
	Historical bool
}

// Migrated reports whether DecodeMigrating dropped an acknowledgment, so the
// position was certified by replicas that are not all in the current policy.
func (r Record) Migrated() bool { return r.Historical || r.Acks[0].Dropped() || r.Acks[1].Dropped() }

// PersistedReplicas returns the replica names the record was written under.
func (r Record) PersistedReplicas() [2]string {
	out := [2]string{r.Acks[0].Replica, r.Acks[1].Replica}
	for i := range out {
		if r.Acks[i].Dropped() {
			out[i] = r.Retired[i]
		}
	}
	return out
}

type Policy struct {
	Context  archive.Context
	Replicas [2]string
	// Eligible, when set, replaces Replicas: the policy's 2 or 3 replicas in
	// canonical order, any two of which may acknowledge a position. PolicyDigest
	// is the digest of that policy and is nonzero whenever Eligible is set.
	Eligible     []string
	PolicyDigest [32]byte
	// Historical, with an Eligible policy, names the replicas of earlier
	// policies of this writer (its durable policy lineage, bft-core#1030): a
	// historical record acknowledged by one of them is accepted although no
	// acknowledger is still eligible. It never makes a name acknowledge anew.
	Historical []string
	// Retained names the replicas of earlier policies that still hold
	// copies this writer promised and has not yet verified on the current
	// replicas: they count towards the two copies a promised position needs
	// (never towards a new one), so a retirement does not lower K.
	Retained        []string
	MinimumSequence uint64 // authenticated lower bound supplied by the recovery owner
	Binding         CertifiedBinding
	Availability    ReplicaAvailability
}

// CertifiedBinding checks the claimed round, height, state root and block hash
// against the header and resulting UC/TR in the canonical archive record.
// The wired adapter must obtain its trust base independently of this record.
type CertifiedBinding interface {
	VerifyCertified(Record, *archive.Record) error
}

// ReplicaAvailability re-reads and verifies the named replica's complete
// manifest and chunks for the exact request. It must compare the real manifest
// digest to expected before returning; the caller cannot mint an ack locally.
type ReplicaAvailability interface {
	VerifyAvailable(replica string, request archive.Request, expected [32]byte) error
}

type Coverage struct {
	Anchor   Record
	Material *archive.Record
}

func subjectBytes(r Record) ([]byte, error) { return archive.EncodeRequest(r.Subject) }
func equalContext(a, b archive.Context) bool {
	a.ExecutionIdentity = nil
	b.ExecutionIdentity = nil
	// The identity is checked separately because it is a byte slice.
	return reflect.DeepEqual(a, b)
}
func valid(r Record, p Policy) error { return validRecord(r, p, false) }

// validHistorical additionally accepts acknowledgments dropped by a migration.
// Nothing new is ever encoded or planned from such a record.
func validHistorical(r Record, p Policy) error { return validRecord(r, p, true) }

func eligibleValid(p Policy) bool {
	if len(p.Eligible) < 2 || len(p.Eligible) > 3 || p.PolicyDigest == ([32]byte{}) {
		return false
	}
	for i, name := range p.Eligible {
		if len(name) == 0 || len(name) > 64 {
			return false
		}
		for _, other := range p.Eligible[:i] {
			if other == name {
				return false
			}
		}
	}
	return true
}

// known reports whether name is a replica of an earlier policy in the lineage.
func (p Policy) known(name string) bool {
	for _, list := range [][]string{p.Historical, p.Retained} {
		for _, n := range list {
			if n == name {
				return true
			}
		}
	}
	return false
}

func namesValid(names []string) bool {
	for _, n := range names {
		if len(n) == 0 || len(n) > 64 {
			return false
		}
	}
	return true
}

func (p Policy) eligibleIndex(name string) int {
	for i, e := range p.Eligible {
		if e == name {
			return i
		}
	}
	return -1
}

// acksValid applies the replica rules of an Eligible policy to a record's
// acknowledgments. Version 3 records name two distinct eligible replicas in
// canonical order under this policy's digest. Nothing else is current: a legacy
// (version 1 or 2) record, a record of an earlier policy or one naming a replica
// outside the policy is historical evidence, accepted only when historical is
// set and one of its acknowledgments is by a currently eligible replica or by a
// replica of the policy lineage (Historical, Retained).
func acksValid(r Record, p Policy, historical bool) error {
	if r.Acks[0].Replica == "" || r.Acks[0].Replica == r.Acks[1].Replica || r.Acks[1].Replica == "" {
		return ErrContext
	}
	i0, i1 := p.eligibleIndex(r.Acks[0].Replica), p.eligibleIndex(r.Acks[1].Replica)
	if r.PolicyDigest != ([32]byte{}) {
		if r.PolicyDigest == p.PolicyDigest {
			if i0 < 0 || i1 < 0 || i0 >= i1 {
				return ErrContext
			}
			return nil
		}
	}
	if historical && (i0 >= 0 || i1 >= 0 || p.known(r.Acks[0].Replica) || p.known(r.Acks[1].Replica)) {
		return nil
	}
	return ErrContext
}

// ReplicasValid reports whether the policy names a usable replica set: a valid Eligible set with its digest, or the legacy pair.
func (p Policy) ReplicasValid() bool { return policyReplicasValid(p) }

func policyReplicasValid(p Policy) bool {
	if len(p.Eligible) != 0 {
		return eligibleValid(p) && namesValid(p.Historical) && namesValid(p.Retained)
	}
	if len(p.Historical) != 0 || len(p.Retained) != 0 {
		return false // the legacy pair migrates by its own rule (migrateAcks)
	}
	return len(p.Replicas[0]) != 0 && len(p.Replicas[0]) <= 64 && len(p.Replicas[1]) != 0 && len(p.Replicas[1]) <= 64 && p.Replicas[0] != p.Replicas[1]
}

func validRecord(r Record, p Policy, historical bool) error {
	if r.Sequence == 0 || r.Round == 0 || r.Height == 0 || r.StateRoot == ([32]byte{}) {
		return ErrInvalid
	}
	if r.Epoch != 0 && r.Epoch < p.Context.RootEpoch {
		return ErrInvalid
	}
	q, err := subjectBytes(r)
	if err != nil {
		return ErrInvalid
	}
	if !equalContext(r.Subject.Context, p.Context) || !bytes.Equal(r.Subject.Context.ExecutionIdentity, p.Context.ExecutionIdentity) {
		return ErrContext
	}
	if !policyReplicasValid(p) {
		return ErrContext
	}
	if len(p.Eligible) != 0 {
		if err := acksValid(r, p, historical); err != nil {
			return err
		}
	} else {
		if r.PolicyDigest != ([32]byte{}) {
			return ErrContext
		}
		for i, a := range r.Acks {
			if a.Replica != p.Replicas[i] && !(historical && a.Dropped()) {
				return ErrContext
			}
		}
	}
	digest := sha256.Sum256(q)
	for _, a := range r.Acks {
		if a.RequestDigest != digest || a.ManifestDigest == ([32]byte{}) {
			return ErrAcknowledgment
		}
	}
	if r.Acks[0].ManifestDigest != r.Acks[1].ManifestDigest {
		return ErrAcknowledgment
	}
	if r.Sequence < p.MinimumSequence {
		return ErrStale
	}
	return nil
}
func putString(b *bytes.Buffer, s string) { b.WriteByte(byte(len(s))); b.WriteString(s) }
func Encode(r Record, p Policy) ([]byte, error) {
	if err := valid(r, p); err != nil {
		return nil, err
	}
	return encodeRecord(r)
}

// encodeRecord writes the record exactly as its acknowledgments name it.
func encodeRecord(r Record) ([]byte, error) {
	q, err := subjectBytes(r)
	if err != nil {
		return nil, ErrInvalid
	}
	var b bytes.Buffer
	b.WriteString(domain)
	switch {
	case r.PolicyDigest != ([32]byte{}):
		if r.Epoch == 0 {
			return nil, ErrInvalid
		}
		b.WriteByte(policyVersion)
	case r.Epoch == 0:
		b.WriteByte(version)
	default:
		b.WriteByte(epochVersion)
	}
	for _, v := range []uint64{r.Sequence, r.Round, r.Height} {
		_ = binary.Write(&b, binary.BigEndian, v)
	}
	if r.Epoch != 0 {
		_ = binary.Write(&b, binary.BigEndian, r.Epoch)
	}
	if r.PolicyDigest != ([32]byte{}) {
		b.Write(r.PolicyDigest[:])
	}
	b.Write(r.StateRoot[:])
	_ = binary.Write(&b, binary.BigEndian, uint32(len(q)))
	b.Write(q)
	for _, a := range r.Acks {
		putString(&b, a.Replica)
		b.Write(a.RequestDigest[:])
		b.Write(a.ManifestDigest[:])
	}
	sum := sha256.Sum256(b.Bytes())
	b.Write(sum[:])
	if b.Len() > MaxBytes {
		return nil, ErrInvalid
	}
	return b.Bytes(), nil
}
func Decode(raw []byte, p Policy) (Record, error) { return decode(raw, p, false) }

// DecodeMigrating decodes a persisted record under a policy whose replicas may
// differ from the ones that acknowledged it. A same-size replacement drops each
// acknowledgment whose replica is outside the policy (clearing its name, keeping
// the position and digests) and records the retired name. A record already
// naming the policy's replicas in order decodes exactly as Decode. A reordering,
// a duplicate or an invalid policy pair is refused with ErrContext.
func DecodeMigrating(raw []byte, p Policy) (Record, error) { return decode(raw, p, true) }

func migrateAcks(r Record, p Policy) (Record, error) {
	if r.Acks[0].Replica == r.Acks[1].Replica {
		return Record{}, ErrContext
	}
	slot := func(name string) int {
		for j, replica := range p.Replicas {
			if name == replica {
				return j
			}
		}
		return -1
	}
	s0, s1 := slot(r.Acks[0].Replica), slot(r.Acks[1].Replica)
	switch {
	case s0 >= 0 && s1 >= 0:
		// Nothing is replaced. validRecord refuses the same two replicas in
		// another order, exactly as the strict decoder does.
		return r, nil
	case s0 < 0 && s1 < 0:
		r.Retired = [2]string{r.Acks[0].Replica, r.Acks[1].Replica}
		r.Acks[0].Replica, r.Acks[1].Replica = "", ""
		return r, nil
	}
	// Exactly one replica remains configured: it keeps its acknowledgment in
	// the slot the policy now names it by, and the other acknowledgment is dropped.
	kept, gone := 0, 1
	if s1 >= 0 {
		kept, gone = 1, 0
	}
	out := r
	out.Acks[slot(r.Acks[kept].Replica)] = r.Acks[kept]
	dropped := slot(r.Acks[kept].Replica) ^ 1
	out.Acks[dropped] = r.Acks[gone]
	out.Retired = [2]string{}
	out.Retired[dropped] = r.Acks[gone].Replica
	out.Acks[dropped].Replica = ""
	return out, nil
}

// DecodeUnchecked parses a persisted record and checks its checksum and
// canonical encoding, without any policy: it is for reading the acknowledger
// names of durable evidence (the policy lineage), never for accepting it.
func DecodeUnchecked(raw []byte) (Record, error) {
	return parse(raw)
}

func decode(raw []byte, p Policy, migrate bool) (Record, error) {
	out, err := parse(raw)
	if err != nil {
		return Record{}, err
	}
	if migrate {
		if len(p.Eligible) == 0 {
			if out, err = migrateAcks(out, p); err != nil {
				return Record{}, err
			}
		} else {
			out.Historical = acksValid(out, p, false) != nil
		}
		err = validHistorical(out, p)
	} else {
		err = valid(out, p)
	}
	if err != nil {
		return Record{}, err
	}
	return out, nil
}

// parse decodes the record's fields, checksum and canonical encoding.
func parse(raw []byte) (Record, error) {
	var out Record
	if len(raw) > MaxBytes || len(raw) < len(domain)+1+24+32+4+2*(1+64)+32 {
		return out, ErrInvalid
	}
	if !bytes.Equal(raw[:len(domain)], []byte(domain)) {
		return out, ErrInvalid
	}
	if raw[len(domain)] != version && raw[len(domain)] != epochVersion && raw[len(domain)] != policyVersion {
		return out, ErrVersion
	}
	payload := raw[:len(raw)-32]
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], raw[len(raw)-32:]) {
		return out, ErrInvalid
	}
	r := bytes.NewReader(payload[len(domain)+1:])
	for _, v := range []*uint64{&out.Sequence, &out.Round, &out.Height} {
		if binary.Read(r, binary.BigEndian, v) != nil {
			return Record{}, ErrInvalid
		}
	}
	if raw[len(domain)] == epochVersion || raw[len(domain)] == policyVersion {
		if binary.Read(r, binary.BigEndian, &out.Epoch) != nil || out.Epoch == 0 {
			return Record{}, ErrInvalid
		}
	}
	if raw[len(domain)] == policyVersion {
		if _, err := io.ReadFull(r, out.PolicyDigest[:]); err != nil || out.PolicyDigest == ([32]byte{}) {
			return Record{}, ErrInvalid
		}
	}
	if _, err := io.ReadFull(r, out.StateRoot[:]); err != nil {
		return Record{}, ErrInvalid
	}
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n > archive.MaxRequestBytes || uint64(n) > uint64(r.Len()) {
		return Record{}, ErrInvalid
	}
	qb := make([]byte, n)
	if _, err := io.ReadFull(r, qb); err != nil {
		return Record{}, ErrInvalid
	}
	var err error
	out.Subject, err = archive.DecodeRequest(qb)
	if err != nil {
		return Record{}, ErrInvalid
	}
	for i := range out.Acks {
		length, er := r.ReadByte()
		if er != nil || length == 0 || length > 64 || int(length)+64 > r.Len() {
			return Record{}, ErrInvalid
		}
		name := make([]byte, length)
		_, _ = io.ReadFull(r, name)
		if bytes.IndexByte(name, 0) >= 0 {
			return Record{}, ErrInvalid
		}
		out.Acks[i].Replica = string(name)
		_, _ = io.ReadFull(r, out.Acks[i].RequestDigest[:])
		_, _ = io.ReadFull(r, out.Acks[i].ManifestDigest[:])
	}
	remaining := r.Len()
	if remaining != 0 {
		return Record{}, ErrInvalid
	}
	again, err := encodeRecord(out)
	if err != nil || !bytes.Equal(payload[len(domain)+1:len(payload)-remaining], again[len(domain)+1:len(again)-32]) {
		return Record{}, ErrInvalid
	}
	return out, nil
}

type Obligation struct {
	Epoch                                                 uint64
	Round                                                 uint64
	UnresolvedBody, PendingAuthorization, NonEquivocation bool
}

func epochOf(r Record, p Policy) uint64 {
	if r.Epoch != 0 {
		return r.Epoch
	}
	return p.Context.RootEpoch
}
func laterEpochRound(epoch, round, oldEpoch, oldRound uint64) bool {
	return epoch > oldEpoch || epoch == oldEpoch && round > oldRound
}

type Plan struct {
	Next         Record
	PruneThrough uint64
}

// PlanAdvance only returns a deletion boundary. The journal owner must perform
// any later transition atomically with its own certified progress state.
func PlanAdvance(current *Record, next Record, p Policy, covered []Coverage, obligations []Obligation) (Plan, error) {
	if err := valid(next, p); err != nil {
		return Plan{}, err
	}
	if current != nil {
		if err := validHistorical(*current, p); err != nil {
			return Plan{}, err
		}
		if next.Sequence <= current.Sequence || !laterEpochRound(epochOf(next, p), next.Round, epochOf(*current, p), current.Round) || next.Height <= current.Height {
			return Plan{}, ErrStale
		}
	}
	if p.Binding == nil || p.Availability == nil || len(covered) == 0 {
		return Plan{}, ErrAcknowledgment
	}
	previous := Record{}
	if current != nil {
		previous = *current
	}
	for _, item := range covered {
		r := item.Anchor
		if err := valid(r, p); err != nil {
			return Plan{}, err
		}
		if r.Height != previous.Height+1 || !laterEpochRound(epochOf(r, p), r.Round, epochOf(previous, p), previous.Round) || r.Sequence <= previous.Sequence {
			return Plan{}, ErrAcknowledgment
		}
		digest, err := archive.ManifestDigest(r.Subject, item.Material)
		if err != nil || digest != r.Acks[0].ManifestDigest || digest != r.Acks[1].ManifestDigest {
			return Plan{}, ErrAcknowledgment
		}
		if p.Binding.VerifyCertified(r, item.Material) != nil {
			return Plan{}, ErrInvalid
		}
		for _, ack := range r.Acks {
			if p.Availability.VerifyAvailable(ack.Replica, r.Subject, digest) != nil {
				return Plan{}, ErrAcknowledgment
			}
		}
		previous = r
	}
	if len(covered) > 0 && !reflect.DeepEqual(previous, next) {
		return Plan{}, ErrAcknowledgment
	}
	for _, o := range obligations {
		if !laterEpochRound(epochOf(Record{Epoch: o.Epoch}, p), o.Round, epochOf(next, p), next.Round) && (o.UnresolvedBody || o.PendingAuthorization || o.NonEquivocation) {
			return Plan{}, ErrObligation
		}
	}
	return Plan{Next: next, PruneThrough: next.Round}, nil
}

// PlanAdvanceFromRestore begins ordinary two-replica pruning after an
// independently replayed archive checkpoint. The restored base makes no
// replica-availability claim; every newly covered block does.
func PlanAdvanceFromRestore(baseHeight, baseRound uint64, next Record, p Policy, covered []Coverage, obligations []Obligation) (Plan, error) {
	return PlanAdvanceFromRestoreEpoch(baseHeight, p.Context.RootEpoch, baseRound, next, p, covered, obligations)
}

func PlanAdvanceFromRestoreEpoch(baseHeight, baseEpoch, baseRound uint64, next Record, p Policy, covered []Coverage, obligations []Obligation) (Plan, error) {
	if baseHeight == 0 || baseRound == 0 || len(covered) == 0 || p.Binding == nil || p.Availability == nil {
		return Plan{}, ErrAcknowledgment
	}
	previousHeight, previousEpoch, previousRound, previousSequence := baseHeight, baseEpoch, baseRound, uint64(0)
	for _, item := range covered {
		r := item.Anchor
		if err := valid(r, p); err != nil {
			return Plan{}, err
		}
		if r.Height != previousHeight+1 || !laterEpochRound(epochOf(r, p), r.Round, previousEpoch, previousRound) || r.Sequence <= previousSequence {
			return Plan{}, ErrAcknowledgment
		}
		digest, err := archive.ManifestDigest(r.Subject, item.Material)
		if err != nil || digest != r.Acks[0].ManifestDigest || digest != r.Acks[1].ManifestDigest || p.Binding.VerifyCertified(r, item.Material) != nil {
			return Plan{}, ErrAcknowledgment
		}
		for _, ack := range r.Acks {
			if p.Availability.VerifyAvailable(ack.Replica, r.Subject, digest) != nil {
				return Plan{}, ErrAcknowledgment
			}
		}
		previousHeight, previousEpoch, previousRound, previousSequence = r.Height, epochOf(r, p), r.Round, r.Sequence
	}
	if !reflect.DeepEqual(covered[len(covered)-1].Anchor, next) {
		return Plan{}, ErrAcknowledgment
	}
	for _, o := range obligations {
		if !laterEpochRound(epochOf(Record{Epoch: o.Epoch}, p), o.Round, epochOf(next, p), next.Round) && (o.UnresolvedBody || o.PendingAuthorization || o.NonEquivocation) {
			return Plan{}, ErrObligation
		}
	}
	return Plan{Next: next, PruneThrough: next.Round}, nil
}

// CheckRecovery authenticates the locally durable anchor and prune floor.
// Replica read-back is required when planning an advance, not to restart.
func CheckRecovery(durable Record, journalPrunedThrough uint64, p Policy, anchor Coverage) error {
	return CheckRecoveryEpoch(durable, p.Context.RootEpoch, journalPrunedThrough, p, anchor)
}

func CheckRecoveryEpoch(durable Record, floorEpoch, floorRound uint64, p Policy, anchor Coverage) error {
	if epochOf(durable, p) < floorEpoch || epochOf(durable, p) == floorEpoch && durable.Round < floorRound {
		return ErrStale
	}
	if err := valid(durable, p); err != nil {
		return err
	}
	if epochOf(anchor.Anchor, p) != epochOf(durable, p) || anchor.Anchor.Round != durable.Round || anchor.Anchor.Subject.BlockHash != durable.Subject.BlockHash || p.Binding == nil || p.Availability == nil {
		return ErrInvalid
	}
	digest, err := archive.ManifestDigest(durable.Subject, anchor.Material)
	if err != nil || digest != durable.Acks[0].ManifestDigest || digest != durable.Acks[1].ManifestDigest || p.Binding.VerifyCertified(durable, anchor.Material) != nil {
		return ErrInvalid
	}
	return nil
}

type Store struct {
	dir   string
	mu    sync.Mutex
	Fault func(string) error
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}
func (s *Store) at(step string) error {
	if s.Fault != nil {
		return s.Fault(step)
	}
	return nil
}
func (s *Store) Load(p Policy) (Record, error) {
	path := filepath.Join(s.dir, "frontier")
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, ErrUnavailable
	}
	if err != nil {
		return Record{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > MaxBytes {
		return Record{}, ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil || len(raw) > MaxBytes {
		return Record{}, ErrInvalid
	}
	return Decode(raw, p)
}

// Save uses one same-directory rename. A fault after rename can report failure
// even though the new record is visible; callers must reload before retrying.
func (s *Store) Save(next Record, p Policy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := Encode(next, p)
	if err != nil {
		return err
	}
	return s.saveEncoded(next, p, raw)
}

// saveEncoded is split out so an unloadable encoder result can be fault-tested
// before it reaches the atomic replacement path. Caller holds s.mu.
func (s *Store) saveEncoded(next Record, p Policy, raw []byte) error {
	if _, err := Decode(raw, p); err != nil {
		return err
	}
	old, e := s.Load(p)
	if e == nil {
		if next.Sequence <= old.Sequence || !laterEpochRound(epochOf(next, p), next.Round, epochOf(old, p), old.Round) || next.Height <= old.Height {
			return ErrStale
		}
	} else if !errors.Is(e, ErrUnavailable) {
		return e
	}
	f, err := os.CreateTemp(s.dir, ".frontier-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = s.at("after-create"); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err = s.at("after-write"); err != nil {
		f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err = s.at("after-file-sync"); err != nil {
		f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = s.at("after-close"); err != nil {
		return err
	}
	if err = os.Rename(tmp, filepath.Join(s.dir, "frontier")); err != nil {
		return err
	}
	if err = s.at("after-rename"); err != nil {
		return err
	}
	d, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	err = d.Sync()
	d.Close()
	if err != nil {
		return err
	}
	return s.at("after-dir-sync")
}
