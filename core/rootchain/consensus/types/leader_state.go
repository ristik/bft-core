package types

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	"github.com/unicitynetwork/bft-go-base/types"
)

// LeaderStateDomain separates the digest of the leader-state leaf from every other value of the unicity tree.
const LeaderStateDomain = "unicity/root-leader-state/v1"
const QualityLeaderStateDomain = "unicity/root-leader-state/v2"

var (
	// ErrHistoryUnavailable is the committed state not covering a cutoff yet: nobody has to have the history, so it is neither an empty
	// history nor a reason for state recovery (#886 B2). The node has no leader for the round and times it out (B1).
	ErrHistoryUnavailable = errors.New("leader history is not committed yet")
	// ErrHistoryRefused is a cutoff below the retained coverage: an obsolete lookup, refused rather than answered differently.
	ErrHistoryRefused = errors.New("leader history below the retained coverage")
	// ErrLeaderState is a leader-state leaf that breaks the transition rule's invariants.
	ErrLeaderState = errors.New("invalid leader state")
)

// LeaderRecord is one committed carrier's participation sample: the block's round and the voters of the QC it carries, as a bitmap over
// the committee's canonical order. Voters is empty for a block with no ordinary QC to sample: the epoch's coverage floor and its first
// ordinary block.
type LeaderRecord struct {
	_      struct{} `cbor:",toarray"`
	Round  uint64
	Voters []byte
	// Collector is the carrier author's one-based position in the same order.
	// Zero means the carrier has no sample or follows a gap.
	Collector uint64
}

// LeaderState is the bounded ring of the authenticated leader-state leaf (#886 S1). Execution derives it, the state root binds it, and
// every root reads the committed head's ring, so compatible committed heads answer the same for every covered cutoff.
type LeaderState struct {
	_       struct{} `cbor:",toarray"`
	Genesis []byte
	Epoch   uint64
	Start   uint64 // A, the epoch's first ordinary round
	Lag     uint64 // D, the current selector's history lag
	Members uint64 // n, the committee's size; a bitmap has exactly this many meaningful bits
	Records []LeaderRecord
	// Service is the inline canonical measurement state. Its assignment and
	// epoch context are verified by storage before using a restored block.
	Service types.RawCBOR
}

func (s LeaderState) MarshalCBOR() ([]byte, error) {
	fields := []any{s.Genesis, s.Epoch, s.Start, s.Lag, s.Members, s.Records}
	if s.Service != nil {
		fields = append(fields, s.Service)
	}
	return types.Cbor.Marshal(fields)
}

func (s *LeaderState) UnmarshalCBOR(raw []byte) error {
	if len(raw) != 0 && raw[0] == 0x87 && len(raw) > quality.MaxServiceBytes+2048 {
		return ErrLeaderState
	}
	var fields []types.RawCBOR
	if err := types.Cbor.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if len(fields) != 6 && len(fields) != 7 {
		return ErrLeaderState
	}
	var decoded LeaderState
	for i, dest := range []any{&decoded.Genesis, &decoded.Epoch, &decoded.Start,
		&decoded.Lag, &decoded.Members, &decoded.Records} {
		if err := types.Cbor.Unmarshal(fields[i], dest); err != nil {
			return err
		}
	}
	if len(fields) == 7 {
		decoded.Service = bytes.Clone(fields[6])
		if err := decoded.Valid(); err != nil {
			return err
		}
		canonical, err := decoded.MarshalCBOR()
		if err != nil {
			return err
		}
		if !bytes.Equal(raw, canonical) {
			return ErrLeaderState
		}
	}
	*s = decoded
	return nil
}

// LeaderLag is D = 4n+4, checked. It must exceed the recovery run, which holds for every n >= 1.
func LeaderLag(members uint64) (uint64, error) {
	if members == 0 || members > (math.MaxUint64-7)/4 {
		return 0, fmt.Errorf("%w: %d members", ErrLeaderState, members)
	}
	return 4*members + 4, nil
}

// NewLeaderState is the ring of the epoch's first ordinary block, whose round is first: the floor at the anchor slot and the block's own
// record, neither with a sample. Rounds timed out between them leave no record, so identical genesis after different old suffixes and
// different first-child rounds still gives one bootstrap.
func NewLeaderState(genesis []byte, epoch, start, members, first uint64) (*LeaderState, error) {
	lag, err := LeaderLag(members)
	if err != nil {
		return nil, err
	}
	if len(genesis) != sha256.Size || start == 0 || first < start {
		return nil, fmt.Errorf("%w: genesis of %d bytes, start %d, first block %d", ErrLeaderState, len(genesis), start, first)
	}
	return &LeaderState{Genesis: bytes.Clone(genesis), Epoch: epoch, Start: start, Lag: lag, Members: members,
		Records: []LeaderRecord{{Round: start - 1}, {Round: first}}}, nil
}

// Clone is an independent copy: a child's ring never shares records with its parent's, which forks and the frozen suffix read.
func (s *LeaderState) Clone() *LeaderState {
	if s == nil {
		return nil
	}
	c := *s
	c.Genesis = bytes.Clone(s.Genesis)
	c.Service = bytes.Clone(s.Service)
	c.Records = make([]LeaderRecord, len(s.Records))
	for i, r := range s.Records {
		c.Records[i] = r
		c.Records[i].Voters = bytes.Clone(r.Voters)
	}
	return &c
}

// LeaderHistory is the read-only history of one executed branch, oldest first.
type LeaderHistory []LeaderRecord

// History returns no records across an epoch boundary. An installed anchor
// still authenticates the outgoing committee's state until its first child.
func (s *LeaderState) History(epoch uint64) LeaderHistory {
	if s == nil || s.Epoch != epoch {
		return nil
	}
	return s.Records
}

// LastCommit finds the latest commit shown by this parent when certified.
// A gap leaves the previous commit in effect. Older commits outside the
// retained list cannot be within eight rounds of the next proposal.
func (h LeaderHistory) LastCommit() (uint64, bool) {
	for i := len(h) - 1; i > 0; i-- {
		if h[i].Round-h[i-1].Round == 1 {
			return h[i-1].Round, true
		}
	}
	return 0, false
}

// At most seven carriers can follow the next proposal's round-8 cutoff.
// The two empty bootstrap records count toward the same limit.
func (s *LeaderState) recordLimit() uint64 {
	return 4*max(8, s.Members) + 7
}

// Next appends a carried QC. Only the author of a consecutive carrier
// identifies the collector. The frozen suffix keeps its closing block's ring.
func (s *LeaderState) Next(round uint64, voters []byte, author uint64) (*LeaderState, error) {
	if err := s.Valid(); err != nil {
		return nil, err
	}
	last := s.Records[len(s.Records)-1].Round
	if round <= last || voters == nil {
		return nil, fmt.Errorf("%w: invalid sample at round %d after %d", ErrLeaderState, round, last)
	}
	if err := checkLeaderBitmap(voters, s.Members); err != nil {
		return nil, err
	}
	record := LeaderRecord{Round: round, Voters: bytes.Clone(voters)}
	if round-last == 1 {
		if author == 0 || author > s.Members {
			return nil, fmt.Errorf("%w: collector %d outside committee", ErrLeaderState, author)
		}
		record.Collector = author
	}
	next := s.Clone()
	if uint64(len(next.Records)) == s.recordLimit() {
		next.Records = slices.Delete(next.Records, 0, 1)
	}
	next.Records = append(next.Records, record)
	return next, nil
}

// Valid checks the bounded history and canonical committee positions. The
// earliest retained record can have a collector even after its parent ages out.
func (s *LeaderState) Valid() error {
	if s == nil || len(s.Genesis) != sha256.Size || s.Start == 0 || len(s.Records) == 0 {
		return ErrLeaderState
	}
	if s.Service != nil && (len(s.Service) == 0 || len(s.Service) > quality.MaxServiceBytes || s.Service[0] != 0x86) {
		return ErrLeaderState
	}
	lag, err := LeaderLag(s.Members)
	if err != nil || lag != s.Lag {
		return fmt.Errorf("%w: lag %d of %d members", ErrLeaderState, s.Lag, s.Members)
	}
	if uint64(len(s.Records)) > s.recordLimit() {
		return fmt.Errorf("%w: %d records, limit %d", ErrLeaderState, len(s.Records), s.recordLimit())
	}
	for i, r := range s.Records {
		if i > 0 && r.Round <= s.Records[i-1].Round {
			return fmt.Errorf("%w: rounds not increasing at %d", ErrLeaderState, r.Round)
		}
		if r.Collector > s.Members || (r.Voters == nil && r.Collector != 0) {
			return fmt.Errorf("%w: invalid collector at %d", ErrLeaderState, r.Round)
		}
		if i > 0 && r.Voters != nil && (r.Collector != 0) != (r.Round-s.Records[i-1].Round == 1) {
			return fmt.Errorf("%w: collector inconsistent with gap at %d", ErrLeaderState, r.Round)
		}
		if err := checkLeaderBitmap(r.Voters, s.Members); err != nil {
			return err
		}
	}
	return nil
}

func checkLeaderBitmap(voters []byte, members uint64) error {
	if voters == nil {
		return nil // no sample: nil is its one encoding, an empty bitmap would give the same record another digest
	}
	if uint64(len(voters)) != (members+7)/8 {
		return fmt.Errorf("%w: bitmap of %d bytes for %d members", ErrLeaderState, len(voters), members)
	}
	if extra := members % 8; extra != 0 && voters[len(voters)-1]>>extra != 0 {
		return fmt.Errorf("%w: bitmap bits above the committee", ErrLeaderState)
	}
	return nil
}

// SelectionRecords keeps today's selector and recovery timer on their
// existing window: the newest record at or below head-D and all newer ones.
// The history bound always covers these at most D+1 records.
func (s *LeaderState) SelectionRecords() []LeaderRecord {
	for i := len(s.Records) - 1; i > 0; i-- {
		if s.Records[len(s.Records)-1].Round-s.Records[i].Round >= s.Lag {
			return s.Records[i:]
		}
	}
	return s.Records
}

// Select returns the voters of the newest sample at or before cutoff in this ring, read as the committed head at head: nil voters with no
// error is a covered prefix with no sample (the full committee). A ring of a sealed epoch (sealed: the closing block's control state is
// terminal, so no further sample can exist) answers every cutoff at or above its last record from that record; an unsealed one answers
// only up to its head, ErrHistoryUnavailable above it. Below the floor it is ErrHistoryRefused.
func (s *LeaderState) Select(cutoff, head uint64, sealed bool) ([]byte, error) {
	if err := s.Valid(); err != nil {
		return nil, err
	}
	if last := s.Records[len(s.Records)-1].Round; !sealed && last != head {
		return nil, fmt.Errorf("%w: last record %d, unsealed committed head %d", ErrLeaderState, last, head)
	}
	if !sealed && cutoff > head {
		return nil, fmt.Errorf("%w: cutoff %d, committed head %d", ErrHistoryUnavailable, cutoff, head)
	}
	records := s.SelectionRecords()
	if cutoff < records[0].Round {
		return nil, fmt.Errorf("%w: cutoff %d, floor %d", ErrHistoryRefused, cutoff, records[0].Round)
	}
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].Round <= cutoff && len(records[i].Voters) != 0 {
			return records[i].Voters, nil
		}
	}
	return nil, nil
}

// Digest is the leaf's value in the unicity tree.
func (s *LeaderState) Digest() ([]byte, error) {
	if err := s.Valid(); err != nil {
		return nil, err
	}
	domain := LeaderStateDomain
	if s.Service != nil {
		domain = QualityLeaderStateDomain
	}
	data, err := types.Cbor.Marshal([]any{domain, s})
	if err != nil {
		return nil, fmt.Errorf("encoding the leader state: %w", err)
	}
	sum := sha256.Sum256(data)
	return sum[:], nil
}

// LeaderBitmap maps a verified QC's signers to a bitmap over the committee, which must be in canonical order. A signer outside the committee
// cannot pass QC verification, so it is refused rather than dropped, and an empty signer set is not a sample.
func LeaderBitmap(committee []string, signers []string) ([]byte, error) {
	if !slices.IsSorted(committee) {
		return nil, fmt.Errorf("%w: the committee is not in canonical order", ErrLeaderState)
	}
	if len(signers) == 0 {
		return nil, fmt.Errorf("%w: a QC with no signers", ErrLeaderState)
	}
	bitmap := make([]byte, (len(committee)+7)/8)
	for _, signer := range signers {
		i, found := slices.BinarySearch(committee, signer)
		if !found {
			return nil, fmt.Errorf("%w: signer %q is not a member", ErrLeaderState, signer)
		}
		bitmap[i/8] |= 1 << (i % 8)
	}
	return bitmap, nil
}
