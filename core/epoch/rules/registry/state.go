// Package registry defines the committed root registry state.
package registry

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	epochrules "github.com/unicitynetwork/bft-core/core/epoch/rules"
	backoff "github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	rulesupport "github.com/unicitynetwork/bft-core/core/epoch/rules/support"
	possession "github.com/unicitynetwork/bft-core/core/handoff/possession"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// RootState is the root's VR-mode control state, committed in the control-state digest: the handoff backoff of the coupled EVM shard
// (design section 5.5), the committed UC time of the block that opened the bound intent's latest view (the replay floor's openTime), and
// the rule-support table (section 7.3). Only committed root blocks change it.
type RootState struct {
	Backoff backoff.HandoffBackoff
	// OpenUCTime is openTime(Backoff.LastView) while an intent is bound; zero otherwise (view 0 opens at the intent's anchor block,
	// whose time the executor supplies).
	OpenUCTime uint64
	Support    rulesupport.SupportTable
	// Acknowledged is the root's acknowledged result (design section 5.2 item 2): GENESIS_RESULT at genesis, then the result of every
	// projected Boundary, primary or recovered (a recovery reproduces J's authorization, so its result is J's).
	Acknowledged vrword.Word
	// PrepareUCTime is the committed UC time of the block that ordered the stored attempt's Prepare, which the activation time gate reads
	// at the Freeze (section 7.1); zero until a Prepare of the attempt is committed, and reset with the attempt.
	PrepareUCTime uint64
	// Staged is the primary a committed Freeze admitted, until its Boundary: the successor body the commit and the acknowledgement name it
	// by, its result and the Boundary's rejectedBitmap (bit i: RegistryChanges entry i is not Accepted, design section 4.1). StagedBody is
	// zero when none is staged.
	StagedBody   [32]byte
	StagedResult vrword.Word
	StagedBitmap uint16
	// StagedSupport are the staged primary's own readiness commitments (by J's exact bindings), which enter the support table at its
	// primary Boundary (MaterializeJ); a recovered Boundary drops them.
	StagedSupport rulesupport.SupportTable
	// StagedKSupport is K's own support that the staged primary's Freeze verified (its fresh commitments and K readiness, by K's exact
	// bindings): a recovered Boundary keeps K installed and promotes it into the table (design section 7.3); a primary one drops it.
	StagedKSupport rulesupport.SupportTable
	// AttemptOpenRound and AttemptOpenUCTime are the round and committed UC time of the block whose end opened the stored attempt identity
	// (the Open step, design section 5.5.2): the intent's attemptOpenRound, of which its anchor is max(source.certRootRound,
	// attemptOpenRound), and openTime(0) when the anchor is that block (VT-05b). Zero for the genesis attempt, which no block opened.
	AttemptOpenRound  uint64
	AttemptOpenUCTime uint64
	// Schedule is the root's committed activation schedule (design section 7.1, VT-07a): every Accepted ScheduleActivation of a handoff
	// that committed, in change order, with the latch of the root history applied (an entry whose E <= an installed epoch is Latched at
	// that commit, permanently). It is the fold's, the cutoff's and the support gates' schedule, and what the fences and the warnings
	// read; VR's own activations[] follows at the Boundary and is what ureth reads. Bounded by MAX_ACTIVATIONS.
	Schedule []epochrules.Activation
	// StagedSchedule are the entries the staged primary's Accepted schedule changes append when its H commits (cleared with the staging:
	// an Abort before H drops them).
	StagedSchedule []epochrules.Activation
	// Request is the committed handoff-PoP request of the current intent (#1319, control op 6), nil when none is held: a newer intent's
	// request replaces it, a RejectResult consumes it, and the block end drops it once the backoff's epoch is another. It is encoded only
	// while held (version 3), so a state without one keeps its version 2 encoding and digest.
	Request *possession.PoPRequest
	// Timing is the timing record in force, nil while the network runs with the values of its genesis configuration. PrecedingTiming is the one
	// before it, nil until a first change is acknowledged. StagedTiming is the record the staged primary carries: its primary Boundary puts it in
	// force, a recovered one drops it. A state in which these and PrepareSeconds are empty keeps its version 2 or 3 encoding.
	Timing, PrecedingTiming, StagedTiming *certification.Pace
	// PrepareSeconds is the window in certified seconds that the stored attempt's Prepare was ordered with (the control state holds its rounds). It is
	// zero on a network without a timing record, where the window cannot change. It is reset with PrepareUCTime.
	PrepareSeconds uint64
	// Stakes are the minimum bond and the voting limit in force, nil while those of the genesis hold. StagedStakes are those the staged primary
	// carries: they come into force at its Boundary, also at a recovered one. A state without both keeps its earlier encoding.
	Stakes, StagedStakes *Stakes
}

type activationWire struct {
	_               struct{} `cbor:",toarray"`
	RuleID          hex.Bytes
	ReleaseDigest   hex.Bytes
	RootEpoch       uint64
	NotBeforeUcTime uint64
	State           uint64
	ChangeID        uint64
}

func encodeActivations(as []epochrules.Activation) []activationWire {
	out := make([]activationWire, len(as))
	for i, a := range as {
		out[i] = activationWire{RuleID: a.RuleID[:], ReleaseDigest: a.ReleaseDigest[:], RootEpoch: a.RootEpoch, NotBeforeUcTime: a.NotBeforeUcTime,
			State: uint64(a.State), ChangeID: a.ChangeID}
	}
	return out
}

// MaxGenesisActivations bounds the entries a genesis commits into the root schedule (change id 0, a leading run). They are outside
// the governance capacity: VR's registry, which holds no genesis entry, admits MAX_ACTIVATIONS governance schedules (recorded plus
// pending), so the root holds exactly as many governance entries besides its genesis ones. Counting a genesis entry against the
// governance bound would let VR record a last schedule that every root drops at H (astra review of bft-core#1398, P1).
const MaxGenesisActivations = epochrules.MaxGenesisActivations

// GenesisActivations is the length of the leading run of genesis entries (change id 0); every later entry is a governance one.
func GenesisActivations(as []epochrules.Activation) int { return epochrules.GenesisActivations(as) }

func decodeActivations(ws []activationWire) ([]epochrules.Activation, error) {
	if len(ws) > epochrules.MaxActivations+epochrules.MaxGenesisActivations {
		return nil, fmt.Errorf("%w: %d activations", ErrRootState, len(ws))
	}
	var out []epochrules.Activation
	for _, w := range ws {
		if len(w.RuleID) != 32 || len(w.ReleaseDigest) != 32 || w.State < uint64(epochrules.ActActive) || w.State > uint64(epochrules.ActLatched) {
			return nil, fmt.Errorf("%w: activation entry", ErrRootState)
		}
		out = append(out, epochrules.Activation{RuleID: vrword.Word(w.RuleID), ReleaseDigest: vrword.Word(w.ReleaseDigest), RootEpoch: w.RootEpoch,
			NotBeforeUcTime: w.NotBeforeUcTime, State: uint8(w.State), ChangeID: w.ChangeID})
	}
	if err := epochrules.CheckRootSchedule(out); err != nil {
		return nil, errors.Join(ErrRootState, err)
	}
	return out, nil
}

// CommitSchedule is H's commit into root epoch installed: the staged entries append (a change id already present is skipped, so the
// recovery's second commit of the same result changes nothing), each superseding its rule's earlier effective entry, and every
// effective entry with E <= installed latches permanently. It is the whole root-history schedule transition (design section 7.1).
//
// The governance capacity is VR's: MAX_ACTIVATIONS entries after the genesis run (MaxGenesisActivations), so the bound applies to the
// governance entries alone and the genesis entries stay in front, unchanged.
func (s RootState) CommitSchedule(installed uint64) (RootState, error) {
	genesis := GenesisActivations(s.Schedule)
	sched := append([]epochrules.Activation(nil), s.Schedule...)
	for _, a := range s.StagedSchedule {
		seen := false
		for _, e := range sched {
			if e.ChangeID == a.ChangeID {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		// the bound is the governance entries' (AppendSchedule's own check over them); the supersession spans the whole schedule
		governance, err := epochrules.AppendSchedule(sched[genesis:], a)
		next := append(append([]epochrules.Activation(nil), sched[:genesis]...), governance...)
		for i := range genesis {
			if next[i].RuleID == a.RuleID && next[i].State == epochrules.ActActive {
				next[i].State = epochrules.ActSuperseded
			}
		}
		if errors.Is(err, vrword.ErrOversize) {
			// VR's queue-time check counts recorded plus pending schedules against MAX_ACTIVATIONS (64), so this cannot happen against a
			// correct VR; if it ever does, every root ignores the entry identically rather than halting
			continue
		} else if err != nil {
			return s, errors.Join(ErrRootState, err)
		}
		sched = next
	}
	s.Schedule = epochrules.Latch(sched, installed)
	return s, nil
}

type rootStateWire struct {
	_              struct{} `cbor:",toarray"`
	Domain         string
	Version        uint64
	Backoff        hex.Bytes
	OpenUCTime     uint64
	Support        hex.Bytes
	Acknowledged   hex.Bytes
	PrepareUCTime  uint64
	StagedBody     hex.Bytes
	StagedResult   hex.Bytes
	StagedBitmap   uint64
	StagedSupport  hex.Bytes
	StagedKSupport hex.Bytes
	AttemptOpen    uint64
	AttemptOpenUC  uint64
	Schedule       []activationWire
	StagedSched    []activationWire
}

// rootStateWireV3 is version 2's fields followed by the held PoP request.
type rootStateWireV3 struct {
	_              struct{} `cbor:",toarray"`
	Domain         string
	Version        uint64
	Backoff        hex.Bytes
	OpenUCTime     uint64
	Support        hex.Bytes
	Acknowledged   hex.Bytes
	PrepareUCTime  uint64
	StagedBody     hex.Bytes
	StagedResult   hex.Bytes
	StagedBitmap   uint64
	StagedSupport  hex.Bytes
	StagedKSupport hex.Bytes
	AttemptOpen    uint64
	AttemptOpenUC  uint64
	Schedule       []activationWire
	StagedSched    []activationWire
	Request        possession.PoPRequest
}

// GenesisResultText is the domain of the acknowledged bootstrap result.
const GenesisResultText = "unicity.vr.genesis-result.v1"

// GenesisResult is the acknowledgement before the first published assignment.
var GenesisResult = vrword.Keccak([]byte(GenesisResultText))

const rootStateDomain = "UNICITY_VR_ROOT_STATE"

// GenesisRootState initializes the state at the genesis epoch with the genesis committee size (no open, no settle).
func GenesisRootState(epoch uint64, n uint32) RootState {
	return RootState{Backoff: backoff.GenesisBackoff(epoch, n), Acknowledged: GenesisResult}
}

// rootStateWireV4 is a version 2 or 3 encoding followed by the timing fields. A record is its four values in milliseconds.
type rootStateWireV4 struct {
	_              struct{} `cbor:",toarray"`
	Domain         string
	Version        uint64
	State          hex.Bytes
	Timing         []uint64
	Preceding      []uint64
	Staged         []uint64
	PrepareSeconds uint64
}

func (s RootState) hasTiming() bool {
	return s.Timing != nil || s.PrecedingTiming != nil || s.StagedTiming != nil || s.PrepareSeconds != 0
}

// encodeTiming is the empty array for no record.
func encodeTiming(p *certification.Pace) ([]uint64, error) {
	if p == nil {
		return []uint64{}, nil
	}
	if err := p.Check(); err != nil {
		return nil, errors.Join(ErrRootState, err)
	}
	return p.Millis(), nil
}

func decodeTiming(v []uint64) (*certification.Pace, error) {
	if len(v) == 0 {
		return nil, nil
	}
	if len(v) != 4 {
		return nil, fmt.Errorf("%w: a timing record of %d values", ErrRootState, len(v))
	}
	p, err := certification.PaceOfMillis(v[0], v[1], v[2], v[3])
	if err != nil {
		return nil, errors.Join(ErrRootState, err)
	}
	return &p, nil
}

// rootStateWireV5 is a version 2, 3 or 4 encoding followed by the stake values. Two values are 32 bytes, 16 each, and none are the empty string.
type rootStateWireV5 struct {
	_       struct{} `cbor:",toarray"`
	Domain  string
	Version uint64
	State   hex.Bytes
	Stakes  hex.Bytes
	Staged  hex.Bytes
}

func encodeStakes(s *Stakes) ([]byte, error) {
	if s == nil {
		return []byte{}, nil
	}
	if s.MinBond == nil || s.VotingLimit == nil || s.MinBond.Sign() <= 0 || s.VotingLimit.Cmp(s.MinBond) < 0 || s.VotingLimit.BitLen() > 128 {
		return nil, fmt.Errorf("%w: stake values", ErrRootState)
	}
	b := make([]byte, 32)
	s.MinBond.FillBytes(b[:16])
	s.VotingLimit.FillBytes(b[16:])
	return b, nil
}

func decodeStakes(b []byte) (*Stakes, error) {
	if len(b) == 0 {
		return nil, nil
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("%w: stake values of %d bytes", ErrRootState, len(b))
	}
	return &Stakes{MinBond: new(big.Int).SetBytes(b[:16]), VotingLimit: new(big.Int).SetBytes(b[16:])}, nil
}

// Encode is the canonical encoding the control state carries.
func (s RootState) Encode() ([]byte, error) {
	base, err := s.encodeWithTiming()
	if err != nil || s.Stakes == nil && s.StagedStakes == nil {
		return base, err
	}
	if s.StagedStakes != nil && s.StagedBody == [32]byte{} {
		return nil, fmt.Errorf("%w: staged stake values without a staged primary", ErrRootState)
	}
	current, err1 := encodeStakes(s.Stakes)
	staged, err2 := encodeStakes(s.StagedStakes)
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	return types.Cbor.Marshal(rootStateWireV5{Domain: rootStateDomain, Version: 5, State: base, Stakes: current, Staged: staged})
}

func (s RootState) encodeWithTiming() ([]byte, error) {
	if !s.hasTiming() {
		return s.encodeBase()
	}
	if (s.PrecedingTiming != nil || s.StagedTiming != nil) && s.Timing == nil || s.StagedTiming != nil && s.StagedBody == [32]byte{} ||
		s.PrepareSeconds != 0 && s.PrepareUCTime == 0 {
		return nil, fmt.Errorf("%w: a timing record or window without what it belongs to", ErrRootState)
	}
	base, err := s.encodeBase()
	if err != nil {
		return nil, err
	}
	current, err1 := encodeTiming(s.Timing)
	preceding, err2 := encodeTiming(s.PrecedingTiming)
	staged, err3 := encodeTiming(s.StagedTiming)
	if err := errors.Join(err1, err2, err3); err != nil {
		return nil, err
	}
	return types.Cbor.Marshal(rootStateWireV4{Domain: rootStateDomain, Version: 4, State: base, Timing: current, Preceding: preceding, Staged: staged,
		PrepareSeconds: s.PrepareSeconds})
}

func (s RootState) encodeBase() ([]byte, error) {
	b, err := s.Backoff.Encode()
	if err != nil {
		return nil, err
	}
	t, err := s.Support.Encode()
	if err != nil {
		return nil, err
	}
	if (s.Backoff.LastView == 0) && s.OpenUCTime != 0 {
		return nil, fmt.Errorf("%w: an open time without a committed view", ErrRootState)
	}
	if (s.StagedBody == [32]byte{}) != (s.StagedResult == vrword.Word{}) || (s.StagedBody == [32]byte{} && (s.StagedBitmap != 0 || len(s.StagedSupport.Entries) != 0 || len(s.StagedKSupport.Entries) != 0 || len(s.StagedSchedule) != 0)) {
		return nil, fmt.Errorf("%w: a staged boundary without its body or result", ErrRootState)
	}
	st, err := s.StagedSupport.Encode()
	if err != nil {
		return nil, err
	}
	sk, err := s.StagedKSupport.Encode()
	if err != nil {
		return nil, err
	}
	w := rootStateWire{Domain: rootStateDomain, Version: 2, Backoff: b, OpenUCTime: s.OpenUCTime, Support: t, StagedSupport: st, StagedKSupport: sk,
		Acknowledged: s.Acknowledged[:], PrepareUCTime: s.PrepareUCTime, StagedBody: s.StagedBody[:], StagedResult: s.StagedResult[:],
		StagedBitmap: uint64(s.StagedBitmap), AttemptOpen: s.AttemptOpenRound, AttemptOpenUC: s.AttemptOpenUCTime,
		Schedule: encodeActivations(s.Schedule), StagedSched: encodeActivations(s.StagedSchedule)}
	if s.Request == nil {
		return types.Cbor.Marshal(w)
	}
	if err := s.Request.Check(); err != nil {
		return nil, errors.Join(ErrRootState, err)
	}
	return types.Cbor.Marshal(rootStateWireV3{Domain: w.Domain, Version: 3, Backoff: w.Backoff, OpenUCTime: w.OpenUCTime, Support: w.Support,
		Acknowledged: w.Acknowledged, PrepareUCTime: w.PrepareUCTime, StagedBody: w.StagedBody, StagedResult: w.StagedResult,
		StagedBitmap: w.StagedBitmap, StagedSupport: w.StagedSupport, StagedKSupport: w.StagedKSupport, AttemptOpen: w.AttemptOpen,
		AttemptOpenUC: w.AttemptOpenUC, Schedule: w.Schedule, StagedSched: w.StagedSched, Request: *s.Request})
}

// Digest is SHA-256 of Encode.
func (s RootState) Digest() ([32]byte, error) {
	b, err := s.Encode()
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// ErrRootState reports a VR root state encoding that is malformed or not canonical.
var ErrRootState = errors.New("vradmit: VR root state")

// ErrRootStateV1 is the refusal of a version 1 VR root state (a checkpoint written before the activation schedule joined the committed
// control state, VT-07a). The change is not backward compatible: the control digest and every replay hash differ, so a v1 chain cannot be
// continued by this release. A new generation is required.
var ErrRootStateV1 = fmt.Errorf("%w: a version 1 VR root state: this release adds the committed activation schedule to the control state, which changes its encoding and digest; a new generation is required (a v1 checkpoint cannot be continued)", ErrRootState)

// DecodeRootState accepts exactly the canonical encoding.
func DecodeRootState(raw []byte) (RootState, error) {
	var head []any
	if err := types.Cbor.Unmarshal(raw, &head); err == nil && len(head) >= 2 && head[0] == rootStateDomain {
		if v, ok := head[1].(uint64); ok && v == 1 {
			return RootState{}, ErrRootStateV1
		} else if ok && v == 5 {
			return decodeStakesState(raw)
		}
	}
	return decodeWithTiming(raw)
}

func decodeStakesState(raw []byte) (RootState, error) {
	var w rootStateWireV5
	if err := types.Cbor.Unmarshal(raw, &w); err != nil {
		return RootState{}, fmt.Errorf("%w: encoding", ErrRootState)
	}
	s, err := decodeWithTiming(w.State)
	if err != nil {
		return RootState{}, err
	}
	var err1, err2 error
	s.Stakes, err1 = decodeStakes(w.Stakes)
	s.StagedStakes, err2 = decodeStakes(w.Staged)
	if err := errors.Join(err1, err2); err != nil {
		return RootState{}, err
	}
	again, err := s.Encode()
	if err != nil || !bytes.Equal(again, raw) {
		return RootState{}, fmt.Errorf("%w: not canonical", ErrRootState)
	}
	return s, nil
}

func decodeWithTiming(raw []byte) (RootState, error) {
	var head []any
	if err := types.Cbor.Unmarshal(raw, &head); err == nil && len(head) >= 2 && head[0] == rootStateDomain && head[1] == uint64(4) {
		return decodeTimingState(raw)
	}
	return decodeBase(raw)
}

func decodeTimingState(raw []byte) (RootState, error) {
	var w rootStateWireV4
	if err := types.Cbor.Unmarshal(raw, &w); err != nil {
		return RootState{}, fmt.Errorf("%w: encoding", ErrRootState)
	}
	s, err := decodeBase(w.State)
	if err != nil {
		return RootState{}, err
	}
	var err1, err2, err3 error
	s.Timing, err1 = decodeTiming(w.Timing)
	s.PrecedingTiming, err2 = decodeTiming(w.Preceding)
	s.StagedTiming, err3 = decodeTiming(w.Staged)
	if err := errors.Join(err1, err2, err3); err != nil {
		return RootState{}, err
	}
	s.PrepareSeconds = w.PrepareSeconds
	again, err := s.Encode()
	if err != nil || !bytes.Equal(again, raw) {
		return RootState{}, fmt.Errorf("%w: not canonical", ErrRootState)
	}
	return s, nil
}

func decodeBase(raw []byte) (RootState, error) {
	var w rootStateWire
	var request *possession.PoPRequest
	if err := types.Cbor.Unmarshal(raw, &w); err != nil || w.Domain != rootStateDomain || w.Version != 2 {
		var w3 rootStateWireV3
		if err := types.Cbor.Unmarshal(raw, &w3); err != nil || w3.Domain != rootStateDomain || w3.Version != 3 {
			return RootState{}, fmt.Errorf("%w: encoding", ErrRootState)
		}
		w = rootStateWire{Domain: w3.Domain, Version: w3.Version, Backoff: w3.Backoff, OpenUCTime: w3.OpenUCTime, Support: w3.Support,
			Acknowledged: w3.Acknowledged, PrepareUCTime: w3.PrepareUCTime, StagedBody: w3.StagedBody, StagedResult: w3.StagedResult,
			StagedBitmap: w3.StagedBitmap, StagedSupport: w3.StagedSupport, StagedKSupport: w3.StagedKSupport, AttemptOpen: w3.AttemptOpen,
			AttemptOpenUC: w3.AttemptOpenUC, Schedule: w3.Schedule, StagedSched: w3.StagedSched}
		r := w3.Request
		request = &r
	}
	var bw struct {
		_       struct{} `cbor:",toarray"`
		Domain  string
		Version uint64
		State   backoff.HandoffBackoff
	}
	if err := types.Cbor.Unmarshal(w.Backoff, &bw); err != nil || bw.Domain != backoff.BackoffDomain || bw.Version != 1 {
		return RootState{}, fmt.Errorf("%w: backoff", ErrRootState)
	}
	t, err := rulesupport.DecodeSupportTable(w.Support)
	if err != nil {
		return RootState{}, errors.Join(ErrRootState, err)
	}
	staged, err := rulesupport.DecodeSupportTable(w.StagedSupport)
	if err != nil {
		return RootState{}, errors.Join(ErrRootState, err)
	}
	stagedK, err := rulesupport.DecodeSupportTable(w.StagedKSupport)
	if err != nil {
		return RootState{}, errors.Join(ErrRootState, err)
	}
	if len(w.Acknowledged) != 32 || len(w.StagedBody) != 32 || len(w.StagedResult) != 32 || w.StagedBitmap > 0xFFFF {
		return RootState{}, fmt.Errorf("%w: field widths", ErrRootState)
	}
	sched, err := decodeActivations(w.Schedule)
	if err != nil {
		return RootState{}, err
	}
	stagedSched, err := decodeActivations(w.StagedSched)
	if err != nil {
		return RootState{}, err
	}
	s := RootState{Schedule: sched, StagedSchedule: stagedSched, Backoff: bw.State, OpenUCTime: w.OpenUCTime, Support: t, Acknowledged: vrword.Word(w.Acknowledged), PrepareUCTime: w.PrepareUCTime,
		StagedBody: [32]byte(w.StagedBody), StagedResult: vrword.Word(w.StagedResult), StagedBitmap: uint16(w.StagedBitmap), StagedSupport: staged, StagedKSupport: stagedK,
		AttemptOpenRound: w.AttemptOpen, AttemptOpenUCTime: w.AttemptOpenUC, Request: request}
	again, err := s.Encode()
	if err != nil || !bytes.Equal(again, raw) {
		return RootState{}, fmt.Errorf("%w: not canonical", ErrRootState)
	}
	return s, nil
}

// ViewEnv is what the replay rule of one HandoffView reads from committed history (design section 5.3.2): whether the intent is the
// derivable one with a still-valid source, whether a Prepare is committed for the intent's attempt, the anchor block's UC time
// (openTime(0)), the HandoffView count of the carrying block and its UC time.
type ViewEnv struct {
	IntentDerivable  bool
	PrepareCommitted bool
	AnchorUCTime     uint64
	InBlock          int
	BlockUCTime      uint64
}

// Replay is the vrschema replay input of HandoffView(intent, view) over this state.
func (s RootState) Replay(intent []byte, view uint64, env ViewEnv) backoff.HandoffViewReplay {
	b := s.Backoff
	zero := make([]byte, 32)
	bound := !bytes.Equal(b.Intent, zero)
	agrees := !b.Settled && len(intent) == 32 && !bytes.Equal(intent, zero) &&
		((!bound && view == 1) || (bound && bytes.Equal(b.Intent, intent) && b.LastView != ^uint64(0) && view == b.LastView+1))
	committed, open := uint64(0), env.AnchorUCTime
	if bound && bytes.Equal(b.Intent, intent) {
		committed, open = b.LastView, s.OpenUCTime
	}
	return backoff.HandoffViewReplay{IntentDerivable: env.IntentDerivable && (!bound || bytes.Equal(b.Intent, intent)), CommittedView: committed,
		BackoffAgrees: agrees, PrepareCommitted: env.PrepareCommitted || b.Prepared, OpenUCTime: open, Level: b.Level, N: b.N, InBlock: env.InBlock}
}

// ApplyHandoffView is control op 5 (root-only, no record): the replay rule, then the HV transition, then the new view's open time.
func (s RootState) ApplyHandoffView(intent []byte, view uint64, env ViewEnv) (RootState, error) {
	if err := backoff.VerifyHandoffView(s.Replay(intent, view, env), view, env.BlockUCTime); err != nil {
		return s, err
	}
	b, err := backoff.ApplyBlock(s.Backoff, backoff.Block{Epoch: s.Backoff.Epoch, Events: []backoff.BackoffEvent{{Op: "HV", Intent: intent, View: view}},
		ControlAfter: backoff.ControlState{Kind: backoff.CtlFrozen}}) // ControlAfter undefined: no Open here; the block end opens
	if err != nil {
		return s, err
	}
	s.Backoff, s.OpenUCTime = b, env.BlockUCTime
	return s, nil
}

// ApplyPrepare and ApplyFreeze are the PR and FZ transitions of a committed Prepare or Freeze of the stored attempt (vStar is the
// certificate's view). ucTime is the committed UC time of the block that ordered the Prepare.
func (s RootState) ApplyPrepare(epoch, attempt, ucTime uint64) (RootState, error) {
	n, err := s.event(backoff.BackoffEvent{Op: "PR", Epoch: epoch, Attempt: attempt})
	if err != nil {
		return s, err
	}
	n.PrepareUCTime = ucTime
	return n, nil
}

func (s RootState) ApplyFreeze(epoch, attempt, vStar uint64) (RootState, error) {
	return s.event(backoff.BackoffEvent{Op: "FZ", Epoch: epoch, Attempt: attempt, View: vStar})
}

func (s RootState) event(e backoff.BackoffEvent) (RootState, error) {
	b, err := backoff.ApplyBlock(s.Backoff, backoff.Block{Epoch: s.Backoff.Epoch, Events: []backoff.BackoffEvent{e},
		ControlAfter: backoff.ControlState{Kind: backoff.CtlFrozen}})
	if err != nil {
		return s, err
	}
	s.Backoff = b
	return s, nil
}

// StageTiming records at a Freeze the timing record that the primary carries, or that it carries none. The first record also writes down the
// values in force, inForce, which came from the genesis configuration until then.
func (s RootState) StageTiming(record *certification.Pace, inForce certification.Pace) RootState {
	s.StagedTiming = record
	if record != nil && s.Timing == nil {
		s.Timing = &inForce
	}
	return s
}

// ResolveTiming ends the staging at the Boundary. A primary one puts the staged record in force, for the next block. A recovered one leaves the
// record in force as it is.
func (s RootState) ResolveTiming(recovered bool) RootState {
	if s.StagedTiming != nil && !recovered {
		s.PrecedingTiming, s.Timing = s.Timing, s.StagedTiming
	}
	s.StagedTiming = nil
	return s
}

// StageStakes records at a Freeze the stake values that the primary carries, or that it carries none.
func (s RootState) StageStakes(v *Stakes) RootState {
	s.StagedStakes = v
	return s
}

// ResolveStakes ends the staging at the Boundary, primary or recovered, and puts the staged values in force for the next block.
func (s RootState) ResolveStakes() RootState {
	if s.StagedStakes != nil {
		s.Stakes, s.StagedStakes = s.StagedStakes, nil
	}
	return s
}

// EndBlock is the Open step, once at the end of every committed block after all records and controls: when the attempt identity of the
// control state after the block is defined and differs from the stored one, the stored attempt settles and the state resets to the new
// identity with the current committee size; the open time goes with the intent.
func (s RootState) EndBlock(epoch uint64, m backoff.Moment, after backoff.ControlState, committee uint32) (RootState, error) {
	b, err := backoff.ApplyBlock(s.Backoff, backoff.Block{Epoch: epoch, Round: m.Round, ParentTime: m.ParentTime, WindowSeconds: m.WindowSeconds,
		ControlAfter: after, CommitteeSize: committee})
	if err != nil {
		return s, err
	}
	if b.Epoch != s.Backoff.Epoch || b.Attempt != s.Backoff.Attempt {
		s.OpenUCTime, s.PrepareUCTime, s.PrepareSeconds = 0, 0, 0
	}
	s.Backoff = b
	if s.Request != nil && s.Request.Epoch != b.Epoch {
		s.Request = nil // a request of an epoch that handed off: its predecessor committee no longer has authority
	}
	return s, nil
}

// ApplyPoPRequest is control op 6 (#1319, root-only, no record): the request of the derivable intent, once per intent. The executor has
// checked that the intent is the derivable one and filled the request from it; here only the once rule and the shape are applied.
func (s RootState) ApplyPoPRequest(r possession.PoPRequest) (RootState, error) {
	if err := r.Check(); err != nil {
		return s, err
	}
	if s.Request != nil && bytes.Equal(s.Request.Intent, r.Intent) {
		return s, fmt.Errorf("%w: the intent's PoP request is already committed", possession.ErrPoPMiss)
	}
	r.Predecessor, r.ResultID, r.Intent = bytes.Clone(r.Predecessor), bytes.Clone(r.ResultID), bytes.Clone(r.Intent)
	r.Roster = append([]uint64(nil), r.Roster...)
	s.Request = &r
	return s, nil
}

// EndBlockAt is EndBlock for the block judged at m with committed UC time ucTime: an Open step that changes the attempt identity records
// that block as the attempt's opening.
func (s RootState) EndBlockAt(epoch uint64, m backoff.Moment, ucTime uint64, after backoff.ControlState, committee uint32) (RootState, error) {
	n, err := s.EndBlock(epoch, m, after, committee)
	if err != nil {
		return n, err
	}
	if n.Backoff.Epoch != s.Backoff.Epoch || n.Backoff.Attempt != s.Backoff.Attempt {
		n.AttemptOpenRound, n.AttemptOpenUCTime = m.Round, ucTime
	}
	return n, nil
}

// ControlOf is the backoff's view of a committed root control state (evmroot.ControlState): idle, aborted at k, prepared at k with its
// ordered round and time, or a handoff running past its Freeze (endorsed, committed, frozen), whose next attempt is undefined.
func ControlOf(c *handoffstate.ControlState) backoff.ControlState {
	if c == nil {
		return backoff.ControlState{Kind: backoff.CtlFrozen}
	}
	switch c.Phase {
	case "idle":
		return backoff.ControlState{Kind: backoff.CtlIdle}
	case "aborted":
		return backoff.ControlState{Kind: backoff.CtlAborted, Attempt: c.Attempt}
	case "prepared":
		return backoff.ControlState{Kind: backoff.CtlPrepared, Attempt: c.Attempt, OrderedRound: c.OrderedRound, PrepareFreezeRounds: c.PrepareFreezeRounds,
			OrderedTime: prepareTime(c)}
	}
	return backoff.ControlState{Kind: backoff.CtlFrozen, Attempt: c.Attempt, OrderedRound: c.OrderedRound}
}

// prepareTime is the block time of the Prepare in a prepared control state, zero on a chain without a registry state, which does not record
// it. A registry state that does not decode gives a time that never passes; block execution refuses such a state before it gets here.
func prepareTime(c *handoffstate.ControlState) uint64 {
	if len(c.VR) == 0 {
		return 0
	}
	s, err := DecodeRootState(c.VR)
	if err != nil {
		return ^uint64(0)
	}
	return s.PrepareUCTime
}

// PlannedAttempt is VR-mode planning aligned with the cooldown predicate (design section 5.5.2, "plannedAttempt alignment"): the
// attempt identity, the intent's attemptOpenRound and control validation all read PlannableAttempt, so between a Prepare's lapse
// and the end of its cooldown no next attempt exists. ok is false where it is
// undefined; k = 2^64 - 1 is ErrHandoffApproval. The legacy (pre-VR) planner keeps its lapse rule, which stages the next plan during
// the cooldown.
func PlannedAttempt(c *handoffstate.ControlState, m backoff.Moment) (uint64, bool, error) {
	return backoff.PlannableAttempt(ControlOf(c), m)
}

// AuthenticatedSchedule is the activation schedule a verified checkpoint's control state holds. wantDigest is the control digest a
// verified commit proof (or a verified history entry) commits to: the control state's digest covers its VR bytes, so a control state
// that matches it carries exactly the root's committed schedule at that handoff (design 7.4). A control state without VR bytes (a
// pre-VR chain, or an empty one) has no schedule. It is pure.
func AuthenticatedSchedule(ctl *handoffstate.ControlState, wantDigest []byte) ([]epochrules.Activation, error) {
	if ctl == nil || !bytes.Equal(ctl.Digest(), wantDigest) {
		return nil, errors.New("vradmit: the checkpoint's control state is not the one the verified handoff commits to")
	}
	if len(ctl.VR) == 0 {
		return nil, nil
	}
	s, err := DecodeRootState(ctl.VR)
	if err != nil {
		return nil, fmt.Errorf("decoding the checkpoint's activation schedule: %w", err)
	}
	return s.Schedule, nil
}
