package vrschema

import (
	"errors"
	"fmt"
	"sort"

	vrword "github.com/unicitynetwork/bft-core/core/encoding/word"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	recordcodec "github.com/unicitynetwork/bft-core/core/rootrecords/recordcodec"
)

// VRModel is the reference model of VR's output and change state machines (design sections 3.4.2, 3.5.2 and 8.1 S2a): what VR stores
// and the effects it emits, without gas, modules or storage. VT-02's contract must agree with it on every vector.
type VRModel struct {
	Outputs     map[vrword.Word]*ModelOutput `json:"-"`
	Changes     map[uint64]*ModelChange      `json:"-"`
	OpenOutput  vrword.Word
	PendingPair vrword.Word
	PendingRec  bool // the staged pair is a RecoveryAck
	LastAcked   vrword.Word
	Health      uint8
	Active      [20]byte
	Detached    map[[20]byte]bool
	Cursor      uint64 // records applied
	Log         []LogRecord
	Progress    uint64
	UCTime      uint64
	Cadence     ElectionInterval // UCSeconds == 0 for PoA
	Anchor      CertifiedClock   // later of last ordinary Ack and last attempt on each axis
	NextChange  uint64
	Parameters  uint64   // greatest id of a SetParameters change ever scheduled: the only one that can be bound
	Effects     []string // emitted effects, in order
}

// ModelOutput is one output.
type ModelOutput struct {
	State  uint8
	Source [20]byte
	Native bool
	Bound  []uint64
}

// ModelChange is one change.
type ModelChange struct {
	Kind          uint8
	State         uint8
	RejectReason  uint8
	NotBeforeP    uint64
	NotBeforeT    uint64
	ScheduledAt   uint64
	ScheduledTime uint64
	BoundTo       vrword.Word
	PayloadSize   int
	Released      int
}

// LogRecord is one imported root record as VR applies it.
type LogRecord struct {
	Clock          CertifiedClock `json:"-"`
	Kind           uint8          `json:"kind"`
	ResultID       vrword.Word    `json:"-"`
	Recovered      bool           `json:"recovered,omitempty"`
	RejectedBitmap uint16         `json:"rejectedBitmap,omitempty"`
}

// NewVRModel is the genesis state: lastAcked = GENESIS_RESULT, the given active module, healthy, nothing open.
func NewVRModel(active [20]byte) *VRModel {
	return &VRModel{Outputs: map[vrword.Word]*ModelOutput{}, Changes: map[uint64]*ModelChange{}, LastAcked: rootregistry.GenesisResult, Active: active,
		Detached: map[[20]byte]bool{}, NextChange: 1}
}

// Refusals of the model's public calls.
var (
	ErrNotSource          = errors.New("NotSource")
	ErrPreconditionFailed = errors.New("PreconditionFailed")
	ErrInconsistent       = errors.New("Inconsistent")
	ErrNotCaughtUp        = errors.New("CursorBehind")
	ErrOpen               = errors.New("OutputOpen")
	ErrPair               = errors.New("PairPending")
	ErrDelay              = errors.New("DelayNotElapsed")
	ErrCancel             = errors.New("NotCancellable")
	ErrTooManyPending     = errors.New("TooManyPending")
	ErrNoWork             = errors.New("NoScheduledWork")
	ErrEpochGap           = errors.New("EpochGap")
	ErrElectionInterval   = errors.New("ElectionInterval")
)

func (m *VRModel) emit(f string, a ...any) { m.Effects = append(m.Effects, fmt.Sprintf(f, a...)) }

func (m *VRModel) anomaly(why string) {
	m.Health = HealthInconsistent
	m.emit("RecordAnomaly(%s)", why)
}

func (m *VRModel) pending() int {
	n := 0
	for _, c := range m.Changes {
		if c.State != ChActive && c.State != ChCancelled && c.State != ChRejected {
			n++
		}
	}
	return n
}

// Queue queues a change at the model's current progress and UC time.
func (m *VRModel) Queue(kind uint8, payloadSize int) (uint64, error) {
	params, stakes := 0, 0
	for _, c := range m.Changes {
		if c.State == ChActive || c.State == ChCancelled || c.State == ChRejected {
			continue
		}
		switch c.Kind {
		case rootregistry.KindSetParameters:
			params++
		case rootregistry.KindSetStakeValues:
			stakes++
		}
	}
	taken, places := m.pending()-params, MaxPendingChanges-MaxPendingParameters
	if kind == rootregistry.KindSetParameters {
		taken, places = params, MaxPendingParameters
	}
	if taken >= places || (kind == rootregistry.KindSetStakeValues && stakes != 0) {
		return 0, ErrTooManyPending
	}
	id := m.NextChange
	m.NextChange++
	m.Changes[id] = &ModelChange{Kind: kind, State: ChQueued, NotBeforeP: m.Progress + DelayRounds, NotBeforeT: m.UCTime + DelaySeconds, PayloadSize: payloadSize}
	m.emit("Queued(%d)", id)
	return id, nil
}

// StepOutcome is the outcome class of a contained module step (design section 3.3.1).
type StepOutcome uint8

const (
	StepOK          StepOutcome = 0 // the step succeeded
	StepFault       StepOutcome = 1 // fully funded, preconditions met, and it reverted, exceeded its cap or returned malformed data
	StepBudgetShort StepOutcome = 2 // too little gas for the step's budget: refused before the call, no health change
)

// ErrBudgetShort is the public-call refusal of a step the caller did not fund.
var ErrBudgetShort = errors.New("BudgetShort")

// Execute moves a Queued change past both delays to Scheduled. A ModuleAction instead executes into the active module through a
// contained onGovernance step: StepOK makes it Active; a fully funded StepFault rejects it (ActionFailed) and faults the module
// (health Faulted, sticky; never over Inconsistent, which refuses execute anyway); StepBudgetShort reverts BudgetShort with the change
// still Queued and health unchanged, so anyone may retry with enough gas. A ModuleAction naming a module that is not active is
// rejected (NotActive) without a module call and without a fault.
func (m *VRModel) Execute(id uint64, target [20]byte, step StepOutcome) error {
	c := m.Changes[id]
	if c == nil || c.State != ChQueued {
		return ErrPreconditionFailed
	}
	if m.Health == HealthInconsistent {
		return ErrInconsistent
	}
	if m.Progress < c.NotBeforeP || m.UCTime < c.NotBeforeT {
		return ErrDelay
	}
	if c.Kind == rootregistry.KindModuleAction {
		switch {
		case target != m.Active:
			c.State, c.RejectReason = ChRejected, RejectNotActive
		case step == StepBudgetShort:
			m.emit("BudgetShort(%d)", id)
			return ErrBudgetShort
		case step == StepFault:
			c.State, c.RejectReason = ChRejected, RejectActionFailed
			m.Health = HealthFaulted
			m.emit("ModuleFault(onGovernance)")
		default:
			c.State = ChActive
		}
		m.emit("ModuleActionExecuted(%d,%s)", id, ChangeStateNames[c.State])
		return nil
	}
	if c.Kind == rootregistry.KindSetParameters {
		// The latest record wins, whatever the order of the calls, also when it was cancelled. A bound one ends by its own verdict.
		if id < m.Parameters {
			m.supersede(c)
			return nil
		}
		if last := m.Changes[m.Parameters]; last != nil && last.State == ChScheduled {
			m.supersede(last)
		}
		m.Parameters = id
	}
	c.State, c.ScheduledAt, c.ScheduledTime = ChScheduled, m.Progress, m.UCTime
	m.emit("Scheduled(%d)", id)
	return nil
}

func (m *VRModel) supersede(c *ModelChange) {
	c.State, c.RejectReason = ChRejected, RejectSuperseded
	c.Released++
}

// Cancel cancels a Queued or Scheduled change; never once Bound.
func (m *VRModel) Cancel(id uint64) error {
	c := m.Changes[id]
	if c == nil || (c.State != ChQueued && c.State != ChScheduled) {
		return ErrCancel
	}
	c.State = ChCancelled
	m.emit("Cancelled(%d)", id)
	return nil
}

// NoteAttempt also covers a completed NoCandidate without a reservation.
// Disabled/NotDue gates do not consume a cadence.
func (m *VRModel) NoteAttempt() {
	m.Anchor.advance(CertifiedClock{m.Progress, m.UCTime})
}

// Reserve opens an output. The gates hold for module and native reservations alike: not Inconsistent, no open output, no pending
// pair, and VR's cursor caught up with the SealRegistry's imported count (imported records all applied). A module reservation must
// come from the active module; a native one requires Faulted or Stalled health. Every bound id must be Scheduled.
//
// Native repair additionally needs Scheduled boundary work to bind (at least one id) and MIN_EPOCH_GAP progress units since the epoch's
// first ordinary round (sinceEpochStart) and, for PoS, both cadence floors. A module reservation's due rule (design section 3.7.2: no open output,
// MIN_EPOCH_GAP since the last boundary and the epoch start, pending work) is the module's own and a precondition of the call here.
func (m *VRModel) Reserve(r vrword.Word, source [20]byte, native bool, bind []uint64, imported uint64, sinceEpochStart uint64) error {
	switch {
	case m.Health == HealthInconsistent:
		return ErrInconsistent
	case m.Cursor != imported:
		return ErrNotCaughtUp
	case m.OpenOutput != vrword.Word{}:
		return ErrOpen
	case m.PendingPair != vrword.Word{}:
		return ErrPair
	case m.Outputs[r] != nil || r == (vrword.Word{}):
		return ErrPreconditionFailed
	case native && m.Health != HealthFaulted && m.Health != HealthStalled:
		return ErrPreconditionFailed
	case native && m.Cadence.UCSeconds != 0 && !m.Cadence.Due(m.Anchor, CertifiedClock{m.Progress, m.UCTime}):
		return ErrElectionInterval
	case native && len(bind) == 0:
		return ErrNoWork
	case native && sinceEpochStart < MinEpochGap:
		return ErrEpochGap
	case !native && source != m.Active:
		return ErrPreconditionFailed
	}
	ids := append([]uint64(nil), bind...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		if c := m.Changes[id]; c == nil || c.State != ChScheduled || c.Kind == rootregistry.KindSetParameters {
			return ErrPreconditionFailed
		}
	}
	for _, id := range ids {
		m.Changes[id].State, m.Changes[id].BoundTo = ChBound, r
	}
	state := OutReserved
	if native {
		state = OutPublished
	}
	m.Outputs[r] = &ModelOutput{State: state, Source: source, Native: native, Bound: ids}
	m.NoteAttempt()
	m.OpenOutput = r
	m.emit("Reserved(%x)", r[:4])
	return nil
}

// ReserveParameters opens the registry's own result for the scheduled SetParameters change. It needs no fault and no cadence, binds nothing
// else and is no attempt of the ordinary election. The model has no values, so it does not judge the step from the record in force.
func (m *VRModel) ReserveParameters(r vrword.Word, imported uint64, sinceEpochStart uint64) error {
	c := m.Changes[m.Parameters]
	switch {
	case m.Health == HealthInconsistent:
		return ErrInconsistent
	case m.Cursor != imported:
		return ErrNotCaughtUp
	case m.OpenOutput != vrword.Word{}:
		return ErrOpen
	case m.PendingPair != vrword.Word{}:
		return ErrPair
	case m.Outputs[r] != nil || r == (vrword.Word{}):
		return ErrPreconditionFailed
	case c == nil || c.State != ChScheduled:
		return ErrNoWork
	case sinceEpochStart < MinEpochGap:
		return ErrEpochGap
	}
	c.State, c.BoundTo = ChBound, r
	m.Outputs[r] = &ModelOutput{State: OutPublished, Native: true, Bound: []uint64{m.Parameters}}
	m.OpenOutput = r
	m.emit("Reserved(%x)", r[:4])
	return nil
}

func (m *VRModel) parameterResult(o *ModelOutput) bool {
	return len(o.Bound) != 0 && m.Changes[o.Bound[0]].Kind == rootregistry.KindSetParameters
}

// Publish publishes a Ready, valid output (design section 3.4.2 row publish).
func (m *VRModel) Publish(r vrword.Word) (uint8, error) {
	o := m.Outputs[r]
	if o == nil {
		return PubNotMine, nil
	}
	if m.Health == HealthInconsistent {
		return PubPreconditionFailed, ErrInconsistent
	}
	if o.State != OutReserved {
		return PubPreconditionFailed, ErrPreconditionFailed
	}
	o.State = OutPublished
	m.emit("Published(%x)", r[:4])
	return PubPublished, nil
}

// Invalidate is total and lock-exempt: by the source it moves Reserved or Published to Invalidated and is otherwise a no-op; by anyone
// else it reverts NotSource for a known id and is a no-op for an unknown one. Reason 0 is the storage sentinel "not invalidated", so a
// source call with reason 0 is a no-op in every state; it never reverts.
func (m *VRModel) Invalidate(r vrword.Word, by [20]byte, reason uint8) (bool, error) {
	o := m.Outputs[r]
	if o == nil {
		return false, nil
	}
	if by != o.Source || o.Native {
		return false, ErrNotSource
	}
	if reason == 0 {
		return false, nil
	}
	if o.State == OutReserved || o.State == OutPublished {
		o.State = OutInvalidated
		m.emit("Invalidated(%x,%d)", r[:4], reason)
		return true, nil
	}
	return false, nil
}

func (m *VRModel) release(r vrword.Word, o *ModelOutput, resolution uint8, bitmap uint16) {
	for i, id := range o.Bound {
		c := m.Changes[id]
		if c.Kind == rootregistry.KindSetParameters && resolution != ResAcknowledged && id < m.Parameters {
			m.supersede(c)
			continue
		}
		c.Released++
		switch {
		case resolution == ResClosed || (resolution == ResRecovered && (c.Kind == rootregistry.KindForceRemove || c.Kind == rootregistry.KindSetParameters)):
			c.State, c.BoundTo = ChScheduled, vrword.Word{}
		case bitmap&(1<<uint(i)) != 0:
			c.State, c.RejectReason = ChRejected, rootregistry.VerdictConflict // the Boundary carries only the bitmap: Conflict is the generic root-rejection marker (schema 3.3)
		default:
			c.State = ChActive
		}
	}
	if m.OpenOutput == r {
		m.OpenOutput = vrword.Word{}
	}
	if !o.Native && !m.Detached[o.Source] {
		m.emit("onResolved(%x,%d)", r[:4], resolution)
	}
}

// Import appends records to the imported log (the SealRegistry side).
func (m *VRModel) Import(rs ...LogRecord) { m.Log = append(m.Log, rs...) }

// Apply applies exactly min(n, available) records; VR never reverts for record content.
func (m *VRModel) Apply(n int) int {
	done := 0
	for done < n && m.Cursor < uint64(len(m.Log)) {
		m.applyOne(m.Log[m.Cursor])
		m.Cursor++
		done++
	}
	return done
}

// Redeliver models a replayed record: the same authenticated index delivered again is never re-applied.
func (m *VRModel) Redeliver(index uint64) bool { return index < m.Cursor }

func (m *VRModel) applyOne(rec LogRecord) {
	o := m.Outputs[rec.ResultID]
	terminal := o != nil && (o.State == OutAcknowledged || o.State == OutRecovered || o.State == OutClosed)
	switch rec.Kind {
	case recordcodec.RecOutputRejected:
		switch {
		case o == nil:
			m.anomaly("OutputRejected of an unknown output")
		case o.State == OutReserved || o.State == OutPublished || o.State == OutInvalidated:
			o.State = OutRejected
			m.emit("Rejected(%x)", rec.ResultID[:4])
		}
	case recordcodec.RecSessionClosed:
		switch {
		case o == nil:
			m.anomaly("SessionClosed of an unknown output")
		case terminal:
		default:
			o.State = OutClosed
			m.emit("Closed(%x)", rec.ResultID[:4])
			m.release(rec.ResultID, o, ResClosed, 0)
		}
	case recordcodec.RecAck, recordcodec.RecRecoveryAck:
		switch {
		case o == nil:
			m.anomaly("acknowledgement of an unknown output")
		case terminal:
		case o.State == OutPublished || o.State == OutInvalidated:
			if m.PendingPair != (vrword.Word{}) {
				m.anomaly("a second pending pair")
				return
			}
			if rec.Kind == recordcodec.RecAck && !m.parameterResult(o) {
				m.Anchor.advance(rec.Clock)
			}
			m.PendingPair, m.PendingRec = rec.ResultID, rec.Kind == recordcodec.RecRecoveryAck
			m.emit("PairStaged(%x)", rec.ResultID[:4])
		default:
			m.anomaly("acknowledgement of a Reserved or Rejected output")
		}
	case recordcodec.RecBoundary:
		if o == nil || m.PendingPair != rec.ResultID || rec.Recovered != m.PendingRec || (o.State != OutPublished && o.State != OutInvalidated) {
			m.anomaly("Boundary without its pair")
			return
		}
		res := ResAcknowledged
		o.State = OutAcknowledged
		if rec.Recovered {
			o.State, res = OutRecovered, ResRecovered
		}
		m.emit("%s(%x)", OutputStateNames[o.State], rec.ResultID[:4])
		m.release(rec.ResultID, o, res, rec.RejectedBitmap)
		m.LastAcked, m.PendingPair, m.PendingRec = rec.ResultID, vrword.Word{}, false
	}
}

// Snapshot is the observable model state the vectors assert.
type Snapshot struct {
	Outputs     map[string]string `json:"outputs"`
	Changes     map[string]string `json:"changes"`
	OpenOutput  string            `json:"openOutput"`
	PendingPair string            `json:"pendingPair"`
	LastAcked   string            `json:"lastAcked"`
	Health      uint8             `json:"health"`
	Cursor      uint64            `json:"cursor"`
}

// Snap is the snapshot under the given output names.
func (m *VRModel) Snap(names map[vrword.Word]string) Snapshot {
	nm := func(w vrword.Word) string {
		if w == (vrword.Word{}) {
			return ""
		}
		if w == rootregistry.GenesisResult {
			return "GENESIS_RESULT"
		}
		if n, ok := names[w]; ok {
			return n
		}
		return hx(w)
	}
	s := Snapshot{Outputs: map[string]string{}, Changes: map[string]string{}, OpenOutput: nm(m.OpenOutput), PendingPair: nm(m.PendingPair),
		LastAcked: nm(m.LastAcked), Health: m.Health, Cursor: m.Cursor}
	for r, o := range m.Outputs {
		s.Outputs[nm(r)] = OutputStateNames[o.State]
	}
	for id, c := range m.Changes {
		v := ChangeStateNames[c.State]
		if c.RejectReason != 0 {
			v += "(" + VerdictNames[c.RejectReason] + ")"
		}
		s.Changes[fmt.Sprint(id)] = fmt.Sprintf("%s released=%d", v, c.Released)
	}
	return s
}

// BindCandidate is one Scheduled change offered to binding selection.
type BindCandidate struct {
	ID          uint64 `json:"id"`
	Kind        uint8  `json:"kind"`
	PayloadSize int    `json:"payloadSize"`
	Scope       string `json:"scope"`               // ChangeScope of its payload ("" for kinds 2, 10 and 11)
	Performed   bool   `json:"performed,omitempty"` // ForceRemove: the chosen trial performs it
}

// SelectBinding scans Scheduled changes ascending by id and binds while at most 8 root-side and 16 total changes and at most 64 KiB of
// payload are bound and the change's scope (ChangeScope) is not yet bound in this output: one per singleton kind, one per shard across
// kinds 6 and 8, one per partition for kind 7, one per rule for kind 9. A change that does not fit is deferred and stays Scheduled; it
// is never bound to be rejected later. A ForceRemove is bound only if the chosen trial performs it. ModuleAction and SetParameters never bind here.
func SelectBinding(cands []BindCandidate) (bound, deferred []uint64) {
	cs := append([]BindCandidate(nil), cands...)
	sort.Slice(cs, func(i, j int) bool { return cs[i].ID < cs[j].ID })
	root, total, bytes := 0, 0, 0
	seen := map[string]bool{}
	for _, c := range cs {
		fits := c.Kind != rootregistry.KindModuleAction && c.Kind != rootregistry.KindSetParameters && total < rootregistry.MaxBoundTotal && bytes+c.PayloadSize <= rootregistry.MaxBoundPayload &&
			(!rootregistry.RootSide(c.Kind) || root < rootregistry.MaxBoundRootSide) && (c.Scope == "" || !seen[c.Scope]) &&
			(c.Kind != rootregistry.KindForceRemove || c.Performed)
		if !fits {
			deferred = append(deferred, c.ID)
			continue
		}
		bound = append(bound, c.ID)
		total++
		bytes += c.PayloadSize
		if rootregistry.RootSide(c.Kind) {
			root++
		}
		if c.Scope != "" {
			seen[c.Scope] = true
		}
	}
	return bound, deferred
}

// SwitchStep is one step of a pointer-switching Boundary.
type SwitchStep struct {
	Step   string `json:"step"`
	Module string `json:"module,omitempty"`
	From   uint64 `json:"from,omitempty"`
	Count  uint64 `json:"count,omitempty"`
}

// SwitchSequence is the frozen order of a batch [from, from+count) whose record at index boundaryAt applies a Boundary that switches
// the pointer (design section 3.6.1): the code-hash and liability-holder checks; adoptionReady when the module declares
// ADOPTION_CHECK; then the old module's onRecords through and including the switching Boundary; detach of the old module; the pointer
// and metadata switch; attach of the new module; the holder entry allocated only when attach succeeded and the new module is a
// liability holder (health Faulted and repair mode when attach failed); the remainder of the batch to the new pointer. When the switch
// is refused (code or holder mismatch, adoption not ready) the change is Rejected before any module call and the old module receives
// the whole batch in one onRecords.
func SwitchSequence(from, count, boundaryAt uint64, codeOK, adoptionReady, attachOK, holder bool) []SwitchStep {
	out := []SwitchStep{{Step: "checkCodeAndHolder", Module: "new"}}
	if !codeOK {
		return append(out, SwitchStep{Step: "reject", Module: "new"}, SwitchStep{Step: "onRecords", Module: "old", From: from, Count: count})
	}
	out = append(out, SwitchStep{Step: "adoptionReady", Module: "new"})
	if !adoptionReady {
		return append(out, SwitchStep{Step: "reject", Module: "new"}, SwitchStep{Step: "onRecords", Module: "old", From: from, Count: count})
	}
	out = append(out, SwitchStep{Step: "onRecords", Module: "old", From: from, Count: boundaryAt - from + 1}, SwitchStep{Step: "detach", Module: "old"},
		SwitchStep{Step: "setPointer", Module: "new"}, SwitchStep{Step: "attach", Module: "new"})
	if attachOK && holder {
		out = append(out, SwitchStep{Step: "allocateHolder", Module: "new"})
	}
	if !attachOK {
		out = append(out, SwitchStep{Step: "fault", Module: "new"})
	}
	if rest := from + count - boundaryAt - 1; rest > 0 {
		out = append(out, SwitchStep{Step: "onRecords", Module: "new", From: boundaryAt + 1, Count: rest})
	}
	return out
}
