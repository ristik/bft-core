package storage

import (
	"encoding/hex"
	"fmt"
	"sort"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
)

// The duty reconstruction of a checkpoint-started root (PR 2 of the checkpoint voting design). A root that starts at a verified boundary
// inherits no observer memory: the VR source observer's committed sources, the custody contract's consumed cursor and the record log's
// outstanding obligations are all work the incumbents accumulated block by block. Each is either provable from the authenticated state the
// boundary carries, or it is not, and then the report names the exact range or obligation that is missing. Voting stays closed on any
// incomplete duty; nothing here decides readiness.
//
// The authenticated sources are the committed control state: Control.Pos is the canonical encoding of the root's P85 source state (the
// progress tracker, the handoffs awaiting their EVM acknowledgement, the closed epochs awaiting liability closure, the retirement markers,
// the resolved elections and the record log's cursor), and Control.VR is the canonical encoding of the validator-registry root state (the
// acknowledged result, the staged primary, the open intent and the support table). Both are committed by the state's digest, so the
// boundary's certificate fixes them. What the state does NOT carry is what the contract on the other side remembers: custody's consumed
// record cursor and its reservations are only provable at a certified EVM state root, so a custody duty with outstanding work stays
// missing until such a proof is supplied.

// DutyKind names the observer a duty belongs to.
type DutyKind string

const (
	DutyRecords DutyKind = "records"
	DutyVR      DutyKind = "vr"
	DutyCustody DutyKind = "custody"
)

// DutyState is the completeness of one duty.
type DutyState string

const (
	// DutyReconstructed means the duty is accounted for from authenticated state: every carried obligation is named, and nothing needs
	// history the root does not hold.
	DutyReconstructed DutyState = "reconstructed"
	// DutyBackfilling means the derivation is under way and bounded: Missing names the range that is not yet accounted for.
	DutyBackfilling DutyState = "backfilling"
	// DutyMissing means the duty cannot be accounted for from what the root holds. Missing names the range, or Detail the obligation.
	DutyMissing DutyState = "missing"
)

// DutyRange is an inclusive range of positions (record indexes or rounds) a duty is missing.
type DutyRange struct {
	From uint64
	To   uint64
}

// String renders the range as [from,to].
func (r DutyRange) String() string { return fmt.Sprintf("[%d,%d]", r.From, r.To) }

// DutyStatus is one observer's completeness report.
type DutyStatus struct {
	Kind DutyKind
	// State is the completeness: reconstructed, backfilling or missing.
	State DutyState
	// Detail names what the reconstruction proved, or the obligation it is missing.
	Detail string `json:",omitempty"`
	// Missing is the exact range the duty still lacks, when it is a range.
	Missing *DutyRange `json:",omitempty"`
	// Work is the outstanding work the reconstruction accounts for, by name. Zero-valued kinds are omitted.
	Work map[string]uint64 `json:",omitempty"`
}

// Duties is the per-observer completeness report at one committed position.
type Duties struct {
	Epoch, Round uint64
	Duties       []DutyStatus
}

// RecordsBackfillBudget bounds the records one derivation replays. A source log longer than this is reported as backfilling with the range
// that is still unaccounted for: the caller may derive again (the pages it already verified are the store's) or keep following.
const RecordsBackfillBudget = 4096

// CustodyFacts is what a certified EVM state root proves of the custody contract, for the reconciliation of the root's custody-bound
// obligations. Absent (Present false) the duty cannot be reconciled: a peer's or an operator's assertion is no proof.
type CustodyFacts struct {
	Present bool
	// StateRoot is the certified EVM state root the facts were proven at, and BlockHash the certified block they belong to.
	StateRoot [32]byte
	BlockHash [32]byte
	// RecordCursor is the record index custody has consumed: every record below it has been applied on chain.
	RecordCursor uint64
	// Reservations is the number of exposures custody holds for the live assignment, and Sessions the number of open sessions its own
	// table names.
	Reservations, Sessions uint64
}

// Duties derives the completeness of every observer's duty at the store's committed position and stages what it can from the store: the
// record log's missing pages are read into the report, never written (the store's records are the importer's verified prefix). custody may
// be nil, and a generation that projects no source state at all reports each duty as reconstructed with the reason.
func (x *BlockStore) Duties(custody *CustodyFacts) (Duties, error) {
	control, round := x.CommittedControl()
	report := Duties{Round: round}
	if control == nil {
		return report, nil
	}
	report.Epoch = control.Epoch
	page, err := x.Records(0, RecordsBackfillBudget)
	if err != nil {
		return report, fmt.Errorf("reading the record log: %w", err)
	}
	records := RecordsDuty(control.Pos, page)
	report.Duties = []DutyStatus{records, VRDuty(control.VR), CustodyDuty(control.Pos, records, custody)}
	return report, nil
}

// recordsDuty replays the retained record prefix against the committed source state. The state is authenticated by the control digest; the
// prefix is verified link by link, page by page, up to the budget. Nothing is written: a short prefix is a range to fetch, and a prefix that
// does not verify is a refusal, never a silent zero.
func RecordsDuty(pos []byte, page []rootrecords.Record) DutyStatus {
	status := DutyStatus{Kind: DutyRecords}
	if len(pos) == 0 {
		// A generation that does not project records (a pre-P85 chain) owes no such duty: this is a fact of the configuration, not a gap.
		status.State, status.Detail = DutyReconstructed, "the generation projects no P85 source state"
		return status
	}
	src, err := rootrecords.DecodeState(pos)
	if err != nil {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the committed source state does not decode: %v", err)
		return status
	}
	work := map[string]uint64{
		"records":           src.Count,
		"pendingAcks":       uint64(len(src.Pending)),
		"closures":          uint64(len(src.Awaiting)),
		"retirements":       uint64(len(src.Retired)),
		"holderRetirements": uint64(len(src.HolderRetired)),
		"resolvedElections": uint64(len(src.Resolved)),
	}
	status.Work = work
	if uint64(len(page)) > src.Count {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the store holds %d records of a state that commits %d", len(page), src.Count)
		return status
	}
	// The prefix must verify link by link against the state: the state is what a reader of the log authenticates against, and a record
	// whose kind or payload the state's rules do not allow is a refusal, not a zero.
	if err := rootrecords.VerifyAfter(nil, page); err != nil {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the retained prefix does not verify: %v", err)
		return status
	}
	if uint64(len(page)) < src.Count {
		status.State = DutyBackfilling
		status.Missing = &DutyRange{From: uint64(len(page)), To: src.Count - 1}
		status.Detail = fmt.Sprintf("the retained prefix ends at %d of %d records", len(page), src.Count)
		return status
	}
	if n := len(page); n > 0 && page[n-1].ID != src.Tip {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the prefix ends at %x, the state commits %x", page[n-1].ID, src.Tip)
		return status
	}
	status.State = DutyReconstructed
	status.Detail = fmt.Sprintf("%d records, tip %x", src.Count, src.Tip)
	return status
}

// vrDuty decodes the root's validator-registry state: the acknowledged result, the staged primary and the open intent are what the VR
// observer owes the chain, and every one of them is committed by the boundary's control digest.
func VRDuty(raw []byte) DutyStatus {
	status := DutyStatus{Kind: DutyVR}
	if len(raw) == 0 {
		status.State, status.Detail = DutyReconstructed, "the generation projects no validator-registry source"
		return status
	}
	vr, err := rootregistry.DecodeRootState(raw)
	if err != nil {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the committed VR state does not decode: %v", err)
		return status
	}
	work := map[string]uint64{
		"schedule":       uint64(len(vr.Schedule)),
		"stagedSchedule": uint64(len(vr.StagedSchedule)),
	}
	if vr.OpenUCTime != 0 {
		work["openIntent"] = 1
	}
	if vr.StagedBody != ([32]byte{}) {
		work["stagedPrimary"] = 1
	}
	status.Work = work
	status.State = DutyReconstructed
	status.Detail = fmt.Sprintf("acknowledged result %s", hex.EncodeToString(vr.Acknowledged[:]))
	if vr.StagedBody != ([32]byte{}) {
		status.Detail += fmt.Sprintf(", staged primary %x", vr.StagedBody)
	}
	return status
}

// custodyDuty reconciles the root's custody-bound obligations (the handoffs awaiting their EVM acknowledgement and the closed epochs
// awaiting liability closure, both committed by the state) against what the custody contract proves. With no outstanding obligation there is
// nothing to reconcile. With one, a proof at a certified state root is required: the contract's record cursor must have consumed exactly the
// records the prefix carries, so an unapplied record or a substituted cursor is refused instead of assumed.
func CustodyDuty(pos []byte, status DutyStatus, custody *CustodyFacts) DutyStatus {
	duty := DutyStatus{Kind: DutyCustody}
	if len(pos) == 0 {
		duty.State, duty.Detail = DutyReconstructed, "the generation projects no custody-bound source state"
		return duty
	}
	src, err := rootrecords.DecodeState(pos)
	if err != nil {
		duty.State, duty.Detail = DutyMissing, "the committed source state does not decode"
		return duty
	}
	outstanding := uint64(len(src.Pending) + len(src.Awaiting))
	duty.Work = map[string]uint64{"pendingAcks": uint64(len(src.Pending)), "closures": uint64(len(src.Awaiting))}
	if custody == nil {
		if outstanding == 0 {
			duty.State = DutyReconstructed
			duty.Detail = "nothing outstanding at the boundary; no custody proof is needed"
			return duty
		}
		duty.State = DutyMissing
		duty.Detail = fmt.Sprintf("custody's record cursor and reservations at the certified state root of the boundary: %d obligations outstanding", outstanding)
		return duty
	}
	if !custody.Present {
		duty.State = DutyMissing
		duty.Detail = "the custody facts are not proven at a certified state root"
		return duty
	}
	duty.Detail = fmt.Sprintf("custody has consumed %d records at state root %x", custody.RecordCursor, custody.StateRoot)
	if custody.RecordCursor > src.Count {
		duty.State = DutyMissing
		duty.Detail = fmt.Sprintf("custody consumed %d records of a prefix that commits %d", custody.RecordCursor, src.Count)
		return duty
	}
	if status.State != DutyReconstructed {
		duty.State = DutyMissing
		duty.Detail += fmt.Sprintf("; the record prefix is %s", status.State)
		return duty
	}
	if base := duty.Work; base != nil {
		base["reservations"] = custody.Reservations
		base["sessions"] = custody.Sessions
	}
	duty.State = DutyReconstructed
	return duty
}

// DutiesOrZero is Duties without the error: for an observer that records a report and must not fail the commit it observes.
func (x *BlockStore) DutiesOrZero() []DutyStatus {
	report, err := x.Duties(nil)
	if err != nil {
		return []DutyStatus{{Kind: DutyRecords, State: DutyMissing, Detail: err.Error()}}
	}
	return report.Duties
}

// DutySummary renders the report as one word per duty for a log line or a status field: "<kind>=<state>@<detail>".
func (d Duties) Summary() string {
	parts := make([]string, 0, len(d.Duties))
	for _, x := range d.Duties {
		parts = append(parts, string(x.Kind)+"="+string(x.State))
	}
	sort.Strings(parts)
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += " "
		}
		out += p
	}
	return out
}
