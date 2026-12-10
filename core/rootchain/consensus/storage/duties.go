package storage

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sort"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootrecords"
	"github.com/unicitynetwork/bft-go-base/types"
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

// CustodyKey is one custody identity generation: the (id, generation) key of a retirement marker and of its exposure chain. Holder is the
// holder scope of a validator-registry generation (0 for a custody-scoped retirement, and for every pre-VR state).
type CustodyKey struct {
	Holder         uint8
	ID, Generation uint64
}

// The custody layouts a proof can be read from. A P85 deployment keeps custody's own contract (the cursor, the exposure chains and the
// session table); a validator-registry deployment keeps the record log on its SealRegistry instead, where the cursor is the sealed record
// count and a retirement is the v2 dedup key. The reconciliation keeps them apart: a proof says which contract it was read from.
const (
	CustodyLayoutP85      = "custody"
	CustodyLayoutRegistry = "registry"
)

// CustodyObligations names what the committed source state commits and a custody proof must cover: the record log's cursor ceiling, the
// retired generations and the resolved Election results. Custody's tables are mappings, and an inclusion proof covers only its own keys,
// so the committed state is the enumeration: what it does not name is not custody's work at this boundary.
type CustodyObligations struct {
	// Count is the record log's committed count, the value the proven cursor is judged against.
	Count   uint64
	Retired []CustodyKey
	Results [][32]byte
}

// Keys is the number of per-key proofs the obligations need; a prover bounds its witness by it.
func (o CustodyObligations) Keys() int { return len(o.Retired) + len(o.Results) }

// CustodyObligationsOf decodes the committed source state into the custody keys a proof must cover.
func CustodyObligationsOf(pos []byte) (CustodyObligations, error) {
	var out CustodyObligations
	if len(pos) == 0 {
		return out, nil
	}
	src, err := rootrecords.DecodeState(pos)
	if err != nil {
		return out, fmt.Errorf("the committed source state does not decode: %w", err)
	}
	out.Count = src.Count
	for _, r := range src.Retired {
		out.Retired = append(out.Retired, CustodyKey{ID: r.ID, Generation: r.Generation})
	}
	for _, h := range src.HolderRetired {
		out.Retired = append(out.Retired, CustodyKey{Holder: h.Holder, ID: h.ID, Generation: h.Generation})
	}
	out.Results = append(out.Results, src.Resolved...)
	return out, nil
}

// CustodyFacts is what a certified EVM state root proves of the custody contract, for the reconciliation of the root's custody-bound
// obligations. Absent (Present false) the duty cannot be reconciled: a peer's or an operator's assertion is no proof. A cursor alone is
// not enough either: with obligations carried by the state the proof must cover each of their keys, because the contract's tables are
// mappings and one inclusion proof says nothing about the keys it does not cover.
type CustodyFacts struct {
	Present bool
	// Layout names the contract the facts were read from (CustodyLayoutP85 or CustodyLayoutRegistry). Empty is a P85 custody proof.
	Layout string `json:",omitempty"`
	// StateRoot is the certified EVM state root the facts were proven at, and BlockHash the certified block they belong to. A proof at
	// an older state root than the head's is a stale proof, and the duty stays missing.
	StateRoot [32]byte
	BlockHash [32]byte
	// RecordCursor is the record index custody has consumed: every record below it has been applied on chain.
	RecordCursor uint64
	// Retired are the proven facts of each retired generation, and Results those of each resolved result. A key the proof does not
	// cover is a key the duty is missing.
	Retired []CustodyRetirement
	Results []CustodyResult
}

// CustodyRetirement is what the contract proves of one retired generation: that the retirement is applied on chain (Retired), its exposure
// chain digest and that no live exposure remains.
type CustodyRetirement struct {
	CustodyKey
	Retired       bool
	RefDigest     [32]byte
	LiveExposures uint64
}

// CustodyResult is what custody proves of one resolved Election result: its session is no longer open.
type CustodyResult struct {
	ResultID    [32]byte
	SessionOpen bool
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
	head, _, headKnown := x.CertifiedEVMHead(control.FrozenParent)
	report.Duties = []DutyStatus{records, VRDuty(control.VR), CustodyDutyAt(control.Pos, records, custody, head, headKnown)}
	return report, nil
}

// CertifiedEVMHead is the state and block the committed head certifies for its coupled EVM shard: the input record's Hash is the EVM state
// root and its BlockHash the EVM block, both authenticated as part of the head's shard state. A proof of custody is only worth what it says
// at this root, and only when it was read at this block. ok is false when the head has no sole certified EVM shard (a generation not
// coupled to an EVM chain).
//
// It reads the store's committed head, not a scanned round: a follower reports the highest verified QC, which can be ahead of the block it
// last committed, and that round is not in its tree.
func (x *BlockStore) CertifiedEVMHead(frozenParent []byte) (stateRoot, blockHash [32]byte, ok bool) {
	committed := x.tree().Root()
	if committed == nil {
		return stateRoot, blockHash, false
	}
	configs, configErr := x.orchestration.ShardConfigs(committed.GetRound())
	if configErr != nil {
		return stateRoot, blockHash, false
	}
	key, found := certifiedEVMShard(committed.ShardState.States, configs, frozenParent)
	if !found {
		return stateRoot, blockHash, false
	}
	si := committed.ShardState.States[key]
	if si == nil || si.IR == nil || len(si.IR.Hash) != 32 {
		return stateRoot, blockHash, false
	}
	copy(stateRoot[:], si.IR.Hash)
	if len(si.IR.BlockHash) == 32 {
		copy(blockHash[:], si.IR.BlockHash)
	}
	return stateRoot, blockHash, true
}

// certifiedEVMShard names the head's EVM shard: the shard of the states whose configuration is of the EVM partition type, and the only one,
// because a head that carries two EVM states does not name one. The frozen parent the handoff wrote only has to not name a different EVM
// shard: past the boundary the EVM shard's block advances every round, so it no longer equals the frozen parent there.
func certifiedEVMShard(state map[types.PartitionShardID]*ShardInfo, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, frozenParent []byte) (types.PartitionShardID, bool) {
	var key types.PartitionShardID
	found := false
	for candidate, shard := range state {
		if shard == nil || shard.IR == nil {
			continue
		}
		conf := configs[candidate]
		if conf == nil || conf.PartitionTypeID != evmPartitionTypeID {
			continue
		}
		if found {
			return key, false // more than one EVM shard: the head does not name one
		}
		key, found = candidate, true
	}
	if !found {
		return key, false
	}
	if len(frozenParent) != 32 {
		return key, true
	}
	for candidate, shard := range state {
		if candidate == key || shard == nil || shard.IR == nil || !bytes.Equal(shard.IR.BlockHash, frozenParent) {
			continue
		}
		if conf := configs[candidate]; conf != nil && conf.PartitionTypeID == evmPartitionTypeID {
			return key, false // the frozen parent names another EVM shard
		}
	}
	return key, true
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
// awaiting liability closure, both committed by the state) against what the custody contract proves. With no outstanding obligation and no
// retired generation or resolved result there is nothing to reconcile. Otherwise a proof at the certified EVM state root of the head is
// required, and it must cover every key the state commits: the cursor must have consumed exactly the records the state commits (so an
// unapplied record or a substituted cursor is refused instead of assumed), every retired generation must show its own exposure chain with
// no live exposure left, and every resolved result must show its session closed.
func CustodyDuty(pos []byte, status DutyStatus, custody *CustodyFacts) DutyStatus {
	return CustodyDutyAt(pos, status, custody, [32]byte{}, false)
}

// CustodyDutyAt is CustodyDuty with the certified EVM state root of the head the duty is derived at: a proof at any other root is stale
// and completes nothing. headKnown false means the store cannot name the head's EVM state root (a generation whose shards are not coupled
// to an EVM chain), and then the root check is skipped.
func CustodyDutyAt(pos []byte, status DutyStatus, custody *CustodyFacts, head [32]byte, headKnown bool) DutyStatus {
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
	keys, _ := CustodyObligationsOf(pos) // src decoded above, so this cannot fail
	outstanding := uint64(len(src.Pending) + len(src.Awaiting))
	duty.Work = map[string]uint64{"pendingAcks": uint64(len(src.Pending)), "closures": uint64(len(src.Awaiting)),
		"retirements": uint64(len(keys.Retired)), "resolvedElections": uint64(len(keys.Results))}
	if custody == nil {
		if outstanding == 0 && keys.Keys() == 0 {
			duty.State = DutyReconstructed
			duty.Detail = "nothing outstanding at the boundary; no custody proof is needed"
			return duty
		}
		duty.State = DutyMissing
		duty.Detail = fmt.Sprintf("custody's record cursor and per-key facts at the certified state root of the head: %d obligations, %d retired generations and %d resolved results to prove", outstanding, len(keys.Retired), len(keys.Results))
		return duty
	}
	if !custody.Present {
		duty.State = DutyMissing
		duty.Detail = "the custody facts are not proven at a certified state root"
		return duty
	}
	duty.Detail = fmt.Sprintf("custody has consumed %d records at state root %x", custody.RecordCursor, custody.StateRoot)
	if headKnown && custody.StateRoot != head {
		duty.State = DutyMissing
		duty.Detail = fmt.Sprintf("the proof is at state root %x, the head certifies %x", custody.StateRoot, head)
		return duty
	}
	if custody.RecordCursor > src.Count {
		duty.State = DutyMissing
		duty.Detail = fmt.Sprintf("custody consumed %d records of a log that commits %d", custody.RecordCursor, src.Count)
		return duty
	}
	if custody.RecordCursor < src.Count {
		// Unapplied records: the log commits more than the contract has consumed. The range names exactly which.
		duty.State = DutyMissing
		duty.Missing = &DutyRange{From: custody.RecordCursor, To: src.Count - 1}
		duty.Detail = fmt.Sprintf("custody has applied %d of %d records", custody.RecordCursor, src.Count)
		return duty
	}
	if status.State != DutyReconstructed {
		duty.State = DutyMissing
		duty.Detail += fmt.Sprintf("; the record prefix is %s", status.State)
		return duty
	}
	registryLayout := custody.Layout == CustodyLayoutRegistry
	proven := map[CustodyKey]CustodyRetirement{}
	for _, r := range custody.Retired {
		proven[CustodyKey{Holder: r.Holder, ID: r.ID, Generation: r.Generation}] = r
	}
	for _, want := range keys.Retired {
		got, ok := proven[want]
		if !ok {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("no custody proof for retirement (%d,%d)", want.ID, want.Generation)
			return duty
		}
		if !got.Retired {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("the contract has not applied the retirement of (%d,%d)", want.ID, want.Generation)
			return duty
		}
		if registryLayout {
			// The SealRegistry proves the retirement by its v2 dedup key; the exposure digest stays in the record log, which the records
			// duty already verifies, so there is nothing further to compare here.
			continue
		}
		var committed [32]byte
		for _, r := range src.Retired {
			if r.ID == want.ID && r.Generation == want.Generation {
				committed = r.RefDigest
			}
		}
		for _, r := range src.HolderRetired {
			if r.ID == want.ID && r.Generation == want.Generation {
				committed = r.RefDigest
			}
		}
		if got.RefDigest != committed {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("custody proves exposure chain %x for (%d,%d), the state commits %x", got.RefDigest, want.ID, want.Generation, committed)
			return duty
		}
		if got.LiveExposures != 0 {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("custody still holds %d live exposures for the retired (%d,%d)", got.LiveExposures, want.ID, want.Generation)
			return duty
		}
	}
	if registryLayout {
		// A resolved result in a validator-registry generation is a record of the log, and the proven cursor is what says the log was
		// applied; the SealRegistry keeps no per-result session to prove.
		duty.State = DutyReconstructed
		return duty
	}
	sessions := map[[32]byte]CustodyResult{}
	for _, r := range custody.Results {
		sessions[r.ResultID] = r
	}
	for _, want := range keys.Results {
		got, ok := sessions[want]
		if !ok {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("no custody proof for the resolved result %x", want)
			return duty
		}
		if got.SessionOpen {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("custody still holds the session of the resolved result %x open", want)
			return duty
		}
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
