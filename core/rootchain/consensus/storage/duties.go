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
	// DutyPending identifies an authenticated registry prefix with a fully reconstructed, unapplied suffix.
	DutyPending DutyState = "pending"
	// DutyBackfilling means the derivation is under way and bounded: Missing names the range that is not yet accounted for.
	DutyBackfilling DutyState = "backfilling"
	// DutyMissing means the duty cannot be accounted for from what the root holds. Missing names the range, or Detail the obligation.
	DutyMissing DutyState = "missing"
)

// DutyRange is an inclusive range of missing or pending positions (record indexes or rounds). A range of root rounds names the epoch of each
// end too: a range can cross an epoch switch, and two epochs' rounds are not ordered, so a round alone does not name a position.
type DutyRange struct {
	FromEpoch uint64 `json:",omitempty"`
	From      uint64
	ToEpoch   uint64 `json:",omitempty"`
	To        uint64
}

// positionText names a root position: (epoch,round), or a round of an epoch a record written before it named epochs does not name.
func positionText(epoch, round uint64) string {
	if epoch == 0 {
		return fmt.Sprintf("round %d", round)
	}
	return fmt.Sprintf("(%d,%d)", epoch, round)
}

// String renders the range as [from,to], or [(epoch,from),(epoch,to)] for positions.
func (r DutyRange) String() string {
	if r.FromEpoch != 0 || r.ToEpoch != 0 {
		return fmt.Sprintf("[(%d,%d),(%d,%d)]", r.FromEpoch, r.From, r.ToEpoch, r.To)
	}
	return fmt.Sprintf("[%d,%d]", r.From, r.To)
}

// DutyStatus is one observer's completeness report.
type DutyStatus struct {
	Kind DutyKind
	// State is the completeness: reconstructed, pending, backfilling or missing.
	State DutyState
	// Detail names what the reconstruction proved, or the obligation it is missing.
	Detail string `json:",omitempty"`
	// Missing is the exact range the duty still lacks, when it is a range.
	Missing *DutyRange `json:",omitempty"`
	// Pending is the inclusive range of records awaiting application at the certified EVM head.
	Pending *DutyRange `json:",omitempty"`
	// Work is the outstanding work the reconstruction accounts for, by name. Zero-valued kinds are omitted.
	Work map[string]uint64 `json:",omitempty"`
}

// Duties is the per-observer completeness report at one committed position.
type Duties struct {
	// Epoch and Round are the committed root block's position the report was derived at.
	Epoch, Round uint64
	Duties       []DutyStatus
}

// recordDutyPageSize bounds each read of the record log.
const recordDutyPageSize = 4096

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
	// Pending are the committed handoffs still awaiting their EVM acknowledgement, by successor body id. Each one is an obligation the
	// contract has to hold: the assignment it installed is reserved and its session open, and a handoff the state names pending that the
	// contract has already acknowledged is a mismatch, not a completion.
	Pending [][32]byte
	// VRReservation binds a pending successor body to its result and acknowledged predecessor in the committed VR state.
	VRReservation VRReservation
	// Awaiting are the closed epochs whose signing liability has no closure yet. The closure is a record of the log, so what custody has to
	// prove is that no closure of one of them is already applied on chain: the proof covers each epoch, and a closure the contract carries
	// while the state still awaits it is a mismatch.
	Awaiting []uint64
}

// VRReservation is the staged primary authorized by the committed Freeze.
type VRReservation struct {
	BodyID, ResultID, Acknowledged [32]byte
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
	for _, p := range src.Pending {
		out.Pending = append(out.Pending, p.BodyID)
	}
	for _, a := range src.Awaiting {
		out.Awaiting = append(out.Awaiting, a.Epoch)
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
	// RecordTip is the identity of the last record the contract consumed. The cursor alone is a length, and two prefixes of one length are
	// indistinguishable; with the tip the consumed position is the prefix the source state commits. Zero when the deployment's contract does
	// not commit a tip, and then a generation whose state commits records can never be reconstructed from it.
	RecordTip [32]byte
	// Pending are the handoffs the contract itself proves, by body id: the assignment is installed and reserved, and its session is open
	// (a reserved handoff whose session is already open is a handoff the contract holds; one it has acknowledged is a contradiction with a
	// state that names it pending).
	Pending []CustodyPending
	// Awaiting is the per-epoch closure the contract proves, by epoch: Closed is false while the log has not carried the closure, and the
	// state must agree.
	Awaiting []CustodyClosure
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

// CustodyPending is what the contract proves of one committed handoff awaiting its acknowledgement: the assignment it installed is
// reserved, its session is open, and the handoff is not yet acknowledged. Reservation and acknowledgement are separate facts, and only the
// first is the one the duty needs: comparing the last acknowledged assignment to a successor body id proves nothing about a reservation.
type CustodyPending struct {
	BodyID      [32]byte
	Reserved    bool
	SessionOpen bool
	Acked       bool
}

// CustodyClosure is what the contract proves of one closed epoch whose closure the state still awaits.
type CustodyClosure struct {
	Epoch  uint64
	Closed bool
}

// CustodyResult is what custody proves of one resolved Election result: its session is no longer open.
type CustodyResult struct {
	ResultID    [32]byte
	SessionOpen bool
}

// VRObservation is what the derivation knows beyond the committed VR state, and none of it is assumed: a checkpoint-started root inherits
// no observer memory, so the first certified publication of an open intent and the witness still owed for a published result have to be
// established before the VR duty can be called reconstructed. A nil VRObservation says nothing is established, which is the honest answer for
// a root that has not derived them; an incumbent's caller passes what its own observer holds.
type VRObservation struct {
	// Source is the observer's verified publication: the result it recorded and the root position whose certified EVM block first showed it.
	// nil means the source is not established at this head.
	Source *VRSource
	// NoIntent reports that the committed head and VR's verified output at its certified EVM state determine that no intent is derivable,
	// without reading the observer's source history. Every root derives that from the same evidence, so a bound view whose intent is no
	// longer derivable needs no source. It never satisfies a staged primary.
	NoIntent bool
	// Awaiting are the witnesses still owed for published results, as the observer persisted them (nil when none is owed).
	Awaiting [][32]byte
	// Gap is the durable replay gap of the store: rounds reached over unexecuted blocks. The first certified observation of a result can be
	// one of them, and then the source is not established.
	Gap *CheckpointReplayGap
	// Backfill is the reconstruction of that gap: the rounds a certified replay has staged, and how far the observer has consumed them. A
	// gap whose backfill is complete is history the observer has seen after all - reconstructed round by round from certificates, not
	// executed - so the duty reads the backfill, never the gap record alone.
	Backfill *SuffixBackfillStatus
	// Backlog is the observer's unacknowledged history: staged observations it has not consumed yet.
	Backlog ReplayStatus
	// ProofGap is the replay range the archive could not prove: observations left out of the queue because no shard certificate showed the
	// chain committed them. An observation the observer never saw cannot be accounted for by any state, so the duty stays backfilling.
	ProofGap *ReplayProofGap
}

// VRSource is one publication the observer verified: the result, the root position whose certified EVM block first showed it, and the
// witness it published with it. It is a fact of the observer's own history, never of the committed state alone.
type VRSource struct {
	Result      [32]byte
	AnchorEpoch uint64
	AnchorRound uint64
}

// Duties derives the completeness of every observer's duty at the store's committed position and stages what it can from the store: the
// record log's missing pages are read into the report, never written (the store's records are the importer's verified prefix). custody may
// be nil, and a generation that projects no source state at all reports each duty as reconstructed with the reason.
func (x *BlockStore) Duties(custody *CustodyFacts, vr *VRObservation) (Duties, error) {
	return x.dutiesAt(x.tree().Root(), custody, vr)
}

func (x *BlockStore) dutiesAt(root *ExecutedBlock, custody *CustodyFacts, vr *VRObservation) (Duties, error) {
	// Use the block's epoch: the old epoch's suffix can reach or pass the next epoch's anchor round.
	control, round := committedControl(root)
	report := Duties{Epoch: root.BlockData.Epoch, Round: round}
	if control == nil {
		return report, nil
	}
	records, err := x.recordsDuty(control.Pos)
	if err != nil {
		return report, fmt.Errorf("reading the record log: %w", err)
	}
	head, block, headKnown := x.certifiedEVMHead(root, control.FrozenParent)
	if vr == nil {
		// Without the observer's own inputs nothing beyond the committed state is established, and the VR duty says so rather than assuming
		// an open intent's source.
		vr = &VRObservation{}
	}
	// a gap record that cannot be read is not the absence of one
	gap, err := x.ReadCheckpointReplayGap()
	if err != nil {
		return report, fmt.Errorf("reading the checkpoint replay position: %w", err)
	}
	if gap != nil && vr.Gap == nil {
		vr.Gap = gap
	}
	if vr.Gap != nil && vr.Backfill == nil {
		vr.Backfill = x.SuffixBackfill()
	}
	if vr.Backlog.Remaining == 0 && len(vr.Backlog.Unverified) == 0 && len(vr.Backlog.FrozenTails) == 0 && !vr.Backlog.Legacy {
		vr.Backlog = replayStatusOf(x)
	}
	var registry *registryDutyHead
	if len(control.VR) != 0 {
		registry = &registryDutyHead{block: block, read: x.Records}
	}
	report.Duties = []DutyStatus{records, VRDuty(control.VR, vr), custodyDutyAt(control.Pos, records, custody, head, headKnown, registry)}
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
	return x.certifiedEVMHead(x.tree().Root(), frozenParent)
}

func (x *BlockStore) certifiedEVMHead(committed *ExecutedBlock, frozenParent []byte) (stateRoot, blockHash [32]byte, ok bool) {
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

// RecordsDuty verifies an already collected record prefix against the committed source state.
func RecordsDuty(pos []byte, page []rootrecords.Record) DutyStatus {
	src, status := recordDutyInput(pos)
	if status.State != "" {
		return status
	}
	if uint64(len(page)) > src.Count {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the store holds %d records of a state that commits %d", len(page), src.Count)
		return status
	}
	if err := rootrecords.VerifyAfter(nil, page); err != nil {
		return badRecordPage(status, err)
	}
	var tip [32]byte
	if len(page) != 0 {
		tip = page[len(page)-1].ID
	}
	return recordDutyProgress(src, status, uint64(len(page)), tip)
}

func recordDutyInput(pos []byte) (rootrecords.State, DutyStatus) {
	status := DutyStatus{Kind: DutyRecords}
	if len(pos) == 0 {
		// A generation that does not project records (a pre-P85 chain) owes no such duty: this is a fact of the configuration, not a gap.
		status.State, status.Detail = DutyReconstructed, "the generation projects no P85 source state"
		return rootrecords.State{}, status
	}
	src, err := rootrecords.DecodeState(pos)
	if err != nil {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the committed source state does not decode: %v", err)
		return src, status
	}
	status.Work = map[string]uint64{
		"records":           src.Count,
		"pendingAcks":       uint64(len(src.Pending)),
		"closures":          uint64(len(src.Awaiting)),
		"retirements":       uint64(len(src.Retired)),
		"holderRetirements": uint64(len(src.HolderRetired)),
		"resolvedElections": uint64(len(src.Resolved)),
	}
	return src, status
}

func badRecordPage(status DutyStatus, err error) DutyStatus {
	status.State = DutyMissing
	status.Detail = fmt.Sprintf("the retained prefix does not verify: %v", err)
	return status
}

func recordDutyProgress(src rootrecords.State, status DutyStatus, count uint64, tip [32]byte) DutyStatus {
	if count < src.Count {
		status.State = DutyBackfilling
		status.Missing = &DutyRange{From: count, To: src.Count - 1}
		status.Detail = fmt.Sprintf("the retained prefix ends at %d of %d records", count, src.Count)
		return status
	}
	if tip != src.Tip {
		status.State = DutyMissing
		status.Detail = fmt.Sprintf("the prefix ends at %x, the state commits %x", tip, src.Tip)
		return status
	}
	status.State = DutyReconstructed
	status.Detail = fmt.Sprintf("%d records, tip %x", src.Count, src.Tip)
	return status
}

// recordsDuty verifies the append-only log a page at a time. Cached links let a later derivation start at the first unread record.
// Only a prefix that reaches the count and tip of this committed state completes the duty.
func (x *BlockStore) recordsDuty(pos []byte) (DutyStatus, error) {
	src, status := recordDutyInput(pos)
	if status.State != "" {
		return status, nil
	}
	var next uint64
	var tip [32]byte
	prev := x.recordDutyTip.Load()
	if prev != nil && prev.Index < src.Count {
		next, tip = prev.Index+1, prev.ID
	} else {
		// A status read may still hold an older snapshot. Verify that prefix without replacing newer progress.
		prev = nil
	}
	for next < src.Count {
		want := int(min(src.Count-next, recordDutyPageSize))
		page, err := x.Records(next, want)
		if err != nil {
			return status, err
		}
		if len(page) == 0 {
			break
		}
		if len(page) > want {
			return badRecordPage(status, fmt.Errorf("received %d records for a request of %d", len(page), want)), nil
		}
		if err := rootrecords.VerifyAfter(prev, page); err != nil {
			return badRecordPage(status, err), nil
		}
		last := page[len(page)-1]
		last.Data = nil // VerifyAfter only needs the index, ID and anchors of the previous record.
		prev = &last
		next, tip = last.Index+1, last.ID
		for current := x.recordDutyTip.Load(); current == nil || current.Index < last.Index; current = x.recordDutyTip.Load() {
			if x.recordDutyTip.CompareAndSwap(current, prev) {
				break
			}
		}
	}
	return recordDutyProgress(src, status, next, tip), nil
}

// VRDuty decodes the root's validator-registry state and reconciles it against what the observer has actually established: the acknowledged
// result, the staged primary and the open intent are committed by the boundary's control digest, but the source behind an open intent — the
// first certified publication — and the witness a published result still owes are facts of the observer's own history, and a root started at
// a boundary inherits neither. While either is unaccounted for, or while the observer's history is incomplete (a durable replay gap or a
// staged backlog), the duty is missing or backfilling, never reconstructed.
func VRDuty(raw []byte, obs *VRObservation) DutyStatus {
	status := DutyStatus{Kind: DutyVR}
	if obs == nil {
		obs = &VRObservation{}
	}
	if len(raw) == 0 {
		status.State, status.Detail = DutyReconstructed, "the generation projects no validator-registry source"
		// The gap is a fact of the store, not of the registry, and this duty is the only one that reports it: the rounds this root passed over
		// can carry votes of another holder of its key, and nothing has judged them while the gap is open.
		replayGapOpen(&status, obs)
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
	// Replay an older binary staged without the certified-parent judgment: whatever the observer consumed from it (its cursor, sources and
	// awaited witnesses) is unjudged, so nothing it established counts; the follower is re-imported into a fresh store.
	if obs.Backlog.Legacy {
		status.State = DutyMissing
		status.Detail += "; the store holds duty replay an older binary staged without certified parent links: re-import into a fresh store"
		return status
	}
	// An open intent is outstanding work whose source has to be established: without it the observer cannot say which certified block made the
	// result publishable, and the expiry rule reads exactly that. A staged primary additionally has to be the publication the observer saw.
	// A bound view (OpenUCTime set) whose intent the committed evidence shows is no longer derivable has no source to establish: every root
	// derives no intent there, and a later head that makes one derivable again asks for its source.
	if vr.OpenUCTime != 0 && vr.StagedBody == ([32]byte{}) && obs.Source == nil && obs.NoIntent {
		status.Detail += "; the bound view's intent is not derivable over the committed state"
	} else if vr.OpenUCTime != 0 || vr.StagedBody != ([32]byte{}) {
		if obs.Source == nil {
			status.State = DutyMissing
			if vr.StagedBody != ([32]byte{}) {
				status.Detail += "; the staged result's first certified publication is not established"
			} else {
				status.Detail += "; the open intent's first certified publication is not established"
			}
			return status
		}
		if vr.StagedBody != ([32]byte{}) && obs.Source.Result != vr.StagedResult {
			status.State = DutyMissing
			status.Detail += fmt.Sprintf("; the observer published %x, the staged primary's result is %x", obs.Source.Result, vr.StagedResult)
			return status
		}
	}
	if len(obs.Awaiting) > 0 {
		status.State = DutyMissing
		status.Detail += fmt.Sprintf("; %d published result(s) still owe their witness, the first %x", len(obs.Awaiting), obs.Awaiting[0])
		return status
	}
	// Incomplete history: the observer cannot be said to have seen every certified observation the parity needs. A gap is reported by range
	// (it is work a replay can still fill), a staged backlog by the rounds it holds.
	if replayGapOpen(&status, obs) {
		return status
	}
	if obs.ProofGap != nil {
		// The archive carried part of the history without a certificate for it: the observer never saw those rounds, and no committed state
		// names what it would have seen. This is work a proved replay can still fill, so it is backfilling by range, not a refusal.
		status.State = DutyBackfilling
		status.Missing = &DutyRange{FromEpoch: obs.ProofGap.FromEpoch, From: obs.ProofGap.FromRound, ToEpoch: obs.ProofGap.ToEpoch, To: obs.ProofGap.ToRound}
		status.Detail += fmt.Sprintf("; the replay of %s is not proved, so those observations were not consumed", obs.ProofGap)
		return status
	}
	if obs.Backlog.Remaining > 0 {
		status.State = DutyBackfilling
		status.Missing = &DutyRange{FromEpoch: obs.Backlog.FromEpoch, From: obs.Backlog.From, ToEpoch: obs.Backlog.ToEpoch, To: obs.Backlog.To}
		status.Detail += fmt.Sprintf("; %d staged observations are not consumed yet", obs.Backlog.Remaining)
		return status
	}
	// A range the import could not verify round by round is not history: it is withheld from the observer, and the duty reports it as
	// outstanding work rather than counting it as observed.
	for _, u := range obs.Backlog.Unverified {
		status.State = DutyBackfilling
		status.Missing = &DutyRange{FromEpoch: u.FromEpoch, From: u.FromRound, ToEpoch: u.ToEpoch, To: u.ToRound}
		status.Detail += fmt.Sprintf("; %d observations between (%d,%d) and (%d,%d) carry no per-round proof yet", u.Count, u.FromEpoch, u.FromRound, u.ToEpoch, u.ToRound)
		return status
	}
	// An old epoch's tail after its accounted sealed snapshot repeats that snapshot's shard state (the committed handoff suffix): it can
	// neither create a publication nor hide a witness, so it is reported and does not keep the duty outstanding.
	for _, f := range obs.Backlog.FrozenTails {
		if f.Empty() {
			// the next epoch's anchor round is at or below the position: the crossing left no round of the old epoch out
			continue
		}
		status.Detail += fmt.Sprintf("; epoch %d's frozen tail [%d,%d] after its sealed snapshot is not replayed", f.FromEpoch, f.FromRound, f.ToRound)
	}
	return status
}

// replayGapOpen reports whether a replay gap is not reconstructed and consumed yet, and names it as the duty's outstanding work, by range.
func replayGapOpen(status *DutyStatus, obs *VRObservation) bool {
	if obs.Gap == nil || obs.Backfill.Complete() {
		return false
	}
	status.State = DutyBackfilling
	toEpoch, to := obs.Gap.top()
	fromEpoch, from := obs.Gap.BelowEpoch, obs.Gap.Below+1
	if fromEpoch == 0 {
		fromEpoch = toEpoch
	}
	if b := obs.Backfill; b != nil && b.Consumed > 0 && !posBefore(b.ConsumedEpoch, b.Consumed, fromEpoch, from) {
		fromEpoch, from = b.ConsumedEpoch, b.Consumed+1
	}
	status.Missing = &DutyRange{FromEpoch: fromEpoch, From: from, ToEpoch: toEpoch, To: to}
	status.Detail += fmt.Sprintf("; the rounds after %s through %s were reached over unexecuted blocks", positionText(obs.Gap.BelowEpoch, obs.Gap.Below),
		positionText(toEpoch, to))
	if b := obs.Backfill; b != nil && b.Replayed > 0 {
		status.Detail += fmt.Sprintf(", and the certified replay covers them through %s", positionText(b.ReplayedEpoch, b.Replayed))
	}
	return true
}

// replayStatusOf reports the store's observer backlog, empty when the store keeps no queue.
func replayStatusOf(x *BlockStore) ReplayStatus {
	status, err := x.ReplayStatus(64)
	if err != nil {
		return ReplayStatus{}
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
	return custodyDutyAt(pos, status, custody, head, headKnown, nil)
}

// Only the committed store can bind a registry proof to both its block and the retained suffix.
func custodyDutyAt(pos []byte, status DutyStatus, custody *CustodyFacts, head [32]byte, headKnown bool, registry *registryDutyHead) DutyStatus {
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
		if outstanding == 0 && keys.Keys() == 0 && (registry == nil || src.Count == 0) {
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
	if registry != nil && (src.Count != 0 || outstanding != 0 || keys.Keys() != 0) {
		if !headKnown || head == ([32]byte{}) || registry.block == ([32]byte{}) || custody.BlockHash != registry.block || custody.Layout != CustodyLayoutRegistry {
			duty.State, duty.Detail = DutyMissing, "no registry proof at the certified EVM block"
			return duty
		}
		if (custody.RecordCursor == 0) != (custody.RecordTip == ([32]byte{})) {
			duty.State, duty.Detail = DutyMissing, "the registry cursor and tip disagree about the empty prefix"
			return duty
		}
	}
	if custody.RecordCursor > src.Count {
		duty.State = DutyMissing
		duty.Detail = fmt.Sprintf("custody consumed %d records of a log that commits %d", custody.RecordCursor, src.Count)
		return duty
	}
	if custody.RecordCursor < src.Count && registry == nil {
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
	var pending *DutyRange
	var waiting map[CustodyKey]bool
	if custody.RecordCursor < src.Count {
		waiting, err = registry.pendingRetirements(src, custody)
		if err != nil {
			duty.State, duty.Detail = DutyMissing, err.Error()
			return duty
		}
		pending = &DutyRange{From: custody.RecordCursor, To: src.Count - 1}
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
		if wantApplied := !waiting[want]; got.Retired != wantApplied {
			duty.State = DutyMissing
			duty.Detail = fmt.Sprintf("the contract has not applied the retirement of (%d,%d)", want.ID, want.Generation)
			if got.Retired {
				duty.Detail = fmt.Sprintf("the contract already applied outstanding retirement (%d,%d)", want.ID, want.Generation)
			}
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
		return custodyObligations(duty, src, keys, custody, pending)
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
	return custodyObligations(duty, src, keys, custody, nil)
}

// custodyObligations is the part of the custody duty that is about the obligations a valid proof can still leave unproven: the identity of
// the consumed prefix (the cursor is a length, two prefixes of one length are indistinguishable, and the obligations the log carries could
// have been applied from a log this root never committed), and each committed handoff the state names as awaiting its acknowledgement.
func custodyObligations(duty DutyStatus, src rootrecords.State, keys CustodyObligations, custody *CustodyFacts, pending *DutyRange) DutyStatus {
	switch {
	case pending != nil:
		// The retained suffix already linked the proven prefix to src.Tip.
	case src.Count == 0:
		// No record to bind: an empty prefix has one identity.
	case custody.RecordTip == ([32]byte{}):
		duty.State = DutyMissing
		duty.Detail += "; the contract proves the consumed count, not the identity of the prefix (no record tip)"
		return duty
	case custody.RecordTip != src.Tip:
		duty.State = DutyMissing
		duty.Detail += fmt.Sprintf("; the contract consumed the prefix ending %x, the state commits %x", custody.RecordTip, src.Tip)
		return duty
	}
	held := make(map[[32]byte]CustodyPending, len(custody.Pending))
	for _, p := range custody.Pending {
		held[p.BodyID] = p
	}
	for _, body := range keys.Pending {
		proof, ok := held[body]
		if !ok {
			duty.State = DutyMissing
			duty.Detail += fmt.Sprintf("; no custody proof for the pending handoff %x", body)
			return duty
		}
		if proof.Acked {
			duty.State = DutyMissing
			duty.Detail += fmt.Sprintf("; the contract has acknowledged the handoff %x the state still names pending", body)
			return duty
		}
		if !proof.Reserved || !proof.SessionOpen {
			duty.State = DutyMissing
			duty.Detail += fmt.Sprintf("; the contract holds no reserved, open assignment for the pending handoff %x (reserved %t, session open %t)",
				body, proof.Reserved, proof.SessionOpen)
			return duty
		}
	}
	closures := make(map[uint64]bool, len(custody.Awaiting))
	for _, c := range custody.Awaiting {
		closures[c.Epoch] = c.Closed
	}
	for _, epoch := range keys.Awaiting {
		closed, ok := closures[epoch]
		if !ok {
			duty.State = DutyMissing
			duty.Detail += fmt.Sprintf("; no custody proof for the closure of epoch %d", epoch)
			return duty
		}
		if closed {
			duty.State = DutyMissing
			duty.Detail += fmt.Sprintf("; the contract already carries the closure of epoch %d the state still awaits", epoch)
			return duty
		}
	}
	if pending != nil {
		duty.State, duty.Pending = DutyPending, pending
		duty.Detail += fmt.Sprintf(", verified records %s await application", duty.Pending)
		return duty
	}
	duty.State = DutyReconstructed
	return duty
}

// DutiesOrZero is Duties without the error: for an observer that records a report and must not fail the commit it observes.
func (x *BlockStore) DutiesOrZero() []DutyStatus {
	report, err := x.Duties(nil, nil)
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
