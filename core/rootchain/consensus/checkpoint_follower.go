package consensus

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	handoffstate "github.com/unicitynetwork/bft-core/core/handoff/state"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
	"github.com/unicitynetwork/bft-go-base/types"
)

var ErrCheckpointSigningDisabled = errors.New("signing disabled for checkpoint follower")

// checkpointFollowerSigner contains no key, including for the operator
// endorsement paths that use the signer directly.
type checkpointFollowerSigner struct{}

func (checkpointFollowerSigner) SignBytes([]byte) ([]byte, error) {
	return nil, ErrCheckpointSigningDisabled
}

func (checkpointFollowerSigner) SignHash([]byte) ([]byte, error) {
	return nil, ErrCheckpointSigningDisabled
}

func (checkpointFollowerSigner) MarshalPrivateKey() ([]byte, error) {
	return nil, ErrCheckpointSigningDisabled
}

func (checkpointFollowerSigner) Verifier() (abcrypto.Verifier, error) {
	return nil, ErrCheckpointSigningDisabled
}

func (x *ConsensusManager) IsCheckpointFollower() bool {
	return x.checkpointEntry != ([32]byte{})
}

// CheckpointStatus reports the installed follower's verified position. The
// peer QC is absent at an epoch anchor until a successor QC is verified.
// Duties is the reconstruction's per-observer completeness report (PR 2): a
// duty that cannot be accounted for from the state the boundary committed
// names what it is missing, and voting stays closed on it.
type CheckpointStatus struct {
	Boundary string `json:"boundaryEntryId"`
	Epoch    uint64 `json:"epoch"`
	Round    uint64 `json:"round"`
	// ContiguousRound is the last round this root reached by executing every block in order. A recovery into a peer's committed head can
	// pass over blocks the message did not carry: Round then runs ahead of ContiguousRound and RecoveryJumps counts how often it has.
	// ContiguousEpoch is the epoch of ContiguousRound, which can be an earlier epoch than Epoch: two epochs' rounds are not ordered.
	ContiguousEpoch uint64               `json:"contiguousEpoch,omitempty"`
	ContiguousRound uint64               `json:"contiguousRound"`
	RecoveryJumps   uint64               `json:"recoveryJumps"`
	PeerQC          *drctypes.QuorumCert `json:"highestVerifiedPeerQc"`
	Signing         string               `json:"signing"`
	Duties          storage.Duties       `json:"duties"`
	// Replay is the observer's historical backlog: observations staged from the duty replay inputs that the observer has not acknowledged
	// yet. A staged backlog is bounded work in progress, and a duty that needs history stays backfilling until it drains.
	Replay storage.ReplayStatus `json:"replay"`
	// Voting is the signer custody and checkpoint-voting gate of a root started with custody: the first missing prerequisite, if any.
	Voting *VotingStatus `json:"voting,omitempty"`
	// ReplayProofGap names the replay range the import could not prove: observations the archive carried without a shard certificate. The
	// observer never consumed them, so a duty that needs that history reports backfilling on the range until a proved replay arrives.
	ReplayProofGap *storage.ReplayProofGap `json:"replayProofGap,omitempty"`
	// Backfill reports the rounds a peer's commit QC carried this root over and how far their reconstruction got. The gap is closed for the
	// observer's duty only when every one of those rounds was replayed from certificates and consumed in order; ContiguousRound still stops
	// at the gap, because the blocks themselves were not executed.
	Backfill *storage.SuffixBackfillStatus `json:"backfill,omitempty"`
	// BackfillAttempt is the local outcome of the latest reconstruction attempt: empty when the last attempt staged the whole range, and
	// otherwise the reason it could not (a source that could not answer, or an observation it could not prove).
	BackfillAttempt string `json:"backfillAttempt,omitempty"`
	// BackfillSources are the roots that reconstruction can ask at this moment. Absent on a root that did not start from a checkpoint.
	BackfillSources *SuffixSourcesStatus `json:"backfillSources,omitempty"`
}

// CustodyProver proves what the custody contract holds at the EVM state and block the committed head certifies: its consumed record cursor
// and the per-key facts of every obligation the source state names. A checkpoint follower of a coupled EVM chain installs one over
// --pos-evm-rpc; nothing else may stand in for it, because neither the operator nor a peer can assert a cursor.
type CustodyProver interface {
	ProveCustody(ctx context.Context, stateRoot, blockHash [32]byte, want storage.CustodyObligations) (storage.CustodyFacts, error)
}

// SetCustodyProver installs the certified-state reader the custody duty is reconciled against.
func (x *ConsensusManager) SetCustodyProver(p CustodyProver) {
	x.dutiesMu.Lock()
	x.custodyProver = p
	x.custodyProvenHead, x.custodyFailedHead = custodyProofPosition{}, custodyProofPosition{}
	x.dutiesMu.Unlock()
}

// SetCustodyFacts supplies the certified EVM state proof the custody duty is reconciled against, and re-derives the report. A checkpoint
// follower may follow with the duty missing; supplying the proof cannot make it wrong, only complete. With a CustodyProver installed the
// supplied facts are not used: only the reader's proof of the head's current obligations counts.
func (x *ConsensusManager) SetCustodyFacts(f *storage.CustodyFacts) {
	x.dutiesMu.Lock()
	x.custodyFacts = f
	x.custodyProvenHead = custodyProofPosition{}
	x.dutiesMu.Unlock()
}

// custodyProveTimeout bounds one proof of a head, custodyProveCooldown bounds how often a head whose proof failed is tried again: a status
// endpoint polled by an operator must not turn into a stream of eth_getProof calls. A new certified head is proven at once.
//
// custodyHeadRace is the paired execution client's import lag: it executes a block a round or two after the root certifies it, so the
// head's certified block may not be readable yet when the head commits. A failed read is retried within the proof, custodyHeadRetries
// times, before the head counts as failed; a miss is never latched, the duty only stays missing meanwhile. The client usually has the block
// within milliseconds of its certificate, and this root cannot vote on the new head before the proof, so the first retries come quickly:
// custodyHeadPoll, then twice as long each time, up to custodyHeadRace.
var (
	custodyProveTimeout  = 5 * time.Second
	custodyProveCooldown = 10 * time.Second
	custodyHeadPoll      = 50 * time.Millisecond
	custodyHeadRace      = 400 * time.Millisecond
	custodyHeadRetries   = 7
)

// checkpointDutyHead is implemented by the live store for consensus and by a fixed committed view for status.
type checkpointDutyHead interface {
	CommittedControl() (*handoffstate.ControlState, uint64)
	CertifiedEVMHead(frozenParent []byte) (stateRoot, blockHash [32]byte, ok bool)
	CommittedVRQuery() (storage.VRIntentQuery, bool, error)
	Duties(*storage.CustodyFacts, *storage.VRObservation) (storage.Duties, error)
}

// custodyFactsAtHead returns the custody facts proven at the committed head's certified EVM state, proving them with the installed reader
// when they are absent or stale. A failed read is not fatal here: the duty stays missing and the read is retried after the cooldown.
func (x *ConsensusManager) custodyFactsAtHead(store checkpointDutyHead) *storage.CustodyFacts {
	x.dutiesMu.Lock()
	cached, proven, prover := x.custodyFacts, x.custodyProvenHead, x.custodyProver
	x.dutiesMu.Unlock()
	if prover == nil {
		return cached
	}
	control, _ := store.CommittedControl()
	if control == nil {
		return cached
	}
	stateRoot, blockHash, ok := store.CertifiedEVMHead(control.FrozenParent)
	if !ok || blockHash == ([32]byte{}) {
		// Without a certified EVM block there is nothing to prove against, and a stale proof must not be presented as this head's.
		x.log.Warn("the custody duty cannot be proven: the committed head names no certified EVM block")
		return nil
	}
	want, err := storage.CustodyObligationsOf(control.Pos)
	if err != nil {
		return nil
	}
	if len(control.VR) != 0 && len(want.Pending) == 1 {
		vr, err := rootregistry.DecodeRootState(control.VR)
		if err != nil {
			return nil
		}
		if vr.StagedBody == want.Pending[0] {
			want.VRReservation = storage.VRReservation{BodyID: vr.StagedBody, ResultID: vr.StagedResult, Acknowledged: vr.Acknowledged}
		}
	}
	encoded, err := types.Cbor.Marshal(want)
	if err != nil {
		return nil
	}
	pos := custodyProofPosition{root: stateRoot, block: blockHash, obligations: sha256.Sum256(encoded)}
	if cached != nil && cached.Present && proven == pos {
		return cached
	}
	return x.proveCustodyHead(prover, pos, want)
}

// A root commit can change the obligations while still certifying the same EVM block.
type custodyProofPosition struct {
	root, block, obligations [32]byte
}

// proveCustodyHead proves the custody facts at one certified head, retrying through the head race; nil when the head's proof failed, or
// failed within the cooldown. The cooldown follows a failed read of this head only: a new certified head is proven at once, because the
// voting gate asks for the duties at every committed position and a proof of the previous head is not one of this head.
func (x *ConsensusManager) proveCustodyHead(prover CustodyProver, head custodyProofPosition, want storage.CustodyObligations) *storage.CustodyFacts {
	stateRoot, blockHash := head.root, head.block
	x.dutiesMu.Lock()
	if x.custodyFailedHead == head && time.Since(x.custodyFailedAt) < custodyProveCooldown {
		x.dutiesMu.Unlock()
		return nil
	}
	refreshes := x.custodyRefreshes
	x.dutiesMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), custodyProveTimeout)
	defer cancel()
	facts, err := prover.ProveCustody(ctx, stateRoot, blockHash, want)
	wait := custodyHeadPoll
	for try := 0; err != nil && try < custodyHeadRetries && ctx.Err() == nil; try++ {
		wait = min(wait, custodyHeadRace)
		// the head race: the execution client has not imported the just-certified block yet
		select {
		case <-ctx.Done():
		case <-time.After(wait):
			facts, err = prover.ProveCustody(ctx, stateRoot, blockHash, want)
			wait *= 2
		}
	}
	if err != nil {
		// The duty stays missing and this head is tried again after the cooldown (a newer head at once); the error is what tells an
		// operator whether the chain or the deployment is at fault. If the observer advanced meanwhile, the derivation it asked for tries
		// again at once.
		x.dutiesMu.Lock()
		if x.custodyRefreshes == refreshes {
			x.custodyFailedAt, x.custodyFailedHead = time.Now(), head
		}
		x.dutiesMu.Unlock()
		x.log.Warn("the custody facts could not be proven at the head's certified EVM state", "err", err, "stateRoot", stateRoot, "block", blockHash)
		return nil
	}
	facts.Present, facts.StateRoot, facts.BlockHash = true, stateRoot, blockHash
	x.dutiesMu.Lock()
	x.custodyFacts, x.custodyProvenHead = &facts, head
	x.dutiesMu.Unlock()
	return &facts
}

// vrSourceAtHead reads the verified publication bound to a staged Freeze, or derives the source of the current open intent.
func vrSourceAtHead(head checkpointDutyHead, intents storage.VRIntents) *storage.VRSource {
	if intents == nil {
		return nil
	}
	control, _ := head.CommittedControl()
	if control == nil || len(control.VR) == 0 {
		return nil
	}
	vrState, err := rootregistry.DecodeRootState(control.VR)
	if err != nil {
		return nil
	}
	if vrState.StagedBody != ([32]byte{}) {
		// The committed Freeze binds this result to its staged body. At the successor anchor the old backoff is still in the
		// control state, so deriving a successor intent is neither necessary nor possible here.
		publications, ok := intents.(storage.VRPublications)
		if !ok {
			return nil
		}
		stateRoot, blockHash, certified := head.CertifiedEVMHead(control.FrozenParent)
		if !certified {
			return nil
		}
		source, found := publications.VerifiedPublication(vrState.StagedResult, stateRoot, blockHash)
		if !found || source.Result != vrState.StagedResult || source.AnchorRound == 0 {
			return nil
		}
		return &source
	}
	if vrState.OpenUCTime == 0 {
		return nil
	}
	q, ok, err := head.CommittedVRQuery()
	if err != nil || !ok || q.Root == nil {
		return nil
	}
	intent, found, err := intents.Intent(q)
	// The result is the verified source's, not the PoP request's: standing consent derives intents without a PoP request.
	if err != nil || !found || intent.Result == ([32]byte{}) {
		return nil
	}
	return &storage.VRSource{Result: intent.Result, AnchorRound: intent.AnchorRound}
}

// vrNoIntentAtHead reports that the committed head binds a view (OpenUCTime set, nothing staged) whose intent the committed evidence shows
// is not derivable: what every root derives there, without the observer's source history. Anything else, including an unavailable read, is
// false and leaves the duty to the source.
func vrNoIntentAtHead(head checkpointDutyHead, intents storage.VRIntents) bool {
	absence, ok := intents.(storage.VRIntentAbsence)
	if !ok {
		return false
	}
	control, _ := head.CommittedControl()
	if control == nil || len(control.VR) == 0 {
		return false
	}
	vrState, err := rootregistry.DecodeRootState(control.VR)
	if err != nil || vrState.OpenUCTime == 0 || vrState.StagedBody != ([32]byte{}) {
		return false
	}
	q, ok, err := head.CommittedVRQuery()
	if err != nil || !ok || q.Root == nil {
		return false
	}
	return absence.IntentAbsent(q)
}

// vrObservationAt is the observer's source evidence at the committed head: the verified source, or the committed proof that no intent
// needs one.
func vrObservationAt(head checkpointDutyHead, intents storage.VRIntents) (*storage.VRSource, bool) {
	if source := vrSourceAtHead(head, intents); source != nil {
		return source, false
	}
	return nil, vrNoIntentAtHead(head, intents)
}

// vrAwaiting is the observer's durable pending-publication set, empty when the generation keeps none.
func vrAwaiting(intents storage.VRIntents) [][32]byte {
	a, ok := intents.(storage.VRAwaiting)
	if !ok {
		return nil
	}
	return a.AwaitingResults()
}

// CheckpointDuties derives the completeness of every observer's duty at the committed position. It reads the retained record log in pages
// through the committed count and reports any missing records as a range.
func (x *ConsensusManager) CheckpointDuties() storage.Duties {
	return x.checkpointDutiesOf(x.blockStore())
}

func (x *ConsensusManager) checkpointDutiesOf(store *storage.BlockStore) storage.Duties {
	return x.checkpointDutiesAt(store, store)
}

func (x *ConsensusManager) checkpointDutiesAt(store *storage.BlockStore, head checkpointDutyHead) storage.Duties {
	facts := x.custodyFactsAtHead(head)
	var intents storage.VRIntents
	if services := store.PosServices(); services != nil && services.Registry != nil {
		intents = services.Registry.Intents
	}
	source, noIntent := vrObservationAt(head, intents)
	report, err := head.Duties(facts, &storage.VRObservation{Source: source, NoIntent: noIntent, Awaiting: vrAwaiting(intents), ProofGap: store.ReplayProofGap(),
		Backfill: store.SuffixBackfill()})
	if err != nil {
		return storage.Duties{Duties: []storage.DutyStatus{{Kind: storage.DutyRecords, State: storage.DutyMissing,
			Detail: fmt.Sprintf("deriving the duties failed: %v", err)}}}
	}
	return report
}

// CheckpointObservations exports the duty replay inputs of a root position range: every certified EVM observation this root committed
// between from and to, in commit order and with repeats, as one bounded set. It is what an archive carries so a root started at a later
// boundary can feed its observer the history instead of starting blind, and it is the same object the importer stages and validates.
//
// The export is bounded by the replay bound and by what the root has committed: a set that reaches past the committed position would name
// observations this root never made, and one longer than a replay stages would be refused on import anyway. A store that retains no
// observation history cannot serve it at all, which is an error rather than a shorter set.
func (x *ConsensusManager) CheckpointObservations(fromEpoch, fromRound, toEpoch, toRound uint64) (storage.ReplayInputs, error) {
	var out storage.ReplayInputs
	store := x.blockStore()
	epoch, round := store.CommittedPosition()
	if err := replayExportRange(fromEpoch, fromRound, toEpoch, toRound, epoch, round); err != nil {
		return out, err
	}
	inputs, err := store.ObservationHistory(fromEpoch, fromRound, toEpoch, toRound, storage.MaxReplayInputs)
	if err != nil {
		return out, err
	}
	if len(inputs) == 0 {
		return out, fmt.Errorf("%w: no observation between (%d,%d) and (%d,%d)", storage.ErrObservationHistory, fromEpoch, fromRound, toEpoch, toRound)
	}
	out = storage.ReplayInputs{Epoch: toEpoch, Round: toRound, Inputs: inputs}
	if err := out.Validate(); err != nil {
		// The last input has to be the position the set names: an export whose range ends between two observations, or in a gap, is
		// refused here rather than by whoever imports it.
		return storage.ReplayInputs{}, err
	}
	return out, nil
}

// replayExportRange is the bound an export satisfies before anything is read: a named epoch on both sides, and an end at or below the
// committed position, because a set that reaches past it would name observations this root never made.
func replayExportRange(fromEpoch, fromRound, toEpoch, toRound, committedEpoch, committedRound uint64) error {
	if fromEpoch == 0 || toEpoch == 0 {
		return fmt.Errorf("%w: the range names an epoch", storage.ErrObservationHistory)
	}
	if toEpoch > committedEpoch || (toEpoch == committedEpoch && toRound > committedRound) {
		return fmt.Errorf("%w: the range ends at (%d,%d), past the committed (%d,%d)", storage.ErrObservationHistory, toEpoch, toRound, committedEpoch, committedRound)
	}
	return nil
}

// dutyKinds are the observer duties a complete report names, each exactly once.
var dutyKinds = []storage.DutyKind{storage.DutyRecords, storage.DutyVR, storage.DutyCustody}

// Only this exact result allows ordinary consensus with outstanding imports.
// Readiness and VR statements still require a nil result.
type pendingApplication struct{ records storage.DutyRange }

func (p pendingApplication) Error() string {
	return fmt.Sprintf("custody: verified records %s await application", p.records)
}

// dutiesComplete is nil exactly when the report names every observer duty once, each reconstructed. A missing kind is incomplete: a report
// that does not mention a duty has not accounted for it.
func dutiesComplete(report storage.Duties) error {
	seen := map[storage.DutyKind]storage.DutyStatus{}
	for _, d := range report.Duties {
		if _, dup := seen[d.Kind]; dup {
			return fmt.Errorf("the duty report names %s twice", d.Kind)
		}
		seen[d.Kind] = d
	}
	var pending error
	for _, kind := range dutyKinds {
		d, ok := seen[kind]
		switch {
		case !ok:
			return fmt.Errorf("%s: not derived", kind)
		case kind == storage.DutyCustody && d.State == storage.DutyPending && d.Missing == nil &&
			d.Pending != nil && d.Pending.From <= d.Pending.To && d.Pending.FromEpoch == 0 && d.Pending.ToEpoch == 0:
			pending = pendingApplication{*d.Pending}
		case d.State != storage.DutyReconstructed || d.Pending != nil || d.Missing != nil:
			if d.Missing != nil {
				return fmt.Errorf("%s: %s %s: %s", kind, d.State, d.Missing, d.Detail)
			}
			return fmt.Errorf("%s: %s: %s", kind, d.State, d.Detail)
		}
	}
	if len(seen) != len(dutyKinds) {
		return fmt.Errorf("the duty report names %d duties, %d expected", len(seen), len(dutyKinds))
	}
	return pending
}

// replayStatus reports the observer's backlog without failing a status read: a store that keeps no queue has no backlog.
func replayStatus(store *storage.BlockStore) storage.ReplayStatus {
	status, err := store.ReplayStatus(64)
	if err != nil {
		return storage.ReplayStatus{}
	}
	return status
}

func (x *ConsensusManager) CheckpointStatus() CheckpointStatus {
	store := x.blockStore()
	view := store.CheckpointView()
	epoch, committed := view.CommittedPosition()
	round := committed
	qc := view.HighQC()
	if qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != epoch {
		qc = nil
	} else {
		round = max(round, qc.GetRound())
	}
	var boundary [32]byte
	signing := "enabled"
	if x.IsCheckpointFollower() {
		// Both are the store's own markers: an incumbent has neither, and reports its duties without a boundary.
		boundary, signing = x.checkpointEntry, "disabled (checkpoint start)"
	}
	// A store that never jumped is contiguous with its committed position: an installed boundary was verified before it was published, and
	// every round above it was executed in order. One that jumped says where its contiguous progress stopped, and the record outlives a
	// restart. The contiguous position is the store's committed round, not the reported one: the report also names the highest verified QC,
	// which can be a round ahead of what this root has committed.
	// Both are positions: the gap can start in an epoch before the committed one, at a round above the committed round.
	contiguousEpoch, contiguous, jumps := epoch, committed, uint64(0)
	if gap := store.CheckpointReplayGap(); gap != nil {
		jumps = gap.Gaps
		belowEpoch := gap.BelowEpoch
		if belowEpoch == 0 {
			belowEpoch = epoch // a record written before it named its epoch
		}
		if belowEpoch < epoch || belowEpoch == epoch && gap.Below < committed {
			contiguousEpoch, contiguous = belowEpoch, gap.Below
		}
	}
	voting := x.checkpointVotingAt(store, view)
	switch {
	case voting != nil && voting.Voting:
		signing = "enabled (signer custody, checkpoint voting gate open)"
	case voting != nil:
		signing = "follower (signer custody, voting closed: " + voting.Missing + ")"
	}
	return CheckpointStatus{
		Boundary: hex.EncodeToString(boundary[:]), Epoch: epoch, Round: round, ContiguousEpoch: contiguousEpoch, ContiguousRound: contiguous,
		RecoveryJumps: jumps, PeerQC: qc, Signing: signing, Duties: x.checkpointDutiesAt(store, view),
		Replay: replayStatus(store), Backfill: store.SuffixBackfill(), BackfillAttempt: x.backfillAttempt(), Voting: voting,
		BackfillSources: x.suffixSourcesStatus(),
	}
}
