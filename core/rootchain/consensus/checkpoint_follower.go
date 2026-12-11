package consensus

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"

	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"

	abcrypto "github.com/unicitynetwork/bft-go-base/crypto"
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
	x.dutiesMu.Unlock()
}

// SetCustodyFacts supplies the certified EVM state proof the custody duty is reconciled against, and re-derives the report. A checkpoint
// follower may follow with the duty missing; supplying the proof cannot make it wrong, only complete.
func (x *ConsensusManager) SetCustodyFacts(f *storage.CustodyFacts) {
	x.dutiesMu.Lock()
	x.custodyFacts = f
	x.dutiesMu.Unlock()
}

// custodyProveTimeout bounds one certified-state read, and custodyProveCooldown bounds how often a failing read is retried: a status
// endpoint polled by an operator must not turn into a stream of eth_getProof calls.
const (
	custodyProveTimeout  = 5 * time.Second
	custodyProveCooldown = 10 * time.Second
)

// custodyFactsAtHead returns the custody facts proven at the committed head's certified EVM state, proving them with the installed reader
// when they are absent or stale. A failed read is not fatal here: the duty stays missing and the read is retried after the cooldown.
func (x *ConsensusManager) custodyFactsAtHead(store *storage.BlockStore) *storage.CustodyFacts {
	x.dutiesMu.Lock()
	cached, prover := x.custodyFacts, x.custodyProver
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
	if cached != nil && cached.Present && cached.StateRoot == stateRoot && cached.BlockHash == blockHash {
		return cached
	}
	want, err := storage.CustodyObligationsOf(control.Pos)
	if err != nil {
		return nil
	}
	// The cooldown follows a failed read only: a new certified head is proven at once, because the voting gate asks for the duties at every
	// committed position and a proof of the previous head is not one of this head.
	x.dutiesMu.Lock()
	if time.Since(x.custodyFailedAt) < custodyProveCooldown {
		x.dutiesMu.Unlock()
		return cached
	}
	x.dutiesMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), custodyProveTimeout)
	defer cancel()
	facts, err := prover.ProveCustody(ctx, stateRoot, blockHash, want)
	if err != nil {
		// The duty stays missing and the read is retried after the cooldown; the error is what tells an operator whether the chain or
		// the deployment is at fault.
		x.dutiesMu.Lock()
		x.custodyFailedAt = time.Now()
		x.dutiesMu.Unlock()
		x.log.Warn("the custody facts could not be proven at the head's certified EVM state", "err", err, "stateRoot", stateRoot, "block", blockHash)
		return cached
	}
	facts.Present, facts.StateRoot, facts.BlockHash = true, stateRoot, blockHash
	x.SetCustodyFacts(&facts)
	return &facts
}

// vrSourceAtHead derives the observer's publication source for an open intent at the committed head: the result the intent names and the
// root round whose certified EVM block first showed it. The query is the store's own committed VR query — its control state, backoff, epoch,
// round, the certified EVM state, and the root facts the intent's context needs — because the real intent service refuses a query without
// them (a nil Root is "no context", not a derivation). A root whose history does not reach that block derives nothing and the VR duty stays
// missing. Nothing is cached: an open intent is one position, and its source is a fact of that position.
func (x *ConsensusManager) vrSourceAtHead(store *storage.BlockStore) *storage.VRSource {
	services := x.VRServices()
	if services == nil || services.Intents == nil {
		return nil
	}
	control, _ := store.CommittedControl()
	if control == nil || len(control.VR) == 0 {
		return nil
	}
	vrState, err := rootregistry.DecodeRootState(control.VR)
	if err != nil || (vrState.OpenUCTime == 0 && vrState.StagedBody == ([32]byte{})) {
		// Nothing open: there is no source to establish, and the duty does not need one.
		return nil
	}
	q, ok, err := store.CommittedVRQuery()
	if err != nil || !ok || q.Root == nil {
		return nil
	}
	intent, found, err := services.Intents.Intent(q)
	if err != nil || !found || len(intent.Request.ResultID) != 32 {
		return nil
	}
	return &storage.VRSource{Result: [32]byte(intent.Request.ResultID), AnchorRound: intent.AnchorRound}
}

// vrAwaiting is the observer's durable pending-publication set, empty when the generation keeps none.
func (x *ConsensusManager) vrAwaiting() [][32]byte {
	services := x.VRServices()
	if services == nil || services.Intents == nil {
		return nil
	}
	a, ok := services.Intents.(storage.VRAwaiting)
	if !ok {
		return nil
	}
	return a.AwaitingResults()
}

// CheckpointDuties derives the completeness of every observer's duty at the committed position. It is bounded: the record prefix it
// replays is capped at RecordsBackfillBudget and a longer log is reported as backfilling with the range still to account for.
func (x *ConsensusManager) CheckpointDuties() storage.Duties {
	return x.checkpointDutiesOf(x.blockStore())
}

func (x *ConsensusManager) checkpointDutiesOf(store *storage.BlockStore) storage.Duties {
	facts := x.custodyFactsAtHead(store)
	report, err := store.Duties(facts, &storage.VRObservation{Source: x.vrSourceAtHead(store), Awaiting: x.vrAwaiting(), ProofGap: store.ReplayProofGap(),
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

// committedDuties is the voting gate's duty completeness of a checkpoint-started root: PR 2's reconstruction, derived at the committed head
// and accepted only when it is a report of exactly the position the gate asks about and names every observer duty reconstructed. A commit or
// a store swap while the report is derived makes it a report of another position, which is no answer: the gate derives it again.
// The manager is read through a function: the gate is built before the manager is assigned.
type committedDuties struct{ manager func() *ConsensusManager }

// dutyKinds are the observer duties a complete report names, each exactly once.
var dutyKinds = []storage.DutyKind{storage.DutyRecords, storage.DutyVR, storage.DutyCustody}

func (d committedDuties) DutiesComplete(epoch, round uint64) error {
	x := d.manager()
	if x == nil {
		return errors.New("the consensus manager is not constructed yet")
	}
	store := x.blockStore()
	if store == nil {
		return errors.New("no block store")
	}
	if e, r := store.CommittedPosition(); e != epoch || r != round {
		return fmt.Errorf("the committed head moved to epoch %d round %d", e, r)
	}
	report := x.checkpointDutiesOf(store)
	if e, r := store.CommittedPosition(); e != epoch || r != round || x.blockStore() != store {
		return fmt.Errorf("the committed head moved while the duties were derived (epoch %d round %d)", e, r)
	}
	if report.Round != round {
		return fmt.Errorf("the duty report is of round %d, not the committed round %d", report.Round, round)
	}
	return dutiesComplete(report)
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
	for _, kind := range dutyKinds {
		d, ok := seen[kind]
		switch {
		case !ok:
			return fmt.Errorf("%s: not derived", kind)
		case d.State != storage.DutyReconstructed:
			if d.Missing != nil {
				return fmt.Errorf("%s: %s %s: %s", kind, d.State, d.Missing, d.Detail)
			}
			return fmt.Errorf("%s: %s: %s", kind, d.State, d.Detail)
		}
	}
	if len(seen) != len(dutyKinds) {
		return fmt.Errorf("the duty report names %d duties, %d expected", len(seen), len(dutyKinds))
	}
	return nil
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
	epoch, committed := store.CommittedPosition()
	round := committed
	qc := store.GetHighQc()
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
	contiguous, jumps := committed, uint64(0)
	if gap := store.CheckpointReplayGap(); gap != nil {
		contiguous, jumps = min(gap.Below, committed), gap.Gaps
	}
	voting := x.CheckpointVoting()
	switch {
	case voting != nil && voting.Voting:
		signing = "enabled (signer custody, checkpoint voting gate open)"
	case voting != nil:
		signing = "follower (signer custody, voting closed: " + voting.Missing + ")"
	}
	return CheckpointStatus{
		Boundary: hex.EncodeToString(boundary[:]), Epoch: epoch, Round: round, ContiguousRound: contiguous,
		RecoveryJumps: jumps, PeerQC: qc, Signing: signing, Duties: x.CheckpointDuties(),
		Replay: replayStatus(store), Backfill: store.SuffixBackfill(), BackfillAttempt: x.backfillAttempt(), Voting: voting,
	}
}
