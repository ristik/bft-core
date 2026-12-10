package consensus

import (
	"encoding/hex"
	"errors"
	"fmt"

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
}

// SetCustodyFacts supplies the certified EVM state proof the custody duty is reconciled against, and re-derives the report. A checkpoint
// follower may follow with the duty missing; supplying the proof cannot make it wrong, only complete.
func (x *ConsensusManager) SetCustodyFacts(f *storage.CustodyFacts) {
	x.dutiesMu.Lock()
	x.custodyFacts = f
	x.dutiesMu.Unlock()
}

// CheckpointDuties derives the completeness of every observer's duty at the committed position. It is bounded: the record prefix it
// replays is capped at RecordsBackfillBudget and a longer log is reported as backfilling with the range still to account for.
func (x *ConsensusManager) CheckpointDuties() storage.Duties {
	x.dutiesMu.Lock()
	facts := x.custodyFacts
	x.dutiesMu.Unlock()
	report, err := x.blockStore().Duties(facts)
	if err != nil {
		return storage.Duties{Duties: []storage.DutyStatus{{Kind: storage.DutyRecords, State: storage.DutyMissing,
			Detail: fmt.Sprintf("deriving the duties failed: %v", err)}}}
	}
	return report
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
	return CheckpointStatus{
		Boundary: hex.EncodeToString(boundary[:]), Epoch: epoch, Round: round, ContiguousRound: contiguous,
		RecoveryJumps: jumps, PeerQC: qc, Signing: signing, Duties: x.CheckpointDuties(),
	}
}
