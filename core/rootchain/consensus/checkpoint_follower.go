package consensus

import (
	"encoding/hex"
	"errors"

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
type CheckpointStatus struct {
	Boundary string               `json:"boundaryEntryId"`
	Epoch    uint64               `json:"epoch"`
	Round    uint64               `json:"round"`
	PeerQC   *drctypes.QuorumCert `json:"highestVerifiedPeerQc"`
	Signing  string               `json:"signing"`
	Duties   string               `json:"duties"`
}

func (x *ConsensusManager) CheckpointStatus() CheckpointStatus {
	store := x.blockStore()
	epoch, round := store.CommittedPosition()
	qc := store.GetHighQc()
	if qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != epoch {
		qc = nil
	} else {
		round = max(round, qc.GetRound())
	}
	return CheckpointStatus{
		Boundary: hex.EncodeToString(x.checkpointEntry[:]), Epoch: epoch, Round: round, PeerQC: qc,
		Signing: "disabled (checkpoint start)", Duties: "not reconstructed",
	}
}
