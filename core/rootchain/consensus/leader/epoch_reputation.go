package leader

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-go-base/types"

	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

const (
	// RecoveryRun is L, the consecutive rounds of one member's recovery run: enough for the commit chain of three leaders and for a
	// retained request arriving during its first slot.
	RecoveryRun = 4
	// RecoverySpacing is S, the rounds between the starts of two recovery runs (https://github.com/ristik/bft-core/issues/886).
	RecoverySpacing = 256
)

// ErrInvalidSample is a committed participation sample that cannot define an active set: below the quorum weight, or empty.
var ErrInvalidSample = errors.New("leader: invalid participation sample")

// LeaderHead is what a lookup reads: the committed head's round, its leader-state ring (nil when the head has none) and whether its
// control state is terminal, so that its epoch can take no further sample.
type LeaderHead struct {
	Round  uint64
	State  *rctypes.LeaderState
	Sealed bool
}

// EpochReputation owns the full epoch table. Live consensus uses LeaderForParent
// with its exact branch. The head callback supplies a view for round-only
// callers only.
type EpochReputation struct {
	genesis   []byte
	epoch     uint64
	start     uint64 // A
	lag       uint64 // D, also the bootstrap length B
	quorum    uint64
	nodes     []*types.NodeInfo // canonical order
	members   []peer.ID
	bootstrap *Weighted
	head      func() (LeaderHead, error)

	mu    sync.Mutex
	cycle uint64
	order []uint8
}

// NewEpochReputation fixes the canonical order and weights for this epoch.
func NewEpochReputation(genesis []byte, epoch, start, quorum uint64, nodes []*types.NodeInfo, head func() (LeaderHead, error)) (*EpochReputation, error) {
	if head == nil || quorum == 0 || len(genesis) != sha256.Size {
		return nil, fmt.Errorf("%w: no committed head or quorum, or a genesis of %d bytes", ErrInvalidSample, len(genesis))
	}
	bootstrap, err := NewWeighted(start, nodes) // refuses an invalid committee or start: nothing below repeats it
	if err != nil {
		return nil, err
	}
	lag, err := rctypes.LeaderLag(uint64(len(nodes)))
	if err != nil {
		return nil, err
	}
	if lag <= RecoveryRun || RecoverySpacing <= RecoveryRun || start > math.MaxUint64-lag {
		return nil, fmt.Errorf("%w: lag %d, run %d, spacing %d, start %d", ErrInvalidStart, lag, RecoveryRun, RecoverySpacing, start)
	}
	ordered := make([]*types.NodeInfo, len(nodes))
	for i, n := range nodes {
		ordered[i] = &types.NodeInfo{NodeID: n.NodeID, SigKey: bytes.Clone(n.SigKey), Stake: n.Stake}
	}
	slices.SortFunc(ordered, func(a, b *types.NodeInfo) int { return strings.Compare(a.NodeID, b.NodeID) })
	members := make([]peer.ID, len(ordered))
	for i, n := range ordered {
		if members[i], err = peer.Decode(n.NodeID); err != nil {
			return nil, fmt.Errorf("%w: %q: %w", ErrInvalidMember, n.NodeID, err)
		}
	}
	return &EpochReputation{genesis: bytes.Clone(genesis), epoch: epoch, start: start, lag: lag, quorum: quorum, nodes: ordered, members: members,
		bootstrap: bootstrap, head: head}, nil
}

// recoveryMember returns the recovery member of a round after the bootstrap and whether the round is in a recovery run: the last L rounds
// of each S-round period, so a period's first S-L rounds are normal and there is no initial sweep. Leadership in a run is unconditional:
// making it depend on a node's history would make a leader depend on local availability.
func (e *EpochReputation) recoveryMember(round uint64) (peer.ID, bool) {
	if round < e.start+e.lag {
		return "", false
	}
	t := round - e.start - e.lag
	if t%RecoverySpacing < RecoverySpacing-RecoveryRun {
		return "", false
	}
	return e.members[(t/RecoverySpacing)%uint64(len(e.members))], true
}

// RecoveryRunStart reports whether the round is the first slot of a recovery run.
func (e *EpochReputation) RecoveryRunStart(round uint64) bool {
	if round < e.start || round-e.start < e.lag {
		return false
	}
	return (round-e.start-e.lag)%RecoverySpacing == RecoverySpacing-RecoveryRun
}

// GetLeaderForRound is for callers with a preselected parent.
func (e *EpochReputation) GetLeaderForRound(round uint64) (peer.ID, error) {
	if round < e.start {
		return "", ErrBeforeStart
	}
	if round-e.start < uint64(e.sampleSize()) {
		return e.LeaderForParent(nil, round)
	}
	if member, ok := e.recoveryMember(round); ok {
		return member, nil
	}
	h, err := e.head()
	if err != nil {
		return "", err
	}
	return e.LeaderForParent(h.State, round)
}

// Update does nothing. Leader selection reads the supplied parent.
func (e *EpochReputation) Update(*rctypes.QuorumCert, uint64, BlockLoader) error { return nil }

// UpdateWithTrustBase does nothing: a verified installation builds the next epoch's selector.
func (e *EpochReputation) UpdateWithTrustBase(types.RootTrustBase, uint64) error { return nil }
