package leader

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/libp2p/go-libp2p/core/peer"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-core/core/weightcap"
)

func (e *EpochReputation) sampleSize() int { return 4 * max(8, len(e.members)) }

// LeaderForParent selects the proposer of round on the supplied executed parent.
// For a vote the parent is the block being voted on, considered certified.
// Only the owner's own slot can change. No local commit or delivery time enters.
func (e *EpochReputation) LeaderForParent(parent *rctypes.LeaderState, round uint64) (peer.ID, error) {
	return e.selectLeader(parent, round, false)
}

// PredictCollector is for forwarding, ingress priority and the local timeout check.
// The new sample in round next-1 cannot enter the cutoff, but it can
// complete a consecutive pair. Actual votes always use the executed child.
func (e *EpochReputation) PredictCollector(parent *rctypes.LeaderState, next uint64) (peer.ID, error) {
	return e.selectLeader(parent, next, true)
}

func (e *EpochReputation) selectLeader(parent *rctypes.LeaderState, round uint64, predict bool) (peer.ID, error) {
	if round < e.start {
		return "", ErrBeforeStart
	}
	if m, ok := e.recoveryMember(round); ok {
		return m, nil
	}
	owner := e.orderedLeader(round)
	h := parent.History(e.epoch)
	if parent == nil || parent.Epoch != e.epoch {
		return owner, nil
	}
	if parent.Start != e.start || parent.Members != uint64(len(e.members)) || !bytes.Equal(parent.Genesis, e.genesis) {
		return "", ErrInvalidSample
	}
	if err := parent.Valid(); err != nil {
		return "", err
	}
	const delay = 8
	need := e.sampleSize()
	if round < delay || len(h) < need {
		return owner, nil
	}
	cut := round - delay
	commit, ok := h.LastCommit()
	if predict && h[len(h)-1].Round == round-2 {
		commit, ok = round-2, true
	}
	if !ok || commit < cut {
		return owner, nil
	}
	var seen [weightcap.MaxMembers]bool
	var voters [weightcap.MaxMembers / 8]byte
	var witnesses uint64
	for i := len(h) - 1; i >= 0 && need > 0; i-- {
		x := h[i]
		if x.Round > cut || x.Voters == nil {
			continue
		}
		need--
		for j, b := range x.Voters {
			voters[j] |= b
		}
		if c := x.Collector; c != 0 && !seen[c-1] {
			seen[c-1] = true
			witnesses += e.nodes[c-1].Stake
		}
	}
	if need > 0 {
		return owner, nil
	}
	var total, included uint64
	for i, n := range e.nodes {
		total += n.Stake
		if voters[i/8]&(1<<(i%8)) != 0 {
			if e.members[i] == owner {
				return owner, nil
			}
			included += n.Stake
		}
	}
	if witnesses <= (total-1)/3 {
		return owner, nil
	}
	if included < e.quorum {
		return "", fmt.Errorf("%w: voter weight %d below quorum %d", ErrInvalidSample, included, e.quorum)
	}
	// Index the surviving slots in the original weighted period. Rebuilding a
	// schedule for the subset would also change the order of the other slots.
	t := e.bootstrap.table
	slots := included / (total / uint64(len(t)))
	k := substitute(e.epoch, round) % slots
	for _, i := range t {
		if voters[i/8]&(1<<(i%8)) == 0 {
			continue
		}
		if k == 0 {
			return e.members[i], nil
		}
		k--
	}
	return "", ErrInvalidSample
}

func substitute(epoch, round uint64) uint64 {
	b := binary.BigEndian.AppendUint64([]byte("unicity/root-substitute/v1"), epoch)
	digest := sha256.Sum256(binary.BigEndian.AppendUint64(b, round))
	return binary.BigEndian.Uint64(digest[:8])
}

// LeaderAtCut is for historical diagnostics. Only use the prefix ending at
// the certified parent. A newer block might prove a commit the parent did
// not show. If eviction could change the answer, leave the turn unattributed.
func (e *EpochReputation) LeaderAtCut(parent, round uint64) (peer.ID, error) {
	if round <= parent || parent < e.start-1 {
		return "", rctypes.ErrHistoryRefused
	}
	if _, run := e.recoveryMember(round); run || round-parent > 7 || round-e.start < uint64(e.sampleSize())+8 {
		return e.LeaderForParent(nil, round)
	}
	head, err := e.head()
	if err != nil {
		return "", err
	}
	h := head.State.History(e.epoch)
	for len(h) > 0 && h[len(h)-1].Round > parent {
		h = h[:len(h)-1]
	}
	if len(h) == 0 || h[len(h)-1].Round != parent {
		return "", rctypes.ErrHistoryRefused
	}
	need := e.sampleSize()
	if h[0].Round != e.start-1 && (len(h) < need || h[need-1].Round > round-8) {
		return "", rctypes.ErrHistoryRefused
	}
	prefix := *head.State
	prefix.Records = h
	return e.LeaderForParent(&prefix, round)
}
