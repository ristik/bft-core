package consensus

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

// lockCertifier is a safety store that keeps the certificate of its lock itself: the signer journal, which can be one vote ahead of the root's
// signing database.
type lockCertifier interface {
	LockCertificate() (*drctypes.QuorumCert, error)
}

// timeoutKeeper is a safety store that holds the last timeout itself: the signer journal.
type timeoutKeeper interface {
	LastTimeout() (*abdrc.TimeoutMsg, error)
}

// missingLock is the round of this root's lock, and whether its block tree lacks something the signing records or the synced head name, as after
// an unclean stop: the certificate for the lock, the highest certificate found at the start, or the block of its own highest certificate.
func (x *ConsensusManager) missingLock() (lock uint64, missing bool, _ error) {
	lock, err := x.safety.storage.GetHighestQcRound()
	if err != nil {
		return 0, false, fmt.Errorf("reading the lock: %w", err)
	}
	high := x.blockStore().GetHighQc()
	if !x.holds(high) || len(x.lockCerts) > 0 && x.lockCerts[0].GetRound() > high.GetRound() {
		return lock, true, nil
	}
	if x.epochAnchor != nil && lock <= x.epochAnchor.Slot {
		return lock, false, nil
	}
	return lock, lock > high.GetRound(), nil
}

// holds reports whether the block tree has this certificate, or a higher one, and its block. The synced head comes with the certificate that
// commits it, which is for the block of the next round. That block is not synced.
func (x *ConsensusManager) holds(qc *drctypes.QuorumCert) bool {
	if qc == nil {
		return true
	}
	if x.blockStore().GetHighQc().GetRound() < qc.GetRound() {
		return false
	}
	_, err := x.blockStore().Block(qc.GetRound())
	return err == nil
}

// lastTimeouts lists the last timeouts in this root's signing records.
func (x *ConsensusManager) lastTimeouts(ctx context.Context) (found []*abdrc.TimeoutMsg) {
	last, err := x.blockStore().ReadLastVote()
	if err != nil {
		x.log.WarnContext(ctx, "reading the last vote", logger.Error(err))
	}
	if m, ok := last.(*abdrc.TimeoutMsg); ok && m.Timeout != nil {
		found = append(found, m)
	}
	if s, ok := x.safety.storage.(timeoutKeeper); ok {
		m, err := s.LastTimeout()
		if err != nil {
			x.log.WarnContext(ctx, "reading the last timeout", logger.Error(err))
		}
		if m != nil && m.Timeout != nil {
			found = append(found, m)
		}
	}
	return found
}

// signedRoundTC is the timeout certificate that led into the round this root signed in last, if its signing records hold a valid one above
// round. An invalid one is not used: the root then starts in an earlier round, where its marks keep it from signing.
func (x *ConsensusManager) signedRoundTC(ctx context.Context, round uint64) *drctypes.TimeoutCert {
	var found []*drctypes.TimeoutCert
	if s, ok := x.safety.storage.(storage.RoundCertStore); ok {
		tc, err := s.RoundTC()
		if err != nil {
			x.log.WarnContext(ctx, "reading the timeout certificate of the signed round", logger.Error(err))
		}
		found = append(found, tc)
	}
	for _, m := range x.lastTimeouts(ctx) {
		found = append(found, m.LastTC)
	}
	epoch := x.trustBase.Load().Epoch
	found = slices.DeleteFunc(found, func(tc *drctypes.TimeoutCert) bool {
		return tc == nil || tc.Timeout == nil || tc.Timeout.Epoch != epoch || tc.GetRound() <= round
	})
	slices.SortStableFunc(found, func(a, b *drctypes.TimeoutCert) int { return cmp.Compare(b.GetRound(), a.GetRound()) })
	for _, tc := range found {
		err := x.validateTimeoutCert(tc)
		if err == nil {
			err = tc.Verify(x.trustBaseStore)
		}
		if err == nil {
			return tc
		}
		x.log.WarnContext(ctx, "a timeout certificate in the signing records is not valid", "certificate", tc.GetRound(), logger.Error(err))
	}
	return nil
}

// stageVote has the store keep the block about to be voted for. The lock is read here, because the signer journal can be ahead of the store's own.
func (x *ConsensusManager) stageVote(block *drctypes.BlockData) error {
	lock, err := x.safety.storage.GetHighestQcRound()
	if err != nil {
		return fmt.Errorf("reading the lock: %w", err)
	}
	return x.blockStore().StageVote(block, lock)
}

// lockCertificates lists the certificates in this root's signing records that are high enough for its lock, highest first. The last vote or
// timeout carries the highest certificate known when it was signed, and a voted block that of its parent. They are verified, one for a round.
func (x *ConsensusManager) lockCertificates(ctx context.Context, lock uint64, blocks map[uint64]*drctypes.BlockData) []*drctypes.QuorumCert {
	var found []*drctypes.QuorumCert
	add := func(qc *drctypes.QuorumCert) {
		if qc != nil && qc.VoteInfo != nil && qc.GetRound() >= lock && qc.VoteInfo.Epoch == x.trustBase.Load().Epoch {
			found = append(found, qc)
		}
	}
	for _, b := range blocks {
		add(b.Qc)
	}
	if last, err := x.blockStore().ReadLastVote(); err != nil {
		x.log.WarnContext(ctx, "reading the last vote for the certificate of the lock", logger.Error(err))
	} else if vote, ok := last.(*abdrc.VoteMsg); ok {
		add(vote.HighQc)
	}
	for _, m := range x.lastTimeouts(ctx) {
		add(m.Timeout.HighQc)
	}
	if high := x.blockStore().GetHighQc(); !x.holds(high) {
		add(high)
	}
	if s, ok := x.safety.storage.(lockCertifier); ok {
		qc, err := s.LockCertificate()
		if err != nil {
			x.log.WarnContext(ctx, "reading the certificate of the lock", logger.Error(err))
		}
		add(qc)
	}
	slices.SortStableFunc(found, func(a, b *drctypes.QuorumCert) int { return cmp.Compare(b.GetRound(), a.GetRound()) })
	var valid []*drctypes.QuorumCert
	for _, qc := range found {
		if len(valid) > 0 && valid[len(valid)-1].GetRound() == qc.GetRound() {
			continue
		}
		if err := qc.VerifyWith(x.trustBaseStore); err != nil {
			x.log.WarnContext(ctx, "a certificate in the signing records is not valid", "certificate", qc.GetRound(), logger.Error(err))
			continue
		}
		valid = append(valid, qc)
	}
	return valid
}

// restoreLock brings back, before the first round starts, what an unclean stop took from the block tree: the highest certificate in the
// signing records, which can be the one this root is locked on, the block it is for, and then the later blocks this root voted for. The blocks
// it kept with its votes pass everything a reply of another root passes. If they do not lead to the certificate the root starts as it would
// without them. Only a failure after the first write is returned: the store in memory may no longer be the one on disk, and the next start
// opens that one.
func (x *ConsensusManager) restoreLock(ctx context.Context) error {
	lock, err := x.safety.storage.GetHighestQcRound()
	if err != nil {
		return fmt.Errorf("reading the lock: %w", err)
	}
	var blocks map[uint64]*drctypes.BlockData
	if kept, ok := x.blockStore().GetDB().(storage.VoteBlockStore); ok {
		if blocks, err = kept.VoteBlocks(x.trustBase.Load().Epoch); err != nil {
			x.log.WarnContext(ctx, "reading the blocks kept with the votes", logger.Error(err))
		}
	}
	x.lockCerts = x.lockCertificates(ctx, max(lock, x.blockStore().GetHighQc().GetRound()), blocks)
	for _, qc := range x.lockCerts {
		if x.holds(qc) {
			break
		}
		err := x.replayVotedBlocks(ctx, blocks, qc, false)
		if err == nil {
			x.log.InfoContext(ctx, "restored the certificate of the lock", "lock", lock, "certificate", qc.GetRound(), "committed", x.blockStore().CommittedRound())
			break
		}
		x.recovery.Clear() // a recovery the attempt began: before the first round nothing is asked for
		if errors.Is(err, errRecoveryWrite) {
			return fmt.Errorf("restoring the certificate of the lock %d: %w", lock, err)
		}
		x.log.WarnContext(ctx, "the kept blocks do not restore the certificate of the lock", "lock", lock, "certificate", qc.GetRound(), logger.Error(err))
	}
	x.addVotedBlocks(ctx, blocks)
	return nil
}

// addVotedBlocks puts the kept blocks above the highest certificate back into the tree, as far as they connect to it. Another root can hold the
// certificate of such a block and lack the block itself. After a stop of all roots only those that voted for it can answer.
func (x *ConsensusManager) addVotedBlocks(ctx context.Context, blocks map[uint64]*drctypes.BlockData) {
	store := x.blockStore()
	high := store.GetHighQc().GetRound()
	if x.epochAnchor != nil {
		high = max(high, x.epochAnchor.Slot)
	}
	for _, round := range slices.Sorted(maps.Keys(blocks)) {
		block := blocks[round]
		if _, err := store.Block(round); err == nil || round <= high || block.GetParentRound() > high {
			continue // a block with a higher certificate belongs to the restoration above, which failed
		}
		if _, err := store.Block(block.GetParentRound()); err != nil {
			continue
		}
		if err := x.addVotedBlock(ctx, store, block); err != nil {
			x.log.WarnContext(ctx, "a block kept with a vote is not used", "round", round, logger.Error(err))
		}
	}
}

func (x *ConsensusManager) addVotedBlock(ctx context.Context, store *storage.BlockStore, block *drctypes.BlockData) error {
	if block.Qc != nil { // the first block of an epoch has none
		if err := block.Qc.VerifyWith(x.trustBaseStore); err != nil {
			return err
		}
		if err := x.checkRecoveryNeeded(block.Qc); err != nil {
			return err
		}
	}
	batch := witnessBatch{store: store}
	if err := x.fetchWitnessesWithin(ctx, &batch, block, outsideRoundFetchBudget); err != nil {
		return err
	}
	_, err := store.AddTimed(block, x.irReqVerifier, nil, batch.data)
	return err
}

func (x *ConsensusManager) replayVotedBlocks(ctx context.Context, blocks map[uint64]*drctypes.BlockData, qc *drctypes.QuorumCert, localOnly bool) error {
	state, err := x.blockStore().VotedState(blocks, qc.GetRound())
	if err != nil {
		return err
	}
	x.recovery.setTarget(recoveryTarget{qc: qc, trigger: qc, lock: true})
	defer func() {
		if x.recovery.currentTarget().lock { // not a recovery that began meanwhile
			x.recovery.Clear()
		}
	}()
	if err := x.acceptAnswer(ctx, &recoveryAnswer{state: state, localOnly: localOnly}); err != nil {
		if errors.Is(err, storage.ErrPersistenceUncertain) { // the commit by qc itself
			err = errors.Join(errRecoveryWrite, err)
		}
		return err
	}
	if !x.holds(qc) {
		return errors.New("the certificate was not accepted")
	}
	return nil
}

// requestLock asks the other roots for the block of the certificate this root is locked on, or of the highest one it signed with. Without it
// the root cannot sign a timeout. The
// certificate was made of votes for that block, so roots that are still running can hold it, whether they have seen the certificate or not.
// Only a start can find the certificate missing, so what it found in the signing records (lockCerts) is all there is.
func (x *ConsensusManager) requestLock(ctx context.Context) {
	passes, due := x.recovery.lockPass()
	if !due {
		return
	}
	lock, missing, err := x.missingLock()
	if err != nil || !missing {
		return
	}
	// The lock's own certificate, the last one, comes first: more roots can hold its block than that of a later one. A vain pass moves on.
	high := x.blockStore().GetHighQc()
	certs := slices.DeleteFunc(slices.Clone(x.lockCerts), func(qc *drctypes.QuorumCert) bool {
		return qc.GetRound() < max(lock, high.GetRound()) || x.holds(qc)
	})
	n := len(certs)
	for i := range n {
		qc := certs[n-1-(passes+i)%n]
		err := x.requestRecovery(ctx, qc, true)
		if x.recovery.InRecovery() {
			x.log.InfoContext(ctx, "asked for the block of the lock", "lock", lock, "certificate", qc.GetRound())
			return
		}
		if err != nil {
			x.log.WarnContext(ctx, "requesting the block of the lock", "certificate", qc.GetRound(), logger.Error(err))
		}
	}
}

// LockCertificate is the certificate the journal keeps with the lock of the current epoch, nil when it has none.
func (s *custodySafetyStore) LockCertificate() (*drctypes.QuorumCert, error) {
	epoch, err := s.epoch()
	if err != nil {
		return nil, err
	}
	m, err := s.journal.Marks(epoch)
	if err != nil || len(m.QC) == 0 {
		return nil, err
	}
	var qc drctypes.QuorumCert
	if err := types.Cbor.Unmarshal(m.QC, &qc); err != nil {
		return nil, fmt.Errorf("decoding the certificate of the journal's lock: %w", err)
	}
	return &qc, nil
}
