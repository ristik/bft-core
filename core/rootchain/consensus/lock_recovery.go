package consensus

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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

// missingLock is the round of this root's lock when its block tree holds no certificate for it, as after an unclean stop.
func (x *ConsensusManager) missingLock() (lock uint64, missing bool, _ error) {
	lock, err := x.safety.storage.GetHighestQcRound()
	if err != nil {
		return 0, false, fmt.Errorf("reading the lock: %w", err)
	}
	if x.epochAnchor != nil && lock <= x.epochAnchor.Slot {
		return lock, false, nil
	}
	return lock, lock > x.blockStore().GetHighQc().GetRound(), nil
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
	last, err := x.blockStore().ReadLastVote()
	if err != nil {
		x.log.WarnContext(ctx, "reading the last vote for the certificate of the lock", logger.Error(err))
	}
	switch m := last.(type) {
	case *abdrc.VoteMsg:
		add(m.HighQc)
	case *abdrc.TimeoutMsg:
		if m.Timeout != nil {
			add(m.Timeout.HighQc)
		}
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

// restoreLock brings back, before the first round starts, the certificate this root is locked on with its block, from the blocks it kept with
// its votes. They pass everything a reply of another root passes. If they do not lead to the lock the root starts as it would without them.
// Only a failure after the first write is returned: the store in memory may no longer be the one on disk, and the next start opens that one.
func (x *ConsensusManager) restoreLock(ctx context.Context) error {
	lock, missing, err := x.missingLock()
	if err != nil || !missing {
		return err
	}
	var blocks map[uint64]*drctypes.BlockData
	if kept, ok := x.blockStore().GetDB().(storage.VoteBlockStore); ok {
		if blocks, err = kept.VoteBlocks(x.trustBase.Load().Epoch); err != nil {
			x.log.WarnContext(ctx, "reading the blocks kept with the votes", logger.Error(err))
		}
	}
	x.lockCerts = x.lockCertificates(ctx, lock, blocks)
	for _, qc := range x.lockCerts {
		err := x.replayVotedBlocks(ctx, blocks, qc)
		if err == nil {
			x.log.InfoContext(ctx, "restored the certificate of the lock", "lock", lock, "certificate", qc.GetRound(), "committed", x.blockStore().CommittedRound())
			return nil
		}
		x.recovery.Clear() // a recovery the attempt began: before the first round nothing is asked for
		if errors.Is(err, errRecoveryWrite) {
			return fmt.Errorf("restoring the certificate of the lock %d: %w", lock, err)
		}
		x.log.WarnContext(ctx, "the kept blocks do not restore the certificate of the lock", "lock", lock, "certificate", qc.GetRound(), logger.Error(err))
	}
	return nil
}

func (x *ConsensusManager) replayVotedBlocks(ctx context.Context, blocks map[uint64]*drctypes.BlockData, qc *drctypes.QuorumCert) error {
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
	if err := x.onStateResponse(ctx, state); err != nil {
		if errors.Is(err, storage.ErrPersistenceUncertain) { // the commit by qc itself
			err = errors.Join(errRecoveryWrite, err)
		}
		return err
	}
	if x.blockStore().GetHighQc().GetRound() < qc.GetRound() {
		return errors.New("the certificate was not accepted")
	}
	return nil
}

// requestLock asks the other roots for the block of the certificate this root is locked on. Without it the root cannot sign a timeout. The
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
	certs := slices.DeleteFunc(slices.Clone(x.lockCerts), func(qc *drctypes.QuorumCert) bool { return qc.GetRound() < lock })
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
