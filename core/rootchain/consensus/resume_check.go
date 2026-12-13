package consensus

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// ErrResumeUnchecked is a signature refused because this root resumes in an epoch it was restarted into and no peer has served it a certificate of
// that epoch yet (#1611): the temporary fence of a resume, which ends with the first completed cross-check.
var ErrResumeUnchecked = errors.New("this root resumes and no peer has served a certificate of its epoch to compare with yet")

// resumePollFirst and resumePollMax bound how often a resuming root asks its peers for their committed state: at once, then backing off.
var (
	resumePollFirst = time.Second
	resumePollMax   = 10 * time.Second
)

// ResumeEvidence is one peer state a resume cross-check compared: the installed epoch it was compared in, the authenticated certificates of that
// epoch the state carried, and the comparison's outcome. Err is nil when none contradicts the retained signing state, wraps ErrSigningConflict for a
// confirmed conflict (Certificate is the one that contradicts it) and ErrSigningUnavailable when a certificate could not be compared -- which is
// not agreement. AnchorOnly is a peer that stands at this epoch's own anchor and holds no certificate of the epoch yet: no certificate of the epoch
// exists in its view to contradict this root, and a root that waited for one there would wait for its own vote.
type ResumeEvidence struct {
	Epoch        uint64
	Certificates []*drctypes.QuorumCert
	Certificate  *drctypes.QuorumCert
	AnchorOnly   bool
	Err          error
}

// resumeCheck is a pending resume cross-check: the report of the process that asked for it, and the poll's backoff.
type resumeCheck struct {
	report func(ResumeEvidence) bool
	done   atomic.Bool

	mu   sync.Mutex
	next time.Time
	wait time.Duration
}

// StartResumeCheck puts this root behind the temporary fence of a resume (#1611): it signs and retransmits nothing until one peer has served it
// authenticated certificates of the epoch it is installed in -- the installed epoch when the peer's answer arrives, so an installation in between
// moves the check along with it -- and report has accepted the comparison. The root keeps asking its peers for their committed state over the root
// network's recovery protocol, every root answers that from its committed chain whether or not it signs, and one answer suffices: a silent member,
// or all of them but one, cannot hold the check. report returns whether the check is complete; until it does, the fence stands. Call it before Run.
func (x *ConsensusManager) StartResumeCheck(report func(ResumeEvidence) bool) {
	if report == nil {
		return
	}
	x.resume.Store(&resumeCheck{report: report, wait: resumePollFirst})
}

// ResumeCheckPending reports whether a resume cross-check has not completed yet.
func (x *ConsensusManager) ResumeCheckPending() bool {
	rc := x.resume.Load()
	return rc != nil && !rc.done.Load()
}

// refuseSignature is the signing fence of everything this root's key states (#1611): the durable refusal of the process (a confirmed conflict, a
// temporary hold the process keeps), then a resume cross-check that has not completed.
func (x *ConsensusManager) refuseSignature(epoch uint64) error {
	if x.signingRefusal != nil {
		if err := x.signingRefusal(epoch); err != nil {
			return err
		}
	}
	if x.ResumeCheckPending() {
		return fmt.Errorf("%w: %w", ErrResumeUnchecked, ErrSigningUnavailable)
	}
	return nil
}

// resumeTicker drives the poll of a pending resume cross-check, nil when there is none.
func (x *ConsensusManager) resumeTicker() (<-chan time.Time, func()) {
	if !x.ResumeCheckPending() {
		return nil, func() {}
	}
	ticker := time.NewTicker(resumePollFirst / 2)
	return ticker.C, ticker.Stop
}

// pollResumeState asks every other root of the installed epoch for its committed state, backing off between rounds of requests. The request carries
// nothing signed, so a fenced root may send it.
func (x *ConsensusManager) pollResumeState(ctx context.Context, now time.Time) {
	rc := x.resume.Load()
	if rc == nil || rc.done.Load() {
		return
	}
	rc.mu.Lock()
	if now.Before(rc.next) {
		rc.mu.Unlock()
		return
	}
	rc.next = now.Add(rc.wait)
	rc.wait = min(2*rc.wait, resumePollMax)
	rc.mu.Unlock()
	var peers []peer.ID
	for _, p := range x.Validators() {
		if p != x.id {
			peers = append(peers, p)
		}
	}
	if len(peers) == 0 {
		return
	}
	if err := x.net.Send(ctx, &abdrc.StateRequestMsg{NodeId: x.id.String()}, peers...); err != nil {
		x.log.DebugContext(ctx, "resume cross-check: asking the peers for their committed state", logger.Error(err))
	}
}

// checkResumeState compares a peer's state with the retained signing state while a resume cross-check is pending. Only the certificates of the
// installed epoch are compared, each authenticated on its own (its quorum, and this root's own signatures in it with the key of its epoch's roster);
// a state with none of them, or with one that does not verify, is no comparison and the poll goes on.
func (x *ConsensusManager) checkResumeState(ctx context.Context, rsp *abdrc.StateMsg) {
	rc := x.resume.Load()
	if rc == nil || rc.done.Load() || rsp == nil || rsp.CommittedHead == nil || rsp.CommittedHead.Block == nil {
		return
	}
	epoch := x.InstalledRootEpoch()
	head := rsp.CommittedHead
	var certs []*drctypes.QuorumCert
	seen := map[uint64]bool{}
	add := func(qc *drctypes.QuorumCert) {
		if qc == nil || qc.VoteInfo == nil || qc.VoteInfo.Epoch != epoch || seen[qc.GetRound()] {
			return
		}
		seen[qc.GetRound()] = true
		certs = append(certs, qc)
	}
	add(head.Qc)
	add(head.CommitQc)
	for _, b := range rsp.Pending {
		if b != nil {
			add(b.Qc)
		}
	}
	anchorOnly := false
	if len(certs) == 0 {
		if head.Anchor == nil || head.Block.Epoch != epoch || !x.matchesInstalledAnchor(head.Anchor) {
			return // nothing of the installed epoch: another peer, or a later answer, compares
		}
		anchorOnly = true
	}
	for _, qc := range certs {
		if err := qc.VerifyWith(x.trustBaseStore); err != nil {
			x.log.DebugContext(ctx, "resume cross-check: a peer state's certificate does not verify", "round", qc.GetRound(), logger.Error(err))
			return
		}
	}
	ev := ResumeEvidence{Epoch: epoch, Certificates: certs, AnchorOnly: anchorOnly}
	for _, qc := range certs {
		err := x.SigningConflict(qc)
		if err == nil {
			continue
		}
		if ev.Err == nil || errors.Is(err, ErrSigningConflict) {
			ev.Err, ev.Certificate = err, qc
		}
		if errors.Is(err, ErrSigningConflict) {
			break // a confirmed conflict outweighs every comparison that could not be made
		}
	}
	if rc.report(ev) {
		rc.done.Store(true)
	}
}
