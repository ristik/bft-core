package consensus

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"

	"github.com/unicitynetwork/bft-core/core/logger"
	"github.com/unicitynetwork/bft-core/core/steptrace"
)

// Acquiring an activation from a root peer (#1086, PR 2). A root that does not commit the handoff out of its installed epoch E itself
// cannot capture its own evidence of it: a joiner (a follower of E, which receives no consensus traffic of E), any other follower of E,
// a member that lagged behind the commit (once the others switched, nobody serves E's blocks any more), or a member whose own evidence is
// incomplete. Such a root asks a root peer for the activation's bundle (q3delivery, the same as its install restart), authenticates it
// on the loop against its own verified history and install checks, and switches into it under the same barrier as a root that committed
// it. Nothing a peer serves is trusted before that authentication: the successor's trust comes from the verified lineage, never from the
// message that prompted the fetch, and the fetch itself starts no consensus.
//
// What prompts a fetch (acquireWanted):
//   - a proposal, vote or timeout of an epoch above the installed one, authenticated by the transport as sent by its author, a root of the
//     installed committee or of the staged successor: the successor has started, and this root is behind. A member of E waits
//     laggardGrace first, since its own commit (and its own evidence) is normally only milliseconds behind;
//   - a timely answer from the root asked for a commit certificate (onCommitCert) reporting a later epoch. It is the same hint,
//     subject to the same grace period. Only the activation bundle can establish the successor;
//   - a handoff this root committed itself but holds no own evidence of (checkEpochSwitch). When only the endorsement of the successor's trust-base
//     entry is missing it waits laggardGrace first: the next certificates of the old epoch normally bring it. Roots that have it switch and stop voting,
//     so a root that missed it may never see it in a certificate, and takes the complete package from one of them;
//   - the epoch this root was started to install (AwaitEpoch), until it is installed;
//   - a joiner (not a member of E) whose staged candidate names it for E+1: it asks every stagedPoll, so that it switches even when no
//     successor message reaches it first, as when it leads the successor's first round itself (nobody sends anything before that proposal).
//
// One fetch runs at a time, for the epoch after the installed one: a root several epochs behind installs the lineage one epoch at a
// time, each one a switch, because each bundle authenticates only against a history that holds its predecessor. The peers are asked in
// turn (the senders first, then the staged successor's and the installed committee's roots alternately), each within acquireRequestTimeout; a round that
// finds nothing is retried after a doubling delay (acquireRetry to acquireRetryMax), and a peer whose bundle did not authenticate is not asked again for that
// epoch. One fetch asks at most acquirePeers of them and the next one goes on behind them, so every peer gets its turn.

const (
	laggardGrace          = time.Second
	stagedPoll            = time.Second
	acquireRequestTimeout = 3 * time.Second
	acquireRetry          = 250 * time.Millisecond
	acquireRetryMax       = 4 * time.Second
	acquirePeers          = 16 // the senders remembered, and the peers one fetch asks
	acquireTick           = 250 * time.Millisecond
)

// acquisition is the loop-owned state of the acquisition: what this root learnt of later epochs (kept across a switch, so that a root
// several epochs behind goes on with the next one) and the fetch in flight.
type acquisition struct {
	ahead     uint64    // the highest epoch an authenticated root sent a message of
	seen      time.Time // when this root first learnt of an epoch above its installed one
	last      time.Time // the last such message
	senders   []peer.ID // their authenticated senders, the most recent first
	committed uint64    // an activation this root committed without its own evidence
	// unendorsed is the activation this root committed and holds no endorsement of yet, and unendorsedSince when it first saw that
	unendorsed      uint64
	unendorsedSince time.Time

	awaited uint64 // the epoch this root was started to install (AwaitEpoch)

	target   uint64 // the epoch being fetched; zero while no fetch runs
	gen      uint64 // the context generation the fetch started under
	poll     bool   // the fetch is the joiner's staged poll: it is paced at stagedPoll, not backed off
	cancel   context.CancelFunc
	failures int
	next     time.Time               // no fetch starts before
	refused  map[peer.ID]uint64      // a peer whose bundle of that epoch did not authenticate
	result   chan acquiredActivation // where the fetch hands its bundle to the loop
	attempts uint64                  // fetches started (status and tests)
}

// acquiredActivation is what a fetch hands the loop: the canonical bundle bytes one peer served, or the error of asking every peer.
type acquiredActivation struct {
	target uint64
	gen    uint64
	raw    []byte
	from   peer.ID
	err    error
}

// resetAttempts ends the fetch state at a switch: the next epoch's acquisition starts at once.
func (a *acquisition) resetAttempts() {
	if a.cancel != nil {
		a.cancel()
	}
	a.target, a.cancel, a.failures, a.next, a.committed, a.unendorsed = 0, nil, 0, time.Time{}, 0, 0
}

// AwaitEpoch has the running root acquire every epoch up to this one from its peers, also when no message tells it that one exists. It is for a root that was
// started to install the epoch and had to start in an earlier one (#1493), and is called before Run.
func (x *ConsensusManager) AwaitEpoch(epoch uint64) { x.acq.awaited = epoch }

// IsMemberOfInstalledEpoch reports whether this root's key is in the roster of the epoch it runs in, and whether that could be established at all. A
// member may vote in that epoch, so a start that holds nothing to install for the successor can run there and let the in-process switch install it
// instead of stopping (#1611); a root that is not a member has nothing to resume, and its start must say why it cannot go on.
//
// Only the installed roster answers this: the node-ID lookup the metrics use is not evidence of eligibility (a signing authority that is disabled, or a
// roster this start cannot read, would then look like a member), so a roster that cannot be read is returned as an error and the start stays fenced.
func (x *ConsensusManager) IsMemberOfInstalledEpoch() (bool, error) {
	if x.safety == nil {
		return false, fmt.Errorf("%w: this root has no signing history", ErrSigningUnavailable)
	}
	installed := x.InstalledRootEpoch()
	err := x.safety.member(installed)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, ErrNotAMember), errors.Is(err, ErrCheckpointSigningDisabled), errors.Is(err, ErrCheckpointVotingClosed):
		return false, nil
	default:
		return false, fmt.Errorf("%w: the roster of the installed epoch %d cannot be read: %v", ErrSigningUnavailable, installed, err)
	}
}

// EndorsesNextEpoch reports whether this root is a voter of the epoch it has installed, and that epoch signs the next trust-base entry once its handoff is
// final (#1493). The next epoch then needs the votes of such a root until the entry has its quorum.
func (x *ConsensusManager) EndorsesNextEpoch() bool {
	installed := x.InstalledRootEpoch()
	cfg, err := x.trustBaseStore.SigningConfig(installed)
	return err == nil && cfg.UTBFinal && x.safety.member(installed) == nil
}

// awaitEndorsement is the wait of a root that committed the handoff and holds no endorsement yet: after laggardGrace it also asks the root peers.
func (x *ConsensusManager) awaitEndorsement(ctx context.Context, target uint64, now time.Time) {
	a := &x.acq
	if a.unendorsed != target {
		a.unendorsed, a.unendorsedSince = target, now
		x.log.InfoContext(ctx, "the epoch's handoff is final and its trust-base entry is not endorsed yet: this root goes on in the epoch", "target", target)
	}
	if x.acquirer() != nil && now.Sub(a.unendorsedSince) >= laggardGrace {
		a.committed = target
	}
}

// note records an authenticated sender of a message of a later epoch.
func (a *acquisition) note(epoch, installed uint64, from peer.ID, now time.Time) {
	if a.ahead <= installed || now.Sub(a.last) > futureMessageTTL {
		a.seen = now // the first sign, since the installed epoch, that a later one runs
	}
	a.ahead = max(a.ahead, epoch)
	a.last = now
	kept := []peer.ID{from}
	for _, p := range a.senders {
		if p != from && len(kept) < acquirePeers {
			kept = append(kept, p)
		}
	}
	a.senders = kept
}

// fail backs the next fetch off: acquireRetry, doubling to acquireRetryMax, or at least floor.
func (a *acquisition) fail(now time.Time, floor time.Duration) {
	a.failures++
	delay := acquireRetry << min(a.failures-1, 8)
	a.next = now.Add(max(min(delay, acquireRetryMax), floor))
}

// noteAhead records a message of an epoch above the installed one whose author the transport authenticated as its sender, a root of the
// installed committee or of the staged successor; anything else is not a sign of anything.
func (x *ConsensusManager) noteAhead(msg any, origin messageOrigin, now time.Time) {
	if !origin.known || x.acquirer() == nil {
		return
	}
	epoch, author, ok := futureEpochOf(msg)
	installed := x.InstalledRootEpoch()
	if !ok || installed == ^uint64(0) || epoch <= installed || author != origin.from.String() || !x.knownRoot(origin.from) {
		return
	}
	x.acq.note(epoch, installed, origin.from, now)
}

// acquireWanted reports whether a fetch of the epoch after the installed one is due now, and whether it is only the joiner's staged poll.
func (x *ConsensusManager) acquireWanted(installed uint64, now time.Time) (due, poll bool) {
	a := &x.acq
	target := installed + 1
	hinted := a.ahead > installed && now.Sub(a.last) <= futureMessageTTL
	staged := x.IsStagedRoot(x.id.String())
	if a.committed != target && a.awaited < target && !hinted && !staged && !x.IsCheckpointFollower() {
		return false, false
	}
	member := x.safety.member(installed) == nil
	switch {
	case a.committed == target, a.awaited >= target:
		return true, false
	case hinted && (!member || now.Sub(a.seen) >= laggardGrace):
		return true, false
	case x.IsCheckpointFollower(), staged && !member:
		return true, true
	}
	return false, false
}

func (x *ConsensusManager) acquirePollInterval() time.Duration {
	if x.IsCheckpointFollower() {
		return checkpointEpochInterval
	}
	return stagedPoll
}

// checkAcquire starts a fetch when one is due (acquireWanted) and none runs. It runs on the loop.
func (x *ConsensusManager) checkAcquire(ctx context.Context, now time.Time) {
	acq := x.acquirer()
	if acq == nil {
		return
	}
	a := &x.acq
	installed := x.InstalledRootEpoch()
	if a.target != 0 || now.Before(a.next) || installed == ^uint64(0) {
		return
	}
	if s := x.switchCtx.Load(); s != nil && (s.Phase == SwitchSwitching || s.Phase == SwitchFaulted) {
		return
	}
	due, poll := x.acquireWanted(installed, now)
	if !due {
		return
	}
	target := installed + 1
	peers := x.acquirePeersFor(target)
	if len(peers) == 0 {
		a.fail(now, stagedPoll)
		return
	}
	if poll {
		a.next = now.Add(x.acquirePollInterval()) // the joiner's poll is paced whatever the fetch's outcome
	}
	fctx, cancel := context.WithCancel(ctx)
	a.target, a.gen, a.cancel, a.poll = target, x.contextGen(), cancel, poll
	a.attempts++
	if a.result == nil {
		a.result = make(chan acquiredActivation, 1)
	}
	out, gen := a.result, a.gen
	x.log.DebugContext(ctx, "asking root peers for the activation of the next epoch", "epoch", installed, "target", target, "peers", len(peers))
	go func() {
		res := acquiredActivation{target: target, gen: gen}
		for _, p := range peers {
			pctx, pcancel := context.WithTimeout(fctx, acquireRequestTimeout)
			raw, err := acq.FetchActivation(pctx, p, target)
			pcancel()
			if err == nil {
				res.raw, res.from, res.err = raw, p, nil
				break
			}
			res.err = fmt.Errorf("root %s: %w", p, err)
			if fctx.Err() != nil {
				break
			}
		}
		select {
		case out <- res:
		case <-fctx.Done():
		}
	}()
}

// acquirePeersFor are the at most acquirePeers peers the next fetch of target asks, in turn: the authenticated senders of later epochs, then the staged
// successor's and the installed committee's roots alternately, so that a joiner reaches a successor while the old roots are gone; never this root, and never
// a peer whose bundle of target did not authenticate. When there are more, each fetch starts where the last one stopped.
func (x *ConsensusManager) acquirePeersFor(target uint64) []peer.ID {
	seen := map[peer.ID]bool{x.id: true}
	var out []peer.ID
	add := func(p peer.ID) {
		if p == "" || seen[p] || x.acq.refused[p] == target {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, p := range x.acq.senders {
		add(p)
	}
	var installed, successor []peer.ID
	if tb := x.trustBase.Load(); tb != nil {
		installed = toIDSlice(tb.RootNodes, x.log)
	}
	if staged := x.pendingStaged(); staged != nil {
		for _, id := range slices.Sorted(maps.Keys(staged.roots)) {
			if p, err := peer.Decode(id); err == nil {
				successor = append(successor, p)
			}
		}
	}
	for i := range max(len(installed), len(successor)) {
		if i < len(successor) {
			add(successor[i])
		}
		if i < len(installed) {
			add(installed[i])
		}
	}
	for _, p := range x.follow.activationPeers {
		add(p)
	}
	if len(out) <= acquirePeers {
		return out
	}
	first := int(x.acq.attempts * acquirePeers % uint64(len(out)))
	return slices.Concat(out[first:], out[:first])[:acquirePeers]
}

// acquiredResults is the channel the loop receives fetched bundles on; nil (never ready) for a manager that does not acquire.
func (x *ConsensusManager) acquiredResults() <-chan acquiredActivation {
	if x.acquirer() == nil {
		return nil
	}
	if x.acq.result == nil {
		x.acq.result = make(chan acquiredActivation, 1)
	}
	return x.acq.result
}

// acquireTicker paces checkAcquire while nothing else wakes the loop; nil for a manager that does not acquire.
func (x *ConsensusManager) acquireTicker() (<-chan time.Time, func()) {
	if x.acquirer() == nil {
		return nil, func() {}
	}
	t := time.NewTicker(acquireTick)
	return t.C, t.Stop
}

// onAcquired takes a fetched bundle on the loop: a stale one (another epoch, another context) is dropped; one that authenticates against
// this root's own history raises the barrier for its epoch, exactly as this root's own commit does. A failure backs the next fetch off,
// and a peer whose bundle did not authenticate is not asked again for that epoch.
func (x *ConsensusManager) onAcquired(ctx context.Context, res acquiredActivation, now time.Time) error {
	a := &x.acq
	acq := x.acquirer()
	if acq == nil || res.target == 0 || res.target != a.target || res.gen != a.gen {
		return nil // a fetch of a context already left
	}
	if a.cancel != nil {
		a.cancel()
	}
	a.target, a.cancel = 0, nil
	installed := x.InstalledRootEpoch()
	if res.target != installed+1 || res.gen != x.contextGen() {
		return nil
	}
	if res.err != nil || len(res.raw) == 0 {
		x.log.DebugContext(ctx, "no root peer served the activation of the next epoch yet", "target", res.target, logger.Error(res.err))
		if a.poll {
			a.next = now.Add(x.acquirePollInterval()) // a joiner's poll keeps its pace through the wait for the commit: the first successor round may be its own
		} else {
			a.fail(now, 0)
		}
		return nil
	}
	trace := steptrace.Start("epochSwitch", x.handover.final)
	endAdopt := trace.Phase("captureActivation")
	captured, err := acq.AdoptActivation(ctx, res.raw, res.target)
	endAdopt()
	if errors.Is(err, ErrActivationNotAdmitted) {
		// the peer is not at fault: the activation it served is the one this epoch committed, and this root's own retained state contradicts it. The
		// root stays fenced (every signature is refused until an operator clears the conflict) and keeps asking, so nothing here can resume signing.
		x.log.ErrorContext(ctx, "the activation is not adopted: it contradicts what this root retained of its own signing; this root signs nothing until an operator clears it",
			"peer", res.from, "target", res.target, logger.Error(err))
		a.fail(now, 0)
		return nil
	}
	if err != nil && !errors.Is(err, ErrNoPeerActivation) {
		x.log.ErrorContext(ctx, "the activation a root peer served is not adopted, the next attempt follows", "peer", res.from, "target", res.target, logger.Error(err))
		a.fail(now, 0)
		return nil
	}
	if err != nil {
		x.log.WarnContext(ctx, "a root peer served an activation that does not authenticate: not asked again for it", "peer", res.from,
			"target", res.target, logger.Error(err))
		if a.refused == nil {
			a.refused = map[peer.ID]uint64{}
		}
		if len(a.refused) >= 4*acquirePeers {
			clear(a.refused)
		}
		a.refused[res.from] = res.target
		a.fail(now, 0)
		return nil
	}
	x.handover.certificate(certificateAsked) // unless this root held it already
	x.logRole(ctx, installed, res.target, captured.Members())
	x.log.InfoContext(ctx, "the activation a root peer served authenticates: switching into it", "peer", res.from, "target", res.target)
	var id []byte
	if c, ok := captured.(interface{ Identity() []byte }); ok {
		id = c.Identity()
	}
	x.step = trace
	defer func() { x.step = nil }()
	return x.enterSwitching(installed, res.target, id, captured)
}

// stopAcquire ends a fetch in flight; its result, should it still arrive, is of an attempt the loop no longer waits for.
func (x *ConsensusManager) stopAcquire() {
	if x.acq.cancel != nil {
		x.acq.cancel()
	}
	x.acq.target, x.acq.cancel = 0, nil
}
