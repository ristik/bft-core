package vrroot

import (
	"bytes"
	"context"
	"crypto/sha256"
	"slices"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	"github.com/unicitynetwork/bft-core/evm/registry/schedule"
)

type prepareScope struct {
	record, parent, root [32]byte
}

type preparePullState struct {
	scope prepareScope
	stage *vrschedule.CertifiedStage
	last  time.Time
	next  int
}

func prepareScopeOf(q storage.VRIntentQuery, c vrschedule.Committed) prepareScope {
	return prepareScope{record: sha256.Sum256(q.Control.RecordBytes), parent: c.FrozenParent, root: c.FrozenRoot}
}

func (v *Coordinator) recoveredPrepare(q storage.VRIntentQuery, c vrschedule.Committed) *vrschedule.CertifiedStage {
	v.pmu.Lock()
	defer v.pmu.Unlock()
	if v.preparePull.scope == prepareScopeOf(q, c) {
		return v.preparePull.stage
	}
	return nil
}

// pullPreparedCompanion runs before the service knows the intent. Use the same
// in-flight guard as the ordinary stage pull and try one bounded batch per retry.
func (v *Coordinator) pullPreparedCompanion(ctx context.Context, q storage.VRIntentQuery, c vrschedule.Committed) {
	if v.cfg.Opener == nil {
		return
	}
	scope := prepareScopeOf(q, c)
	v.pmu.Lock()
	if v.preparePull.scope != scope {
		v.preparePull = preparePullState{scope: scope}
	}
	now := v.now()
	if v.pulling || now.Sub(v.preparePull.last) < PullInterval {
		v.pmu.Unlock()
		return
	}
	peers := slices.DeleteFunc(slices.Clone(v.peers()), func(p peer.ID) bool { return c.Incumbents[p.String()] == nil })
	if len(peers) == 0 {
		v.pmu.Unlock()
		return
	}
	slices.Sort(peers)
	start := v.preparePull.next % len(peers)
	batch := make([]peer.ID, min(PullFanOut, len(peers)))
	for i := range batch {
		batch[i] = peers[(start+i)%len(peers)]
	}
	v.pulling, v.preparePull.last = true, now
	v.preparePull.next = start + len(batch)
	v.pmu.Unlock()
	v.startWorker(ctx, func(ctx context.Context) { v.fetchPreparedCompanion(ctx, scope, q, c, batch) })
}

func (v *Coordinator) fetchPreparedCompanion(ctx context.Context, scope prepareScope, q storage.VRIntentQuery, c vrschedule.Committed, peers []peer.ID) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	replies := make(chan []byte, len(peers))
	for _, p := range peers {
		go func(p peer.ID) {
			raw, err := vrschedule.GetPrepare(ctx, v.cfg.Opener, p, q.Control.RecordBytes)
			if err != nil {
				raw = nil
			}
			replies <- raw
		}(p)
	}
	var recovered bool
	for range peers {
		raw := <-replies
		if recovered || ctx.Err() != nil {
			continue
		}
		stage := v.verifyRecoveredPrepare(q, c, raw)
		if stage == nil {
			continue
		}
		v.pmu.Lock()
		if v.preparePull.scope == scope {
			v.preparePull.stage = stage
			v.restored = true
			recovered = true
		}
		v.pmu.Unlock()
		if recovered {
			cancel()
			v.obsWakeup()
		}
	}
	v.pmu.Lock()
	v.pulling = false
	v.pmu.Unlock()
}

func (v *Coordinator) verifyRecoveredPrepare(q storage.VRIntentQuery, c vrschedule.Committed, raw []byte) *vrschedule.CertifiedStage {
	if q.LatestEVMRoot != c.FrozenRoot || !bytes.Equal(q.LatestEVMBlock, c.FrozenParent[:]) {
		return nil
	}
	stage := vrschedule.RegistryPrepareStage(raw)
	if stage == nil || len(stage.Witness) == 0 {
		return nil
	}
	q.Candidate, q.Witness = stage.Certificate.Assembly.Candidate, stage.Witness
	d, ok, err := v.cfg.Intents.DeriveCached(q)
	if err != nil || !ok || d.VRIntent.Body.Identity() != c.PreparedBody {
		return nil
	}
	if bytes.Equal(q.Backoff.Intent, d.Digest[:]) {
		c.CommittedView = q.Backoff.LastView
	} else if q.Backoff.LastView != 0 {
		return nil
	}
	c.Derived, c.Derivable = d, true
	if err := v.svc.VerifyPreparedStage(c, *stage); err != nil {
		return nil
	}
	return stage
}
