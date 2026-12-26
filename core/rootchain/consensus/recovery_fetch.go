package consensus

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/unicitynetwork/bft-core/core/network/protocol/abdrc"
	"github.com/unicitynetwork/bft-core/core/rootchain/consensus/storage"
	drctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
)

// The loop owns the active and waiting answers. Each job has its own channel,
// so a completion from a cleared recovery cannot be selected by its successor.
type recoveryAnswer struct {
	state     *abdrc.StateMsg
	localOnly bool
	sender    peer.ID
	rank      uint64
	done      chan error
	cancel    context.CancelFunc
	batch     witnessBatch
	head      uint64
	trigger   *drctypes.BlockData
	evidence  storage.StagedEvidence
	companion []byte
}

func (r *recoveryState) results() <-chan error {
	if r.active == nil {
		return nil
	}
	return r.active.done
}

// A poll owns the whole exchange, including a replacement answer. A live
// retarget changes its ownership and starts the ordinary retry rotation.
func (r *recoveryState) finishPoll() {
	if r.active == nil && r.waiting == nil && r.currentTarget().poll {
		r.Clear()
	}
}

func (x *ConsensusManager) finishFetch(ctx context.Context, err error) error {
	r := x.recovery
	defer r.finishPoll()
	a := r.active
	if a.cancel != nil {
		a.cancel()
		r.cached = a.batch
	}
	r.active = nil
	if err == nil {
		err = x.acceptAnswer(ctx, a)
	}
	if r.active != nil || !r.InRecovery() || errors.Is(err, errRecoveryWrite) {
		return err
	}
	if next := r.waiting; next != nil {
		r.waiting = nil
		return x.acceptAnswer(ctx, next)
	}
	r.cached = witnessBatch{}
	return err
}

func (a *recoveryAnswer) peers(ids []peer.ID) []peer.ID {
	if i := slices.Index(ids, a.sender); i > 0 {
		ids = slices.Clone(ids)
		ids[0], ids[i] = ids[i], ids[0]
	}
	return ids
}

// Only certified positions rank answers. A tentative tip cannot displace an
// answer already waiting. Let the active fetch finish even as rounds advance.
func (a *recoveryAnswer) ahead() uint64 {
	h := a.state.CommittedHead
	rank := max(h.GetRound(), h.CommitQc.GetRound())
	for _, b := range a.state.Pending {
		rank = max(rank, b.Qc.GetRound())
	}
	return rank
}

// Prepare the missing requests on the loop. The worker receives only
// immutable inputs and its own batch. The loop reselects the replay on return.
func (x *ConsensusManager) preparePull(a *recoveryAnswer, replay *storage.RecoveryReplay, trigger any) (func(context.Context) error, error) {
	var pulls []func(context.Context) error
	blocks := replay.State.Pending
	if prop, ok := trigger.(*abdrc.ProposalMsg); ok {
		blocks = append(slices.Clone(blocks), prop.Block)
	}
	fetch := x.witnesses
	for i, block := range blocks {
		optional := i >= len(replay.State.Pending)
		if fetch == nil || block == nil || block.Payload == nil || len(block.Payload.PosControls) == 0 {
			continue
		}
		var missing []drctypes.PosControl
		for _, c := range block.Payload.PosControls {
			if err := x.checkControlEnvelope(c, block); err != nil {
				return nil, err
			}
			if c.CarriesWitness() && !a.batch.HasWitness(c.WitnessHash) {
				missing = append(missing, c)
			}
		}
		if len(missing) == 0 || optional && a.trigger == block {
			continue
		}
		if optional {
			a.trigger = block
		}
		peers := a.peers(x.witnessPeers(block))
		pulls = append(pulls, func(ctx context.Context) error {
			ctx, cancel := context.WithTimeout(ctx, outsideRoundFetchBudget)
			defer cancel()
			for _, c := range missing {
				if a.batch.data[c.WitnessHash] != nil {
					continue
				}
				if err := pullWitness(ctx, fetch, &a.batch, c, peers); err != nil {
					if optional {
						return nil
					}
					return err
				}
			}
			return nil
		})
	}
	head := replay.State.CommittedHead
	if head.Anchor == nil && a.head != head.GetRound() {
		a.head = head.GetRound()
		a.evidence = storage.StagedEvidence{}
		a.companion = nil
		evidence := x.prepareEvidence(head.Block, head.Control, a.peers)
		freeze, err := x.prepareFreeze(head, a.peers)
		if err != nil {
			return nil, err
		}
		if evidence != nil || freeze != nil {
			pulls = append(pulls, func(ctx context.Context) error {
				if evidence != nil {
					a.evidence = evidence(ctx)
				}
				if freeze != nil {
					var err error
					a.companion, err = freeze(ctx)
					return err
				}
				return nil
			})
		}
	}
	if len(pulls) == 0 {
		return nil, nil
	}
	return func(ctx context.Context) error {
		for _, pull := range pulls {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := pull(ctx); err != nil {
				return fmt.Errorf("recovery witnesses: %w", err)
			}
		}
		return nil
	}, nil
}
