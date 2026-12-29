package storage

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"maps"

	"github.com/unicitynetwork/bft-core/core/continuity/quality"
	rctypes "github.com/unicitynetwork/bft-core/core/rootchain/consensus/types"
	"github.com/unicitynetwork/bft-go-base/types"
)

func executingQualityPair(si *ShardInfo) (*quality.Pair, error) {
	current, err := types.Cbor.Marshal(si.Stat)
	if err != nil {
		return nil, err
	}
	if len(si.PrevEpochStat) > quality.MaxRecordBytes || len(current) > quality.MaxRecordBytes {
		return nil, quality.ErrLength
	}
	raw := binary.BigEndian.AppendUint16(nil, uint16(len(si.PrevEpochStat)))
	raw = append(raw, si.PrevEpochStat...)
	raw = append(raw, current...)
	pair, err := quality.DecodePair(raw)
	if err != nil {
		return nil, err
	}
	digest := pair.StatHash()
	if !bytes.Equal(digest[:], si.TR.StatHash) {
		return nil, quality.ErrMismatch
	}
	return pair, nil
}

func qualityHistoricalContext(orch Orchestration, conf *types.PartitionDescriptionRecord, summary quality.Summary) (quality.RecordContext, error) {
	if summary.ShardEpoch != conf.Epoch {
		history, ok := orch.(derivedHistory)
		if !ok {
			return quality.RecordContext{}, ErrAssignmentHistory
		}
		var err error
		conf, err = history.ShardConfigByEpoch(conf.PartitionID, conf.ShardID, summary.ShardEpoch)
		if err != nil {
			return quality.RecordContext{}, err
		}
		if conf == nil {
			return quality.RecordContext{}, ErrAssignmentHistory
		}
	}
	key := types.PartitionShardID{PartitionID: conf.PartitionID, ShardID: conf.ShardID.Key()}
	_, profile, err := qualityConfig(map[types.PartitionShardID]*types.PartitionDescriptionRecord{key: conf})
	if err != nil || profile == 0 {
		return quality.RecordContext{}, quality.ErrMismatch
	}
	a, _, err := qualityCommittee(orch, conf)
	if err != nil {
		return quality.RecordContext{}, err
	}
	return quality.RecordContext{Profile: profile, RootEpoch: summary.RootEpoch, ShardEpoch: conf.Epoch, ObservationRound: summary.ObservationRound, Assignment: a}, nil
}

func validateQualityPair(pair *quality.Pair, orch Orchestration, conf *types.PartitionDescriptionRecord, rootEpoch, shardEpoch, sealRound uint64) error {
	current, previous := pair.Current().Summary, pair.Previous().Summary
	if current.RootEpoch != rootEpoch || current.ShardEpoch != shardEpoch || previous.RootEpoch > rootEpoch || previous.ShardEpoch > shardEpoch {
		return quality.ErrMismatch
	}
	c, err := qualityHistoricalContext(orch, conf, current)
	if err != nil {
		return err
	}
	p, err := qualityHistoricalContext(orch, conf, previous)
	if err != nil {
		return err
	}
	return pair.ValidateContext(quality.PairContext{Current: c, Previous: p, SealRound: sealRound})
}

// Validate the restored queue against the committed assignment and scheduler,
// and each authorization against the exact statistical preimages it issued.
func validateQualityState(state ShardStates, block *rctypes.BlockData, configs map[types.PartitionShardID]*types.PartitionDescriptionRecord, orch Orchestration) error {
	key, profile, err := qualityConfig(configs)
	if err != nil {
		return err
	}
	for k, si := range state.States {
		if k != key || profile == 0 {
			if si.Stat.Summary != nil || (si.LastCR != nil && si.LastCR.QualityPair != nil) {
				return quality.ErrMismatch
			}
		}
	}
	ring := state.Leader
	if profile == 0 {
		if ring != nil && ring.Service != nil {
			return quality.ErrMismatch
		}
		return nil
	}
	if block.Round == rctypes.GenesisRootRound && len(state.States) == 0 {
		return nil
	}
	if ring == nil || ring.Service == nil || state.Control == nil || state.States[key] == nil {
		return quality.ErrMissing
	}
	if err = ring.Valid(); err != nil {
		return err
	}
	a, _, err := qualityCommittee(orch, configs[key])
	if err != nil {
		return err
	}
	if ring.Epoch != state.Control.Epoch || ring.Members != uint64(a.Size()) {
		return quality.ErrMismatch
	}
	round := block.Round
	if state.Control.Phase == "committed" {
		round = state.Control.OrderedRound
	}
	if ring.Records[len(ring.Records)-1].Round != round || round < ring.Start ||
		ring.Records[0].Round < ring.Start-1 {
		return quality.ErrMismatch
	}
	live, err := quality.DecodeState(ring.Service, profile, ring.Epoch, a)
	if err != nil {
		return err
	}
	rootSlot, _ := live.Slots()
	if elapsed := round - ring.Start + 1; rootSlot != elapsed {
		// Only the windows that go on after a parameter result are older than their epoch.
		if carried, err := parameterEpoch(orch, configs[key]); err != nil || !carried || rootSlot < elapsed {
			return errors.Join(quality.ErrMismatch, err)
		}
	}
	si := state.States[key]
	if err = si.checkEVMLeader(live); err != nil {
		return err
	}
	pair, err := executingQualityPair(si)
	if err != nil {
		return err
	}
	if err = validateQualityPair(pair, orch, configs[key], ring.Epoch, si.TR.Epoch, round); err != nil {
		return err
	}
	obs := pair.Current().Summary.ObservationRound
	if obs == round || obs == 0 {
		snapshot := live
		if obs == 0 {
			snapshot, err = quality.NewState(profile, ring.Epoch, a)
			if err != nil {
				return err
			}
		}
		want, err := snapshot.Summary(si.TR.Epoch, obs).Encode()
		if err != nil || !bytes.Equal(want, si.Stat.Summary) {
			return quality.ErrMismatch
		}
	}
	if last := si.LastCR; last != nil {
		if last.UC.UnicitySeal == nil {
			return quality.ErrMissing
		}
		trHash, err := last.Technical.Hash()
		if err != nil || !bytes.Equal(trHash, last.UC.TRHash) {
			return quality.ErrMismatch
		}
		retained, err := quality.DecodePair(last.QualityPair)
		if err != nil {
			return err
		}
		digest := retained.StatHash()
		if !bytes.Equal(digest[:], last.Technical.StatHash) {
			return quality.ErrMismatch
		}
		if err = validateQualityPair(retained, orch, configs[key], last.UC.UnicitySeal.Epoch, last.Technical.Epoch, last.UC.UnicitySeal.RootChainRoundNumber); err != nil {
			return fmt.Errorf("retained authorization: %w", err)
		}
	}
	return nil
}

// ValidateQualityReplay runs after the authenticated epoch schedule is
// attached to a restored store, before that store can vote. Only the active
// committed head and pending descendants are visited.
func (x *BlockStore) ValidateQualityReplay() error {
	inputs := x.LeaderInputs()
	tree := x.tree()
	tree.m.Lock()
	defer tree.m.Unlock()
	root := tree.root.data
	if ring := root.ShardState.Leader; ring != nil && ring.Service != nil {
		if err := ring.Valid(); err != nil {
			return err
		}
		configRound := root.GetRound()
		if root.ShardState.Control.Phase == "committed" {
			configRound = root.ShardState.Control.OrderedRound
		}
		configs, err := x.orchestration.ShardConfigs(configRound)
		if err != nil {
			return err
		}
		key, profile, err := qualityConfig(configs)
		if err != nil || profile == 0 {
			return quality.ErrMismatch
		}
		schedule, ok := inputs.(qualityLeaderInputs)
		if !ok {
			return ErrLeaderInputs
		}
		installed, err := schedule.QualityRoot(ring.Epoch)
		if err != nil {
			return err
		}
		ctx, err := newQualityContext(profile, installed, x.orchestration, configs[key])
		if err != nil {
			return err
		}
		if ring.Members != uint64(ctx.assignment.Size()) {
			return quality.ErrMismatch
		}
		// Native scheduler records use the root-node bitmap order and
		// convention, distinct from the service window's staking order.
		weights := make(map[string]uint64, len(installed.Members))
		for _, member := range installed.Members {
			weights[member.NodeID] = member.Stake
		}
		for _, record := range ring.Records {
			if record.Voters == nil {
				continue
			}
			var total uint64
			for i, node := range ctx.committee {
				if record.Voters[i/8]&(1<<uint(i%8)) != 0 {
					total += weights[node]
				}
			}
			if total < installed.Quorum {
				return quality.ErrBounds
			}
		}
		state, err := quality.DecodeState(ring.Service, profile, ring.Epoch, ctx.assignment)
		if err != nil {
			return err
		}
		root.ShardState.qualityContext, root.ShardState.qualityLive = ctx, state
		if last := root.ShardState.States[key].LastCR; last != nil {
			if history, ok := x.storage.(interface {
				QualityPair(types.NetworkID, types.PartitionID, types.ShardID, [32]byte) ([]byte, error)
			}); ok {
				hash, err := last.Technical.Hash()
				if err != nil || len(hash) != 32 {
					return quality.ErrMismatch
				}
				retained, err := history.QualityPair(last.UC.UnicitySeal.NetworkID, key.PartitionID, last.Shard, [32]byte(hash))
				if err != nil || !bytes.Equal(retained, last.QualityPair) {
					return quality.ErrMismatch
				}
			}
		} else {
			return quality.ErrMissing
		}
	}
	var walk func(*node) error
	walk = func(parent *node) error {
		for _, child := range parent.child {
			if err := replayQualityChild(parent.data, child.data, x.orchestration, inputs); err != nil {
				return fmt.Errorf("replaying quality of round %d: %w", child.data.GetRound(), err)
			}
			if err := walk(child); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(tree.root)
}

func replayQualityChild(parent, child *ExecutedBlock, orch Orchestration, inputs LeaderInputs) error {
	if !isEpochAnchorRoot(parent) && parent.ShardState.Control != nil && parent.ShardState.Control.Phase == "committed" {
		return sameLeaderState(parent.ShardState.Leader, child.ShardState.Leader)
	}
	// An ungoverned child is covered by the existing root and suffix checks.
	if child.ShardState.Leader == nil || child.ShardState.Leader.Service == nil {
		return nil
	}
	configs, err := orch.ShardConfigs(child.GetRound())
	if err != nil {
		return err
	}
	next := child.ShardState
	next.States = maps.Clone(next.States)
	key, _, err := qualityConfig(configs)
	if err != nil {
		return err
	}
	actual := next.States[key]
	if actual == nil {
		return quality.ErrMissing
	}
	copyShard := *actual
	next.States[key] = &copyShard
	step, err := startQuality(parent, child.BlockData, &next, configs, orch, isEpochAnchorRoot(parent), false, inputs)
	if err != nil {
		return err
	}
	if step == nil {
		return quality.ErrMissing
	}
	if !step.reset {
		prior := parent.ShardState.States[key]
		if actual.TR.Round == prior.TR.Round {
			if !bytes.Equal(actual.Stat.Summary, prior.Stat.Summary) {
				return quality.ErrMismatch
			}
		} else {
			if actual.TR.Round != prior.TR.Round+1 {
				return quality.ErrMismatch
			}
			var request *rctypes.IRChangeReq
			for _, r := range child.BlockData.Payload.Requests {
				if r.Partition == key.PartitionID && r.Shard.Key() == key.ShardID {
					if request != nil {
						return quality.ErrMismatch
					}
					request = r
				}
			}
			if request == nil {
				return quality.ErrMissing
			}
			old := *prior
			if err = step.resolve(&old, request.CertReason, child.GetRound()); err != nil {
				return err
			}
			if !bytes.Equal(old.Stat.Summary, actual.Stat.Summary) {
				return quality.ErrMismatch
			}
			old.TR.Round++
			if err = old.authorizeEVMLeader(step.state); err != nil {
				return err
			}
		}
		if err = actual.checkEVMLeader(step.state); err != nil {
			return err
		}
	} else if !bytes.Equal(copyShard.Stat.Summary, actual.Stat.Summary) {
		return quality.ErrMismatch
	}
	next.Leader.Service = step.state.Encode()
	if err = sameLeaderState(next.Leader, child.ShardState.Leader); err != nil {
		return err
	}
	child.ShardState.qualityContext, child.ShardState.qualityLive = step.qualityContext, step.state
	return nil
}
