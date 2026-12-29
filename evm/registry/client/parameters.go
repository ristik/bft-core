package vrclient

import (
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common/hexutil"
	rootregistry "github.com/unicitynetwork/bft-core/core/epoch/rules/registry"
	"github.com/unicitynetwork/bft-core/core/network/protocol/certification"
)

// ParametersABI is the registry's view of its timing record. A registry of an earlier build does not have it.
var ParametersABI = mustABI(`[{"type":"function","name":"parameters","stateMutability":"view","inputs":[],"outputs":[
 {"name":"timing","type":"tuple","components":[{"name":"rootRound","type":"uint64"},{"name":"earlyEnd","type":"uint64"},{"name":"blockInterval","type":"uint64"},{"name":"t2","type":"uint64"}]},
 {"name":"version","type":"uint32"},{"name":"changeId","type":"uint64"},{"name":"firstBlock","type":"uint64"}]}]`)

// TimingView holds timing values in whole milliseconds.
type TimingView struct {
	RootRound, EarlyEnd, BlockInterval, T2 uint64
}

// ParametersView is the timing record in force, the change that set it (0: genesis) and the first block it applies to. Version 0: the registry has
// no record and accepts none.
type ParametersView struct {
	Timing               TimingView
	Version              uint32
	ChangeId, FirstBlock uint64
}

// Parameters is VR.parameters().
func (c *Client) Parameters(ctx context.Context) (ParametersView, error) {
	var v ParametersView
	return v, c.CallPosMulti(ctx, c.Registry, ParametersABI, "parameters", &v)
}

// PrecedingParameters is the record that v replaced, from the state before the block that put v in force. The genesis record precedes itself.
func (c *Client) PrecedingParameters(ctx context.Context, v ParametersView) (ParametersView, error) {
	if v.ChangeId == 0 {
		return v, nil
	}
	if v.FirstBlock < 2 {
		return ParametersView{}, fmt.Errorf("%w: timing change %d applies from block %d", ErrVR, v.ChangeId, v.FirstBlock)
	}
	before := *c
	before.Block, before.BlockHash, before.Canonical = hexutil.EncodeUint64(v.FirstBlock-2), "", false
	old, err := before.Parameters(ctx)
	if err == nil && (old.Version == 0 || old.ChangeId == v.ChangeId) {
		err = fmt.Errorf("%w: block %d has no record before timing change %d", ErrVR, v.FirstBlock-2, v.ChangeId)
	}
	return old, err
}

// Pace is the record as the values that the relations are checked on.
func (v TimingView) Pace() (certification.Pace, error) {
	return certification.PaceOfMillis(v.RootRound, v.EarlyEnd, v.BlockInterval, v.T2)
}

// SetParametersPayload is the kind 11 payload.
func SetParametersPayload(p certification.Pace) ([]byte, error) {
	v := p.Millis()
	return rootregistry.EncodeChange(KindSetParameters, uint64(rootregistry.ParametersVersion), v[0], v[1], v[2], v[3])
}

// PaceOfPayload reads the timing values of a kind 11 payload.
func PaceOfPayload(payload []byte) (certification.Pace, error) {
	vals, err := rootregistry.DecodeChangePayload(KindSetParameters, payload)
	if err != nil {
		return certification.Pace{}, err
	}
	var ms [4]uint64
	for i := range ms {
		ms[i] = vals[i+1].(uint64)
	}
	return certification.PaceOfMillis(ms[0], ms[1], ms[2], ms[3])
}
