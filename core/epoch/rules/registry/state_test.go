package registry

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/unicitynetwork/bft-core/core/epoch/rules/backoff"
	"github.com/unicitynetwork/bft-core/internal/testutils/registryvectors"
	"github.com/unicitynetwork/bft-go-base/types"
	"github.com/unicitynetwork/bft-go-base/types/hex"
)

// A version 1 root state (a checkpoint of the release before the committed schedule) is refused with a clear message: it cannot be
// continued, a new generation is required (astra 5). The bytes are a real v1 encoding of the previous release's wire.
func TestRootStateV1CheckpointIsRefused(t *testing.T) {
	type v1Wire struct {
		_             struct{} `cbor:",toarray"`
		Domain        string
		Version       uint64
		Backoff       hex.Bytes
		OpenUCTime    uint64
		Support       hex.Bytes
		Acknowledged  hex.Bytes
		PrepareUCTime uint64
		StagedBody    hex.Bytes
		StagedResult  hex.Bytes
		StagedBitmap  uint64
		StagedSupport hex.Bytes
		AttemptOpen   uint64
		AttemptOpenUC uint64
	}
	g := GenesisRootState(1, 4)
	b, err := g.Backoff.Encode()
	require.NoError(t, err)
	tab, err := g.Support.Encode()
	require.NoError(t, err)
	raw, err := types.Cbor.Marshal(v1Wire{Domain: rootStateDomain, Version: 1, Backoff: b, Support: tab, Acknowledged: g.Acknowledged[:],
		StagedBody: make([]byte, 32), StagedResult: make([]byte, 32), StagedSupport: tab})
	require.NoError(t, err)
	_, err = DecodeRootState(raw)
	require.ErrorIs(t, err, ErrRootStateV1)
	require.ErrorIs(t, err, ErrRootState)
	require.Contains(t, err.Error(), "new generation is required")
}

// TestBackoffTraceVectors runs backoff.trace through RootState: each committed control as its transition, then EndBlock's Open step.
func TestBackoffTraceVectors(t *testing.T) {
	for _, v := range registryvectors.Read(t, "../../../../testvectors/validator-registry/statemachine.json", "backoff.trace") {
		var in struct {
			Start backoff.HandoffBackoff `json:"start"`
		}
		var ex struct {
			Trace []struct {
				Block backoff.Block   `json:"block"`
				Error string          `json:"error"`
				State json.RawMessage `json:"state"`
			} `json:"trace"`
		}
		require.NoError(t, json.Unmarshal(v.Input, &in))
		require.NoError(t, json.Unmarshal(v.Expect, &ex))
		s := RootState{Backoff: in.Start}
		for i, step := range ex.Trace {
			next, err := s, error(nil)
			for _, e := range step.Block.Events {
				if next, err = next.event(e); err != nil {
					break
				}
			}
			if err == nil {
				next, err = next.EndBlock(step.Block.Epoch, backoff.Moment{Round: step.Block.Round}, step.Block.ControlAfter, step.Block.CommitteeSize)
			}
			if step.Error != "" {
				require.Error(t, err, "%s block %d", v.Name, i)
				require.Contains(t, err.Error(), step.Error, "%s block %d", v.Name, i)
				continue // a refused block changes nothing
			}
			require.NoError(t, err, "%s block %d", v.Name, i)
			got, _ := json.Marshal(next.Backoff)
			require.JSONEq(t, string(step.State), string(got), "%s block %d", v.Name, i)
			s = next
		}
	}
}
